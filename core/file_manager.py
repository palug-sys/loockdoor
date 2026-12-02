"""Import i eksport plików z sejfu.

Import odbywa się strumieniowo: dane z uploadu są szyfrowane fragment po
fragmencie bezpośrednio do pliku blob.  Eksport pliku jest weryfikowany pod
względem AEAD przed wysłaniem, a następnie odszyfrowywany strumieniowo do
odpowiedzi HTTP.  Eksport folderu tworzy tymczasowy ZIP w katalogu 0700 i jest
on usuwany po zakończeniu odpowiedzi.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

from core.encryption import (
    IntegrityError,
    encrypt_stream,
    iter_decrypt_file,
    verify_file,
)
from core.security import (
    free_space,
    human_size,
    normalize_name,
    sanitize_download_name,
    secure_unlink,
)
from core.vault_manager import VaultContext, VaultError, VaultManager

MAX_ZIP_ATTEMPTS = 1000


@dataclass(slots=True)
class ImportResult:
    node: dict[str, Any]
    blob_id: str
    size: int
    sha256: str


@dataclass(slots=True)
class DownloadPlan:
    filename: str
    size: int
    kind: str  # "stream" | "file"
    chunks: Iterator[bytes] | None = None
    path: Path | None = None
    cleanup: bool = False


class _HashingReader:
    def __init__(
        self,
        stream: BinaryIO,
        progress: Callable[[int, int | None], None] | None,
        total: int | None,
    ) -> None:
        self.stream = stream
        self.progress = progress
        self.total = total
        self.digest = hashlib.sha256()
        self.count = 0

    def read(self, size: int = -1) -> bytes:
        data = self.stream.read(size)
        if data:
            self.digest.update(data)
            self.count += len(data)
            if self.progress is not None:
                self.progress(self.count, self.total)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.stream.seek(offset, whence)

    def tell(self) -> int:
        return self.stream.tell()


class FileManager:
    def __init__(self, settings: Any, vault_manager: VaultManager, audit: Any | None = None) -> None:
        self.settings = settings
        self.vaults = vault_manager
        self.audit = audit

    # ----------------------------------------------------------------- import
    @staticmethod
    def _stream_size(stream: BinaryIO) -> int | None:
        try:
            current = stream.tell()
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(current, os.SEEK_SET)
            return max(0, int(size))
        except (OSError, AttributeError, ValueError):
            return None

    @staticmethod
    def upload_basename(filename: str | None) -> str:
        if not filename:
            return "plik"
        normalized = str(filename).replace("\\", "/")
        base = normalized.rsplit("/", 1)[-1]
        try:
            return normalize_name(base)
        except Exception:
            return "plik"

    def import_upload(
        self,
        ctx: VaultContext,
        stream: BinaryIO,
        filename: str,
        *,
        parent_id: str | None,
        progress: Callable[[int, int | None], None] | None = None,
    ) -> ImportResult:
        try:
            name = self.upload_basename(filename)
        except ValueError as exc:
            raise VaultError(str(exc)) from exc
        if hasattr(stream, "seek"):
            try:
                stream.seek(0)
            except (OSError, ValueError):
                pass
        total = self._stream_size(stream)
        blob_id = secrets.token_hex(16)
        final_path = self.vaults.blob_path(ctx.id, blob_id)
        file_key = ctx.file_key()
        reader = _HashingReader(stream, progress, total)

        from core.security import atomic_output

        created = False
        try:
            with atomic_output(final_path, mode=0o600) as out:
                info = encrypt_stream(
                    reader,
                    out,
                    file_key,
                    chunk_size=self.settings.chunk_size,
                    total=total,
                )
            created = True
            size = int(info["plaintext_size"])
            sha256 = reader.digest.hexdigest()
            node = self.vaults.add_file_node(
                ctx.id,
                ctx.key,
                parent_id=parent_id,
                name=name,
                blob_id=blob_id,
                size=size,
                sha256=sha256,
                unique_name=True,
            )
        except Exception:
            # Nie usuwaj cudzego bloba, jeśli doszło do (teoretycznej) kolizji ID.
            if created:
                try:
                    final_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        return ImportResult(node=node, blob_id=blob_id, size=size, sha256=sha256)

    def import_path(
        self,
        ctx: VaultContext,
        source_path: Path,
        filename: str,
        *,
        parent_id: str | None,
        progress: Callable[[int, int | None], None] | None = None,
    ) -> ImportResult:
        with open(source_path, "rb") as stream:
            return self.import_upload(
                ctx, stream, filename, parent_id=parent_id, progress=progress
            )

    # ----------------------------------------------------------------- export
    def _blob_for_node(self, ctx: VaultContext, node: dict[str, Any]) -> Path:
        if node.get("type") != "file":
            raise VaultError("To nie jest plik.")
        blob_id = node.get("blob_id")
        if not blob_id:
            raise VaultError("Brak danych pliku.")
        path = self.vaults.blob_path(ctx.id, str(blob_id))
        if not path.is_file():
            raise VaultError("Plik jest uszkodzony lub brakuje jego danych.")
        return path

    def prepare_file_download(
        self, ctx: VaultContext, node: dict[str, Any]
    ) -> DownloadPlan:
        path = self._blob_for_node(ctx, node)
        file_key = ctx.file_key()
        try:
            verify_file(path, file_key)
        except IntegrityError as exc:
            raise VaultError(
                "Plik nie przeszedł weryfikacji integralności. Eksport został zatrzymany."
            ) from exc
        filename = sanitize_download_name(str(node.get("name", "plik")))
        return DownloadPlan(
            filename=filename,
            size=int(node.get("size", 0) or 0),
            kind="stream",
            chunks=iter_decrypt_file(path, file_key),
        )

    def _visible_subtree(
        self, ctx: VaultContext, folder_id: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        folders: list[dict[str, Any]] = []
        files: list[dict[str, Any]] = []
        visited: set[str] = set()

        def walk(current: str) -> None:
            if current in visited:
                return
            visited.add(current)
            for child in self.vaults.children(ctx, current):
                if child.get("type") == "dir":
                    folders.append(child)
                    walk(str(child["id"]))
                else:
                    files.append(child)

        walk(folder_id)
        return folders, files

    def _unique_arcname(self, used: set[str], candidate: str) -> str:
        if candidate not in used:
            used.add(candidate)
            return candidate
        stem, dot, ext = candidate.rpartition(".")
        if not dot:
            stem, ext = candidate, ""
        for index in range(1, MAX_ZIP_ATTEMPTS):
            alternate = f"{stem} ({index}){('.' + ext) if ext else ''}"
            if alternate not in used:
                used.add(alternate)
                return alternate
        raise VaultError("Nie można nadać unikalnych nazw w archiwum ZIP.")

    def prepare_folder_zip(
        self, ctx: VaultContext, folder: dict[str, Any]
    ) -> DownloadPlan:
        if folder.get("type") != "dir":
            raise VaultError("To nie jest folder.")
        folders, files = self._visible_subtree(ctx, str(folder["id"]))
        total = sum(int(item.get("size", 0) or 0) for item in files)
        free = free_space(self.settings.tmp_dir)
        if free and free < total + 32 * 1024 * 1024:
            raise VaultError(
                f"Za mało miejsca na tymczasowe archiwum. Potrzeba około {human_size(total)}."
            )
        root_name = sanitize_download_name(str(folder.get("name", "folder")), "folder")
        fd, tmp_name = tempfile.mkstemp(
            prefix="loockdoor-zip-", suffix=".zip", dir=str(self.settings.tmp_dir)
        )
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_path, 0o600)
            used: set[str] = set()
            with zipfile.ZipFile(
                tmp_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True
            ) as archive:
                # Odtwarzamy strukturę folderów.
                paths: dict[str, str] = {str(folder["id"]): root_name}
                for item in folders:
                    parent_id = item.get("parent_id")
                    parent_path = paths.get(str(parent_id), root_name)
                    arc = self._unique_arcname(
                        used, f"{parent_path}/{sanitize_download_name(str(item.get('name', 'folder')), 'folder')}"
                    )
                    paths[str(item["id"])] = arc
                    archive.writestr(arc.rstrip("/") + "/", b"")
                file_key = ctx.file_key()
                for item in files:
                    parent_path = paths.get(str(item.get("parent_id")), root_name)
                    arc = self._unique_arcname(
                        used,
                        f"{parent_path}/{sanitize_download_name(str(item.get('name', 'plik')), 'plik')}",
                    )
                    blob = self._blob_for_node(ctx, item)
                    # Jednorazowy odczyt: jeśli AEAD wykryje uszkodzenie, cały ZIP
                    # jest odrzucany, zanim rozpocznie się wysyłka.
                    with archive.open(arc, "w", force_zip64=True) as member:
                        for chunk in iter_decrypt_file(blob, file_key):
                            member.write(chunk)
        except Exception:
            secure_unlink(tmp_path, scrub=True)
            raise
        filename = f"{root_name}.zip"
        return DownloadPlan(
            filename=filename, size=tmp_path.stat().st_size, kind="file", path=tmp_path
        )

    def prepare_download(self, ctx: VaultContext, node: dict[str, Any]) -> DownloadPlan:
        if node.get("type") == "dir":
            plan = self.prepare_folder_zip(ctx, node)
            if self.audit is not None:
                self.audit.record(
                    "folder.exported", vault_id=ctx.id, details={"node_type": "dir", "count": 1}
                )
            return plan
        plan = self.prepare_file_download(ctx, node)
        if self.audit is not None:
            self.audit.record(
                "file.exported",
                vault_id=ctx.id,
                details={"node_type": "file", "count": 1, "size": plan.size},
            )
        return plan

    # ---------------------------------------------------------------- verify
    def verify_vault(self, ctx: VaultContext) -> dict[str, Any]:
        hidden = self.vaults._hidden_ids(ctx.meta)  # noqa: SLF001 - spójna logika drzewa
        checked = 0
        failed: list[str] = []
        total_bytes = 0
        file_key = ctx.file_key()
        for node_id, node in ctx.meta.get("nodes", {}).items():
            if node_id in hidden or node.get("type") != "file":
                continue
            checked += 1
            try:
                path = self._blob_for_node(ctx, node)
                verify_file(path, file_key)
                total_bytes += int(node.get("size", 0) or 0)
            except Exception:
                failed.append(node_id)
        return {
            "checked": checked,
            "failed": failed,
            "bytes": total_bytes,
            "ok": not failed,
        }

    # --------------------------------------------------------------- cleanup
    def cleanup_temp(self, max_age_seconds: int = 6 * 3600) -> int:
        removed = 0
        cutoff = time.time() - max_age_seconds
        try:
            entries = list(self.settings.tmp_dir.iterdir())
        except OSError:
            return 0
        for entry in entries:
            try:
                if entry.is_file() and entry.stat().st_mtime < cutoff:
                    secure_unlink(entry)
                    removed += 1
            except OSError:
                continue
        return removed
