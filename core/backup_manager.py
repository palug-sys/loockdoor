"""Zaszyfrowane kopie zapasowe i bezpieczne przywracanie sejfów.

Format kontenera `.kvb` (wersja 1)::

    magic "KVBK" | wersja (2 B) | długość nagłówka JSON (4 B) | nagłówek JSON
    strumień zaszyfrowany AES-256-GCM (format z core.encryption)

Nagłówek zawiera losową sól i parametry Argon2id.  Klucz backupu jest
wyprowadzany z hasła kopii zapasowej, a nie z hasła głównego.  Wewnątrz
znajduje się tar z:

    manifest.json                 # nazwy sejfów, statystyki, SHA-256 plików
    vaults/<id>/vault.json        # klucz sejfu owinięty kluczem backupu
    vaults/<id>/metadata.enc      # zaszyfrowane metadane kluczem sejfu
    vaults/<id>/blobs/<id>.enc    # zaszyfrowane pliki

Kopia nie zawiera jawnych kluczy ani niezaszyfrowanych danych.  Manifest z
nazwami znajduje się wyłącznie wewnątrz zaszyfrowanego kontenera.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import struct
import tarfile
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from core.encryption import (
    IntegrityError,
    CryptoError,
    decrypt_stream,
    derive_subkey,
    encrypt_stream,
    open_sealed,
    seal,
    wipe,
)
from core.key_manager import (
    KDFParams,
    KeyManager,
    KeyManagerError,
    derive_argon2id,
)
from core.security import (
    atomic_output,
    normalize_name,
    safe_join,
    sanitize_download_name,
    secure_unlink,
    utc_now_iso,
    validate_vault_id,
)
from core.vault_manager import (
    FILE_KEY_INFO,
    METADATA_FORMAT,
    METADATA_INFO,
    VAULT_FORMAT,
    VaultCorrupt,
    VaultError,
    VaultManager,
)

BACKUP_MAGIC = b"KVBK"
BACKUP_VERSION = 1
OUTER = struct.Struct(">4sHI")
OUTER_VERSION = 1
BACKUP_ENC_INFO = b"kuba-vault/backup-enc/v1"
MAX_OUTER_JSON = 64 * 1024


class BackupError(Exception):
    """Błąd kopii z bezpiecznym komunikatem."""


class BackupPasswordError(BackupError):
    pass


@dataclass(slots=True)
class BackupInfo:
    id: str
    path: Path
    filename: str
    created_at: str
    size: int
    sha256: str
    vaults: list[dict[str, Any]]
    verified: bool
    deep: bool


class _HashSink:
    def __init__(self) -> None:
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, data: bytes) -> int:
        self.digest.update(data)
        self.size += len(data)
        return len(data)

    def hexdigest(self) -> str:
        return self.digest.hexdigest()


class BackupManager:
    def __init__(
        self,
        settings: Any,
        key_manager: KeyManager,
        vault_manager: VaultManager,
        db: Any,
        audit: Any | None = None,
    ) -> None:
        self.settings = settings
        self.key_manager = key_manager
        self.vaults = vault_manager
        self.db = db
        self.audit = audit

    # ------------------------------------------------------------------ outer
    @staticmethod
    def _kdf_params(header: dict[str, Any]) -> KDFParams:
        try:
            kdf = header["kdf"]
            salt = base64.b64decode(str(kdf["salt"]), validate=True)
            return KDFParams(
                salt=salt,
                time_cost=int(kdf["time_cost"]),
                memory_cost=int(kdf["memory_cost"]),
                parallelism=int(kdf["parallelism"]),
                hash_len=int(kdf.get("hash_len", 32)),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise BackupError("Uszkodzony nagłówek kopii zapasowej.") from exc

    @staticmethod
    def _read_outer(path: Path) -> tuple[dict[str, Any], int]:
        try:
            with open(path, "rb") as handle:
                raw = handle.read(OUTER.size)
                if len(raw) != OUTER.size:
                    raise BackupError("Plik nie jest kopią loockdoor.")
                magic, version, length = OUTER.unpack(raw)
                if magic != BACKUP_MAGIC or version != OUTER_VERSION:
                    raise BackupError("Nieobsługiwany format kopii zapasowej.")
                if not (0 < length <= MAX_OUTER_JSON):
                    raise BackupError("Uszkodzony nagłówek kopii zapasowej.")
                header_raw = handle.read(length)
                if len(header_raw) != length:
                    raise BackupError("Niekompletny nagłówek kopii zapasowej.")
                offset = OUTER.size + length
        except FileNotFoundError as exc:
            raise BackupError("Nie znaleziono pliku kopii zapasowej.") from exc
        except OSError as exc:
            raise BackupError("Nie można odczytać kopii zapasowej.") from exc
        try:
            header = json.loads(header_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupError("Uszkodzony nagłówek kopii zapasowej.") from exc
        if not isinstance(header, dict) or header.get("format") != BACKUP_VERSION:
            raise BackupError("Nieobsługiwany format kopii zapasowej.")
        return header, offset

    def _derive_key(self, header: dict[str, Any], passphrase: str) -> bytes:
        params = self._kdf_params(header)
        raw = derive_argon2id(passphrase, params)
        try:
            return derive_subkey(raw, BACKUP_ENC_INFO)
        finally:
            wipe(bytearray(raw))

    def _decrypt_container_to_tar(
        self, path: Path, passphrase: str, header: dict[str, Any] | None = None, offset: int = 0
    ) -> tuple[Path, dict[str, Any]]:
        if header is None:
            header, offset = self._read_outer(path)
        key = self._derive_key(header, passphrase)
        fd, tmp_name = tempfile.mkstemp(
            prefix="loockdoor-backup-", suffix=".tar", dir=str(self.settings.tmp_dir)
        )
        os.close(fd)
        tmp_path = Path(tmp_name)
        os.chmod(tmp_path, 0o600)
        try:
            with open(path, "rb") as src, open(tmp_path, "wb") as dst:
                src.seek(offset)
                try:
                    decrypt_stream(src, dst, key, context=b"kuba-vault/backup/v1")
                except IntegrityError as exc:
                    raise BackupPasswordError(
                        "Nieprawidłowe hasło kopii zapasowej lub kopia jest uszkodzona."
                    ) from exc
                dst.flush()
                os.fsync(dst.fileno())
        except BackupPasswordError:
            secure_unlink(tmp_path)
            raise
        except Exception:
            secure_unlink(tmp_path)
            raise
        finally:
            wipe(bytearray(key))
        return tmp_path, header

    # ----------------------------------------------------------------- create
    @staticmethod
    def _safe_member_name(name: str) -> bool:
        if not name or name.startswith("/") or "\\" in name:
            return False
        parts = name.split("/")
        return all(part not in {"", ".", ".."} for part in parts)

    def _collect_vaults(
        self, keyring: bytes | bytearray, vault_ids: Iterable[str] | None
    ) -> list[dict[str, Any]]:
        selected = set(vault_ids) if vault_ids else None
        vaults: list[dict[str, Any]] = []
        try:
            entries = sorted(self.settings.vaults_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise BackupError("Nie można odczytać katalogu sejfów.") from exc
        for entry in entries:
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            try:
                validate_vault_id(entry.name)
            except Exception:
                continue
            if selected is not None and entry.name not in selected:
                continue
            try:
                manifest = self.vaults._read_manifest(entry.name)  # noqa: SLF001
                vault_key = self.key_manager.unwrap_vault_key(
                    keyring, entry.name, manifest["wrapped_key"]
                )
                try:
                    meta = self.vaults._load_metadata(entry.name, vault_key)  # noqa: SLF001
                finally:
                    wipe(vault_key)
                vaults.append(
                    {
                        "id": entry.name,
                        "path": entry,
                        "name": str(meta.get("name", "Sejf")),
                        "created_at": str(manifest.get("created_at", "")),
                        "file_count": self.vaults._stats(meta)["file_count"],  # noqa: SLF001
                        "total_size": self.vaults._stats(meta)["total_size"],  # noqa: SLF001
                    }
                )
            except Exception as exc:
                raise BackupError("Nie można przygotować jednego z sejfów do kopii.") from exc
        if not vaults:
            raise BackupError("Brak sejfów do utworzenia kopii zapasowej.")
        return vaults

    def create_backup(
        self,
        passphrase: str,
        confirm: str | None = None,
        *,
        vault_ids: Iterable[str] | None = None,
        keyring: bytes | bytearray,
    ) -> BackupInfo:
        if len(passphrase) < self.settings.backup_min_passphrase:
            raise BackupError(
                f"Hasło kopii musi mieć co najmniej {self.settings.backup_min_passphrase} znaków."
            )
        if confirm is not None and passphrase != confirm:
            raise BackupError("Hasła kopii nie są identyczne.")
        if passphrase.strip() != passphrase:
            raise BackupError("Hasło kopii nie może zaczynać się ani kończyć spacją.")

        vaults = self._collect_vaults(keyring, vault_ids)
        salt = os.urandom(16)
        params = KDFParams(
            salt=salt,
            time_cost=self.settings.kdf_time_cost,
            memory_cost=self.settings.kdf_memory_cost,
            parallelism=self.settings.kdf_parallelism,
        )
        raw = derive_argon2id(passphrase, params)
        backup_key = None
        staging = Path(tempfile.mkdtemp(prefix="loockdoor-backup-", dir=str(self.settings.tmp_dir)))
        tar_path: Path | None = None
        final_path: Path | None = None
        try:
            os.chmod(staging, 0o700)
            backup_key = derive_subkey(raw, BACKUP_ENC_INFO)
            manifest: dict[str, Any] = {
                "format": 1,
                "created_at": utc_now_iso(),
                "app": "loockdoor",
                "app_version": self.settings.app_version if hasattr(self.settings, "app_version") else "1.0.0",
                "vaults": [],
                "files": {},
            }
            backup_id = uuid.uuid4().hex
            for info in vaults:
                vault_id = info["id"]
                manifest_v = self.vaults._read_manifest(vault_id)  # noqa: SLF001
                vault_key = self.key_manager.unwrap_vault_key(
                    keyring, vault_id, manifest_v["wrapped_key"]
                )
                try:
                    wrapped_backup = self.key_manager.wrap_backup_key(
                        backup_key, vault_id, vault_key
                    )
                finally:
                    wipe(vault_key)
                dest = staging / "vaults" / vault_id
                (dest / "blobs").mkdir(parents=True, exist_ok=True, mode=0o700)
                backup_vault_manifest = {
                    "format": VAULT_FORMAT,
                    "id": vault_id,
                    "created_at": info["created_at"],
                    "wrapped_key": wrapped_backup,
                }
                (dest / "vault.json").write_text(
                    json.dumps(backup_vault_manifest, indent=2, sort_keys=True),
                    encoding="utf-8",
                )
                os.chmod(dest / "vault.json", 0o600)
                shutil.copy2(self.vaults._metadata_path(vault_id), dest / "metadata.enc")  # noqa: SLF001
                os.chmod(dest / "metadata.enc", 0o600)
                source_blobs = self.vaults.vault_dir(vault_id) / "blobs"
                for blob in source_blobs.glob("*.enc"):
                    if blob.is_file():
                        shutil.copy2(blob, dest / "blobs" / blob.name)
                        os.chmod(dest / "blobs" / blob.name, 0o600)
                manifest["vaults"].append(
                    {
                        "id": vault_id,
                        "name": info["name"],
                        "created_at": info["created_at"],
                        "file_count": info["file_count"],
                        "total_size": info["total_size"],
                    }
                )

            # Hashe wszystkich plików w kolejności deterministycznej.
            for file_path in sorted(staging.rglob("*")):
                if not file_path.is_file():
                    continue
                rel = file_path.relative_to(staging).as_posix()
                if not self._safe_member_name(rel):
                    raise BackupError("Nieprawidłowa ścieżka w kopii zapasowej.")
                manifest["files"][rel] = {
                    "size": file_path.stat().st_size,
                    "sha256": self._file_sha256(file_path),
                }
            manifest_raw = json.dumps(manifest, ensure_ascii=False, sort_keys=True).encode("utf-8")

            tar_path = staging.parent / f"{staging.name}.tar"
            self._build_tar(staging, tar_path, manifest_raw)

            created = utc_now_iso()
            filename = f"loockdoor-{time.strftime('%Y%m%d-%H%M%S')}-{backup_id[:8]}.kvb"
            final_path = self.settings.backups_dir / filename
            self.settings.backups_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            header = {
                "format": BACKUP_VERSION,
                "created_at": created,
                "app": "loockdoor",
                "app_version": "1.0.0",
                "kdf": {
                    "name": "argon2id",
                    "salt": base64.b64encode(salt).decode("ascii"),
                    "time_cost": params.time_cost,
                    "memory_cost": params.memory_cost,
                    "parallelism": params.parallelism,
                    "hash_len": 32,
                },
                "chunk_size": self.settings.chunk_size,
            }
            header_raw = json.dumps(header, sort_keys=True).encode("utf-8")
            with atomic_output(final_path, mode=0o600) as out:
                out.write(OUTER.pack(BACKUP_MAGIC, OUTER_VERSION, len(header_raw)))
                out.write(header_raw)
                with open(tar_path, "rb") as src:
                    encrypt_stream(
                        src,
                        out,
                        backup_key,
                        chunk_size=self.settings.chunk_size,
                        context=b"kuba-vault/backup/v1",
                        total=tar_path.stat().st_size,
                    )
            sha256 = self._file_sha256(final_path)
            size = final_path.stat().st_size

            # Weryfikacja przed uznaniem kopii za poprawną.
            try:
                self.verify_backup(final_path, passphrase, deep=True)
            except Exception:
                secure_unlink(final_path, scrub=True)
                raise
            self.db.upsert_backup(
                backup_id=backup_id,
                filename=filename,
                created_at=created,
                size=size,
                sha256=sha256,
                vault_ids=[v["id"] for v in vaults],
                verified_at=utc_now_iso(),
            )
            if self.audit is not None:
                self.audit.record(
                    "backup.created",
                    details={
                        "vaults": len(vaults),
                        "size": size,
                        "verified": True,
                        "backup_id": backup_id,
                    },
                )
            return BackupInfo(
                id=backup_id,
                path=final_path,
                filename=filename,
                created_at=created,
                size=size,
                sha256=sha256,
                vaults=manifest["vaults"],
                verified=True,
                deep=True,
            )
        except BackupError:
            raise
        except Exception as exc:
            if self.audit is not None:
                self.audit.record(
                    "backup.failed",
                    severity="warning",
                    details={"reason": "creation", "error_code": type(exc).__name__[:40]},
                )
            raise BackupError("Nie udało się utworzyć kopii zapasowej.") from exc
        finally:
            if backup_key is not None:
                wipe(bytearray(backup_key))
            wipe(bytearray(raw))
            shutil.rmtree(staging, ignore_errors=True)
            if tar_path is not None:
                secure_unlink(tar_path)

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            while True:
                block = handle.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
        return digest.hexdigest()

    def _build_tar(self, staging: Path, tar_path: Path, manifest_raw: bytes) -> None:
        with tarfile.open(tar_path, "w", format=tarfile.PAX_FORMAT) as tar:
            info = tarfile.TarInfo("manifest.json")
            info.size = len(manifest_raw)
            info.mode = 0o600
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(manifest_raw))
            for file_path in sorted(staging.rglob("*")):
                if not file_path.is_file():
                    continue
                rel = file_path.relative_to(staging).as_posix()
                tar.add(file_path, arcname=rel, recursive=False)
        os.chmod(tar_path, 0o600)

    # ----------------------------------------------------------------- verify
    def _open_tar(self, tar_path: Path) -> tarfile.TarFile:
        try:
            tar = tarfile.open(tar_path, "r:")
        except tarfile.TarError as exc:
            raise BackupError("Uszkodzone archiwum kopii zapasowej.") from exc
        for member in tar.getmembers():
            if member.issym() or member.islnk() or member.isdev():
                tar.close()
                raise BackupError("Kopia zawiera niedozwolone wpisy.")
            if not self._safe_member_name(member.name):
                tar.close()
                raise BackupError("Kopia zawiera niebezpieczną ścieżkę.")
            if not (member.isfile() or member.isdir()):
                tar.close()
                raise BackupError("Kopia zawiera niedozwolony typ wpisu.")
        return tar

    @staticmethod
    def _read_member(tar: tarfile.TarFile, name: str, limit: int = 256 * 1024 * 1024) -> bytes:
        try:
            member = tar.getmember(name)
        except KeyError as exc:
            raise BackupError("Brak wymaganego pliku w kopii zapasowej.") from exc
        if not member.isfile() or member.size > limit:
            raise BackupError("Nieprawidłowy plik w kopii zapasowej.")
        handle = tar.extractfile(member)
        if handle is None:
            raise BackupError("Nie można odczytać pliku kopii zapasowej.")
        return handle.read()

    def verify_backup(
        self, path: str | Path, passphrase: str, *, deep: bool = True
    ) -> BackupInfo:
        path = Path(path)
        header, offset = self._read_outer(path)
        tar_path, _ = self._decrypt_container_to_tar(path, passphrase, header, offset)
        try:
            return self._verify_tar(path, tar_path, passphrase, header, deep=deep)
        finally:
            secure_unlink(tar_path)

    def _verify_tar(
        self,
        path: Path,
        tar_path: Path,
        passphrase: str,
        header: dict[str, Any],
        *,
        deep: bool,
    ) -> BackupInfo:
        tar = self._open_tar(tar_path)
        try:
            manifest_raw = self._read_member(tar, "manifest.json", MAX_OUTER_JSON * 8)
            try:
                manifest = json.loads(manifest_raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BackupError("Uszkodzony manifest kopii zapasowej.") from exc
            if not isinstance(manifest, dict) or manifest.get("format") != 1:
                raise BackupError("Nieobsługiwany manifest kopii zapasowej.")
            files = manifest.get("files")
            vaults_meta = manifest.get("vaults")
            if not isinstance(files, dict) or not isinstance(vaults_meta, list):
                raise BackupError("Uszkodzony manifest kopii zapasowej.")

            members = {
                member.name: member
                for member in tar.getmembers()
                if member.isfile() and member.name != "manifest.json"
            }
            if set(members) != set(files):
                raise BackupError("Zawartość kopii nie zgadza się z manifestem.")
            for name, meta in files.items():
                if not self._safe_member_name(name) or not isinstance(meta, dict):
                    raise BackupError("Nieprawidłowy wpis manifestu kopii.")
                member = members[name]
                digest = hashlib.sha256()
                handle = tar.extractfile(member)
                if handle is None:
                    raise BackupError("Nie można odczytać wpisu kopii.")
                while True:
                    block = handle.read(1024 * 1024)
                    if not block:
                        break
                    digest.update(block)
                if digest.hexdigest() != meta.get("sha256") or member.size != int(
                    meta.get("size", -1)
                ):
                    raise BackupError("Suma kontrolna kopii zapasowej jest nieprawidłowa.")

            backup_key = self._derive_key(header, passphrase)
            try:
                vault_infos: list[dict[str, Any]] = []
                for info in vaults_meta:
                    if not isinstance(info, dict):
                        raise BackupError("Nieprawidłowe metadane sejfu w kopii.")
                    vault_id = str(info.get("id", ""))
                    validate_vault_id(vault_id)
                    vault_manifest = json.loads(
                        self._read_member(tar, f"vaults/{vault_id}/vault.json").decode("utf-8")
                    )
                    vault_key = self.key_manager.unwrap_backup_key(
                        backup_key, vault_id, vault_manifest["wrapped_key"]
                    )
                    try:
                        metadata_raw = self._read_member(
                            tar, f"vaults/{vault_id}/metadata.enc"
                        )
                        try:
                            meta_raw = open_sealed(
                                derive_subkey(vault_key, METADATA_INFO),
                                metadata_raw,
                                aad=b"kv:metadata:v1:" + vault_id.encode("ascii"),
                            )
                            meta = json.loads(meta_raw.decode("utf-8"))
                        except (CryptoError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise BackupError("Uszkodzone metadane sejfu w kopii.") from exc
                        if (
                            not isinstance(meta, dict)
                            or meta.get("format") != METADATA_FORMAT
                            or meta.get("vault_id") != vault_id
                        ):
                            raise BackupError("Nieprawidłowe metadane sejfu w kopii.")
                        node_blobs = {
                            str(node.get("blob_id")): node
                            for node in meta.get("nodes", {}).values()
                            if node.get("type") == "file" and node.get("blob_id")
                        }
                        expected_blobs = {
                            f"vaults/{vault_id}/blobs/{blob_id}.enc" for blob_id in node_blobs
                        }
                        actual_blobs = {
                            name
                            for name in files
                            if name.startswith(f"vaults/{vault_id}/blobs/") and name.endswith(".enc")
                        }
                        if expected_blobs != actual_blobs:
                            raise BackupError("Brakuje plików lub są nadmiarowe pliki w kopii.")
                        if deep:
                            file_key = derive_subkey(vault_key, FILE_KEY_INFO)
                            for blob_id, node in node_blobs.items():
                                member = members.get(
                                    f"vaults/{vault_id}/blobs/{blob_id}.enc"
                                )
                                if member is None:
                                    raise BackupError("Brak pliku w kopii zapasowej.")
                                handle = tar.extractfile(member)
                                if handle is None:
                                    raise BackupError("Nie można odczytać pliku z kopii.")
                                sink = _HashSink()
                                decrypt_stream(handle, sink, file_key)
                                if sink.hexdigest() != node.get("sha256") or sink.size != int(
                                    node.get("size", -1)
                                ):
                                    raise BackupError(
                                        "Plik w kopii nie zgadza się z metadanymi."
                                    )
                        vault_infos.append(
                            {
                                "id": vault_id,
                                "name": str(meta.get("name", "Sejf")),
                                "created_at": info.get("created_at", ""),
                                "file_count": info.get("file_count", 0),
                                "total_size": info.get("total_size", 0),
                            }
                        )
                    finally:
                        wipe(vault_key)
            finally:
                wipe(bytearray(backup_key))

            stat = path.stat()
            verified = True
            if self.audit is not None:
                self.audit.record(
                    "backup.verified",
                    details={
                        "vaults": len(vault_infos),
                        "size": stat.st_size,
                        "verified": True,
                        "format": "kvb1",
                    },
                )
            return BackupInfo(
                id="",
                path=path,
                filename=path.name,
                created_at=str(header.get("created_at", "")),
                size=stat.st_size,
                sha256=self._file_sha256(path),
                vaults=vault_infos,
                verified=verified,
                deep=deep,
            )
        except BackupError:
            raise
        except (IntegrityError, CryptoError) as exc:
            raise BackupError("Kopia zapasowa jest uszkodzona lub hasło jest nieprawidłowe.") from exc
        except Exception as exc:
            raise BackupError("Nie można zweryfikować kopii zapasowej.") from exc
        finally:
            tar.close()

    # ---------------------------------------------------------------- restore
    def _existing_names(self, keyring: bytes | bytearray) -> set[str]:
        names: set[str] = set()
        try:
            for info in self.vaults.list_vaults(keyring):
                if not info.corrupted:
                    names.add(info.name.casefold())
        except Exception:
            pass
        return names

    @staticmethod
    def _unique_restore_name(name: str, existing: set[str]) -> str:
        clean = normalize_name(name)
        if clean.casefold() not in existing:
            existing.add(clean.casefold())
            return clean
        stem, suffix = clean, ""
        if "." in clean and not clean.startswith("."):
            stem, suffix = clean.rsplit(".", 1)
            suffix = "." + suffix
        for index in range(1, 1000):
            candidate = f"{stem} (przywrócony{'' if index == 1 else ' ' + str(index)}){suffix}"
            if len(candidate.encode("utf-8")) > 200:
                candidate = f"{stem[:100]} (przywrócony {index}){suffix}"
            if candidate.casefold() not in existing:
                existing.add(candidate.casefold())
                return candidate
        raise BackupError("Nie można nadać unikalnej nazwy przywracanemu sejfowi.")

    def restore_backup(
        self,
        path: str | Path,
        passphrase: str,
        keyring: bytes | bytearray,
        *,
        selected_ids: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        path = Path(path)
        header, offset = self._read_outer(path)
        # Pełna weryfikacja przed jakimkolwiek zapisem do magazynu.
        self.verify_backup(path, passphrase, deep=True)
        tar_path, _ = self._decrypt_container_to_tar(path, passphrase, header, offset)
        staging_root = Path(
            tempfile.mkdtemp(prefix="loockdoor-restore-", dir=str(self.settings.tmp_dir))
        )
        os.chmod(staging_root, 0o700)
        restored: list[dict[str, Any]] = []
        try:
            tar = self._open_tar(tar_path)
            try:
                manifest = json.loads(
                    self._read_member(tar, "manifest.json", MAX_OUTER_JSON * 8).decode("utf-8")
                )
                vaults_meta = {
                    str(item["id"]): item
                    for item in manifest.get("vaults", [])
                    if isinstance(item, dict) and item.get("id")
                }
                selected = set(selected_ids) if selected_ids else set(vaults_meta)
                backup_key = self._derive_key(header, passphrase)
                existing_names = self._existing_names(keyring)
                try:
                    for vault_id in selected:
                        if vault_id not in vaults_meta:
                            raise BackupError("Wybrany sejf nie istnieje w kopii.")
                        validate_vault_id(vault_id)
                        vault_manifest = json.loads(
                            self._read_member(
                                tar, f"vaults/{vault_id}/vault.json"
                            ).decode("utf-8")
                        )
                        vault_key = self.key_manager.unwrap_backup_key(
                            backup_key, vault_id, vault_manifest["wrapped_key"]
                        )
                        try:
                            metadata_bytes = self._read_member(
                                tar, f"vaults/{vault_id}/metadata.enc"
                            )
                            meta_raw = open_sealed(
                                derive_subkey(vault_key, METADATA_INFO),
                                metadata_bytes,
                                aad=b"kv:metadata:v1:" + vault_id.encode("ascii"),
                            )
                            meta = json.loads(meta_raw.decode("utf-8"))
                            old_name = str(meta.get("name", "Sejf"))
                            new_id = uuid.uuid4().hex
                            new_name = self._unique_restore_name(
                                f"{old_name}", existing_names
                            )
                            meta["vault_id"] = new_id
                            meta["name"] = new_name
                            meta["updated_at"] = utc_now_iso()
                            meta["revision"] = int(meta.get("revision", 0)) + 1
                            new_meta_blob = seal(
                                derive_subkey(vault_key, METADATA_INFO),
                                json.dumps(
                                    meta,
                                    ensure_ascii=False,
                                    separators=(",", ":"),
                                    sort_keys=True,
                                ).encode("utf-8"),
                                aad=b"kv:metadata:v1:" + new_id.encode("ascii"),
                            )
                            dest_staging = staging_root / f"restore-{new_id}"
                            (dest_staging / "blobs").mkdir(parents=True, exist_ok=True, mode=0o700)
                            (dest_staging / "metadata.enc").write_bytes(new_meta_blob)
                            os.chmod(dest_staging / "metadata.enc", 0o600)
                            for node in meta.get("nodes", {}).values():
                                if node.get("type") != "file":
                                    continue
                                blob_id = str(node.get("blob_id", ""))
                                if not blob_id:
                                    raise BackupError("Brak identyfikatora pliku w kopii.")
                                member = tar.getmember(
                                    f"vaults/{vault_id}/blobs/{blob_id}.enc"
                                )
                                target = dest_staging / "blobs" / f"{blob_id}.enc"
                                with tar.extractfile(member) as src, open(target, "wb") as out:
                                    shutil.copyfileobj(src, out, 1024 * 1024)
                                    out.flush()
                                    os.fsync(out.fileno())
                                os.chmod(target, 0o600)
                            new_manifest = {
                                "format": VAULT_FORMAT,
                                "id": new_id,
                                "created_at": utc_now_iso(),
                                "wrapped_key": self.key_manager.wrap_vault_key(
                                    keyring, new_id, vault_key
                                ),
                            }
                            (dest_staging / "vault.json").write_text(
                                json.dumps(new_manifest, indent=2, sort_keys=True),
                                encoding="utf-8",
                            )
                            os.chmod(dest_staging / "vault.json", 0o600)
                            final_dir = self.settings.vaults_dir / new_id
                            if final_dir.exists():
                                raise BackupError("Docelowy sejf już istnieje.")
                            os.replace(dest_staging, final_dir)
                            restored.append(
                                {
                                    "id": new_id,
                                    "name": new_name,
                                    "original_id": vault_id,
                                    "files": sum(
                                        1
                                        for n in meta.get("nodes", {}).values()
                                        if n.get("type") == "file" and not n.get("trashed_at")
                                    ),
                                }
                            )
                        finally:
                            wipe(vault_key)
                finally:
                    wipe(bytearray(backup_key))
            finally:
                tar.close()
        except BackupError:
            raise
        except Exception as exc:
            raise BackupError("Nie udało się przywrócić kopii zapasowej.") from exc
        finally:
            secure_unlink(tar_path)
            shutil.rmtree(staging_root, ignore_errors=True)
        if self.audit is not None and restored:
            self.audit.record(
                "backup.restored",
                details={"vaults": len(restored), "restored": True, "count": len(restored)},
            )
        return restored

    # ------------------------------------------------------------------- list
    def sync_registry(self) -> None:
        try:
            entries = list(self.settings.backups_dir.glob("*.kvb"))
        except OSError:
            return
        known = {record.filename for record in self.db.list_backups()}
        for path in entries:
            if path.name in known:
                continue
            try:
                stat = path.stat()
                self.db.upsert_backup(
                    backup_id=uuid.uuid4().hex,
                    filename=path.name,
                    created_at=utc_now_iso(),
                    size=stat.st_size,
                    sha256=self._file_sha256(path),
                    vault_ids=[],
                    verified_at=None,
                )
            except Exception:
                continue

    def get_backup_path(self, filename: str) -> Path:
        name = sanitize_download_name(filename, "kopia.kvb")
        if not name.endswith(".kvb"):
            raise BackupError("Nieprawidłowa nazwa kopii.")
        path = self.settings.backups_dir / name
        if not path.is_file():
            raise BackupError("Nie znaleziono kopii zapasowej.")
        return path
