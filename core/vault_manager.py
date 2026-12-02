"""Zarządzanie sejfami i ich zaszyfrowanymi metadanymi.

Struktura na dysku::

    instance/vaults/<32 hex>/
        vault.json        # id, data utworzenia, klucz sejfu owinięty keyringiem
        metadata.enc      # AES-256-GCM: nazwa sejfu + drzewo plików/folderów
        blobs/<32 hex>.enc

Nazwy plików i folderów nie występują w nazwach na dysku.  Blob ma losową
nazwę, a całe drzewo jest szyfrowane kluczem metadanych pochodnym od klucza
sejfu.  Każdy sejf ma niezależny, losowy klucz.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from core.encryption import (
    IntegrityError,
    CryptoError,
    derive_subkey,
    open_sealed,
    seal,
    wipe,
)
from core.key_manager import KeyManager, KeyManagerError
from core.security import (
    atomic_write_bytes,
    normalize_name,
    safe_join,
    utc_now_iso,
    validate_node_id,
    validate_vault_id,
)

VAULT_FORMAT = 1
METADATA_FORMAT = 1
METADATA_INFO = b"kuba-vault/metadata/v1"
FILE_KEY_INFO = b"kuba-vault/file-enc/v1"
MAX_METADATA_BYTES = 128 * 1024 * 1024
MAX_VAULT_NAME = 80


class VaultError(Exception):
    """Błąd sejfu z bezpiecznym komunikatem."""


class VaultNotFound(VaultError):
    pass


class VaultCorrupt(VaultError):
    pass


class VaultConflict(VaultError):
    pass


@dataclass(slots=True)
class VaultInfo:
    id: str
    name: str
    created_at: str
    updated_at: str
    file_count: int
    folder_count: int
    total_size: int
    locked: bool = True
    corrupted: bool = False


@dataclass(slots=True)
class VaultContext:
    id: str
    name: str
    path: Path
    key: bytearray
    meta: dict[str, Any]
    created_at: str = ""

    @property
    def blobs_dir(self) -> Path:
        return self.path / "blobs"

    @property
    def nodes(self) -> dict[str, dict[str, Any]]:
        return self.meta.get("nodes", {})

    def file_key(self) -> bytes:
        return derive_subkey(self.key, FILE_KEY_INFO)


@dataclass(slots=True)
class SearchResult:
    node: dict[str, Any]
    path: list[str]


class VaultManager:
    def __init__(self, settings: Any, key_manager: KeyManager, audit: Any | None = None) -> None:
        self.settings = settings
        self.key_manager = key_manager
        self.audit = audit
        self._locks: dict[str, threading.RLock] = {}
        self._locks_guard = threading.Lock()

    # ------------------------------------------------------------------ paths
    def _lock(self, vault_id: str) -> threading.RLock:
        with self._locks_guard:
            if vault_id not in self._locks:
                self._locks[vault_id] = threading.RLock()
            return self._locks[vault_id]

    def vault_dir(self, vault_id: str) -> Path:
        validate_vault_id(vault_id)
        return safe_join(self.settings.vaults_dir, vault_id)

    def blob_path(self, vault_id: str, blob_id: str) -> Path:
        from core.security import validate_blob_id

        validate_vault_id(vault_id)
        validate_blob_id(blob_id)
        return self.vault_dir(vault_id) / "blobs" / f"{blob_id}.enc"

    # --------------------------------------------------------------- manifest
    def _manifest_path(self, vault_id: str) -> Path:
        return self.vault_dir(vault_id) / "vault.json"

    def _metadata_path(self, vault_id: str) -> Path:
        return self.vault_dir(vault_id) / "metadata.enc"

    def _read_manifest(self, vault_id: str) -> dict[str, Any]:
        path = self._manifest_path(vault_id)
        try:
            data = json.loads(path.read_text("utf-8"))
        except FileNotFoundError as exc:
            raise VaultNotFound("Sejf nie istnieje.") from exc
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorrupt("Nie można odczytać manifestu sejfu.") from exc
        if not isinstance(data, dict):
            raise VaultCorrupt("Uszkodzony manifest sejfu.")
        if data.get("format") != VAULT_FORMAT or data.get("id") != vault_id:
            raise VaultCorrupt("Nieobsługiwany format sejfu.")
        if not isinstance(data.get("wrapped_key"), dict):
            raise VaultCorrupt("Brak klucza sejfu.")
        return data

    def _write_manifest(self, vault_id: str, data: dict[str, Any]) -> None:
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        atomic_write_bytes(self._manifest_path(vault_id), payload, 0o600)

    # --------------------------------------------------------------- metadata
    def _metadata_aad(self, vault_id: str) -> bytes:
        return b"kv:metadata:v1:" + vault_id.encode("ascii")

    def _metadata_key(self, key: bytes | bytearray) -> bytes:
        return derive_subkey(key, METADATA_INFO)

    def _load_metadata(self, vault_id: str, key: bytes | bytearray) -> dict[str, Any]:
        path = self._metadata_path(vault_id)
        try:
            size = path.stat().st_size
            if size <= 0 or size > MAX_METADATA_BYTES:
                raise VaultCorrupt("Nieprawidłowy rozmiar metadanych.")
            blob = path.read_bytes()
        except FileNotFoundError as exc:
            raise VaultCorrupt("Brak metadanych sejfu.") from exc
        except OSError as exc:
            raise VaultCorrupt("Nie można odczytać metadanych sejfu.") from exc
        try:
            raw = open_sealed(
                self._metadata_key(key), blob, aad=self._metadata_aad(vault_id)
            )
        except CryptoError as exc:
            raise VaultCorrupt(
                "Nie można odszyfrować metadanych sejfu. Klucz jest nieprawidłowy lub dane są uszkodzone."
            ) from exc
        try:
            meta = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorrupt("Uszkodzone metadane sejfu.") from exc
        if (
            not isinstance(meta, dict)
            or meta.get("format") != METADATA_FORMAT
            or meta.get("vault_id") != vault_id
            or not isinstance(meta.get("nodes"), dict)
        ):
            raise VaultCorrupt("Nieobsługiwany format metadanych sejfu.")
        if not isinstance(meta.get("name"), str):
            raise VaultCorrupt("Brak nazwy sejfu.")
        return meta

    def _save_metadata(self, ctx: VaultContext) -> None:
        meta = ctx.meta
        meta["revision"] = int(meta.get("revision", 0)) + 1
        meta["updated_at"] = utc_now_iso()
        payload = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        if len(payload) > MAX_METADATA_BYTES:
            raise VaultError("Metadane sejfu są zbyt duże.")
        blob = seal(
            self._metadata_key(ctx.key),
            payload,
            aad=self._metadata_aad(ctx.id),
        )
        atomic_write_bytes(self._metadata_path(ctx.id), blob, 0o600)
        ctx.name = meta.get("name", ctx.name)

    # ---------------------------------------------------------------- creation
    def create_vault(self, name: str, keyring: bytes | bytearray) -> VaultInfo:
        clean_name = normalize_name(name)
        if len(clean_name) > MAX_VAULT_NAME:
            raise VaultError("Nazwa sejfu jest zbyt długa.")
        vault_id = uuid.uuid4().hex
        vault_key = bytearray(os.urandom(32))
        created = utc_now_iso()
        meta = {
            "format": METADATA_FORMAT,
            "vault_id": vault_id,
            "name": clean_name,
            "created_at": created,
            "updated_at": created,
            "revision": 0,
            "nodes": {},
        }
        staging = self.settings.vaults_dir / f".new-{uuid.uuid4().hex}"
        staging.mkdir(parents=True, exist_ok=False, mode=0o700)
        try:
            (staging / "blobs").mkdir(parents=True, exist_ok=True, mode=0o700)
            ctx = VaultContext(
                id=vault_id,
                name=clean_name,
                path=staging,
                key=vault_key,
                meta=meta,
                created_at=created,
            )
            # Metadane są szyfrowane pod docelowym id, mimo że katalog jest tymczasowy.
            blob = seal(
                self._metadata_key(vault_key),
                json.dumps(meta, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
                    "utf-8"
                ),
                aad=self._metadata_aad(vault_id),
            )
            atomic_write_bytes(staging / "metadata.enc", blob, 0o600)
            manifest = {
                "format": VAULT_FORMAT,
                "id": vault_id,
                "created_at": created,
                "wrapped_key": self.key_manager.wrap_vault_key(
                    keyring, vault_id, vault_key
                ),
            }
            atomic_write_bytes(
                staging / "vault.json",
                json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
                0o600,
            )
            final = self.vault_dir(vault_id)
            if final.exists():
                raise VaultConflict("Sejf o tym identyfikatorze już istnieje.")
            os.replace(staging, final)
            try:
                os.chmod(final, 0o700)
            except OSError:
                pass
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            wipe(vault_key)
            raise
        info = VaultInfo(
            id=vault_id,
            name=clean_name,
            created_at=created,
            updated_at=created,
            file_count=0,
            folder_count=0,
            total_size=0,
            locked=True,
        )
        if self.audit is not None:
            self.audit.record("vault.created", vault_id=vault_id, details={"count": 1})
        wipe(vault_key)
        return info

    # ------------------------------------------------------------------- open
    def open_vault(self, vault_id: str, keyring: bytes | bytearray) -> VaultContext:
        validate_vault_id(vault_id)
        manifest = self._read_manifest(vault_id)
        try:
            key = self.key_manager.unwrap_vault_key(
                keyring, vault_id, manifest["wrapped_key"]
            )
        except KeyManagerError as exc:
            raise VaultCorrupt("Nie można odszyfrować klucza sejfu.") from exc
        try:
            meta = self._load_metadata(vault_id, key)
        except Exception:
            wipe(key)
            raise
        return VaultContext(
            id=vault_id,
            name=meta.get("name", "Sejf"),
            path=self.vault_dir(vault_id),
            key=key,
            meta=meta,
            created_at=str(manifest.get("created_at", "")),
        )

    def load_with_key(self, vault_id: str, key: bytes | bytearray) -> VaultContext:
        validate_vault_id(vault_id)
        manifest = self._read_manifest(vault_id)
        meta = self._load_metadata(vault_id, key)
        return VaultContext(
            id=vault_id,
            name=meta.get("name", "Sejf"),
            path=self.vault_dir(vault_id),
            key=bytearray(key),
            meta=meta,
            created_at=str(manifest.get("created_at", "")),
        )

    def unlock_key(self, vault_id: str, keyring: bytes | bytearray) -> bytearray:
        validate_vault_id(vault_id)
        manifest = self._read_manifest(vault_id)
        try:
            return self.key_manager.unwrap_vault_key(
                keyring, vault_id, manifest["wrapped_key"]
            )
        except KeyManagerError as exc:
            raise VaultCorrupt("Nie można odszyfrować klucza sejfu.") from exc

    # ------------------------------------------------------------------- list
    def list_vaults(
        self, keyring: bytes | bytearray, unlocked_ids: Iterable[str] = ()
    ) -> list[VaultInfo]:
        unlocked = set(unlocked_ids)
        infos: list[VaultInfo] = []
        try:
            entries = list(self.settings.vaults_dir.iterdir())
        except OSError:
            return infos
        for entry in entries:
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            if len(entry.name) != 32:
                continue
            try:
                validate_vault_id(entry.name)
            except Exception:
                continue
            try:
                manifest = self._read_manifest(entry.name)
                key = self.key_manager.unwrap_vault_key(
                    keyring, entry.name, manifest["wrapped_key"]
                )
                try:
                    meta = self._load_metadata(entry.name, key)
                    stats = self._stats(meta)
                    infos.append(
                        VaultInfo(
                            id=entry.name,
                            name=str(meta.get("name", "Sejf")),
                            created_at=str(manifest.get("created_at", "")),
                            updated_at=str(meta.get("updated_at", "")),
                            file_count=stats["file_count"],
                            folder_count=stats["folder_count"],
                            total_size=stats["total_size"],
                            locked=entry.name not in unlocked,
                            corrupted=False,
                        )
                    )
                finally:
                    wipe(key)
            except Exception:
                infos.append(
                    VaultInfo(
                        id=entry.name,
                        name="Sejf uszkodzony",
                        created_at="",
                        updated_at="",
                        file_count=0,
                        folder_count=0,
                        total_size=0,
                        locked=True,
                        corrupted=True,
                    )
                )
        infos.sort(key=lambda item: (item.created_at, item.name.casefold()))
        return infos

    # ------------------------------------------------------------------ stats
    @staticmethod
    def _hidden_ids(meta: dict[str, Any]) -> set[str]:
        nodes: dict[str, dict[str, Any]] = meta.get("nodes", {})
        children: dict[str | None, list[str]] = {}
        roots: list[str] = []
        for node_id, node in nodes.items():
            parent = node.get("parent_id")
            children.setdefault(parent, []).append(node_id)
            if node.get("trashed_at"):
                roots.append(node_id)
        hidden: set[str] = set()
        queue = list(roots)
        while queue:
            current = queue.pop()
            if current in hidden:
                continue
            hidden.add(current)
            queue.extend(children.get(current, ()))
        return hidden

    @classmethod
    def _stats(cls, meta: dict[str, Any]) -> dict[str, int]:
        hidden = cls._hidden_ids(meta)
        file_count = folder_count = total_size = 0
        for node_id, node in meta.get("nodes", {}).items():
            if node_id in hidden:
                continue
            if node.get("type") == "dir":
                folder_count += 1
            elif node.get("type") == "file":
                file_count += 1
                try:
                    total_size += int(node.get("size", 0))
                except (TypeError, ValueError):
                    pass
        return {
            "file_count": file_count,
            "folder_count": folder_count,
            "total_size": total_size,
        }

    def stats(self, ctx: VaultContext) -> dict[str, int]:
        return self._stats(ctx.meta)

    # ------------------------------------------------------------------ nodes
    def _get_node(self, meta: dict[str, Any], node_id: str) -> dict[str, Any]:
        validate_node_id(node_id)
        node = meta.get("nodes", {}).get(node_id)
        if not isinstance(node, dict):
            raise VaultNotFound("Element nie istnieje.")
        return node

    def _is_trashed(self, meta: dict[str, Any], node_id: str | None) -> bool:
        nodes = meta.get("nodes", {})
        seen = 0
        current = node_id
        while current:
            node = nodes.get(current)
            if not isinstance(node, dict):
                return True
            if node.get("trashed_at"):
                return True
            current = node.get("parent_id")
            seen += 1
            if seen > 200:
                return True
        return False

    def _validate_parent(self, meta: dict[str, Any], parent_id: str | None) -> None:
        if parent_id is None:
            return
        parent = self._get_node(meta, parent_id)
        if parent.get("type") != "dir":
            raise VaultError("Element nadrzędny nie jest folderem.")
        if self._is_trashed(meta, parent_id):
            raise VaultError("Folder nadrzędny znajduje się w koszu.")

    def _name_taken(
        self, meta: dict[str, Any], parent_id: str | None, name: str, exclude: str | None = None
    ) -> bool:
        folded = name.casefold()
        for node_id, node in meta.get("nodes", {}).items():
            if node_id == exclude:
                continue
            if node.get("parent_id") != parent_id:
                continue
            if node.get("trashed_at"):
                continue
            if str(node.get("name", "")).casefold() == folded:
                return True
        return False

    def _unique_name(
        self, meta: dict[str, Any], parent_id: str | None, desired: str
    ) -> str:
        if not self._name_taken(meta, parent_id, desired):
            return desired
        stem = desired
        suffix = ""
        if "." in desired and not desired.startswith("."):
            stem, suffix = desired.rsplit(".", 1)
            suffix = "." + suffix
        for index in range(1, 1000):
            candidate = f"{stem} ({index}){suffix}"
            if len(candidate.encode("utf-8")) > 200:
                candidate = f"{stem[:120]} ({index}){suffix}"
            if not self._name_taken(meta, parent_id, candidate):
                return candidate
        raise VaultConflict("Nie można znaleźć unikalnej nazwy.")

    def children(self, ctx: VaultContext, parent_id: str | None = None) -> list[dict[str, Any]]:
        if parent_id is not None:
            parent = self._get_node(ctx.meta, parent_id)
            if parent.get("type") != "dir":
                raise VaultError("To nie jest folder.")
        result = []
        hidden = self._hidden_ids(ctx.meta)
        for node_id, node in ctx.meta.get("nodes", {}).items():
            if node.get("parent_id") != parent_id or node_id in hidden:
                continue
            result.append(node)
        result.sort(key=lambda n: (0 if n.get("type") == "dir" else 1, str(n.get("name", "")).casefold()))
        return result

    def breadcrumbs(self, ctx: VaultContext, folder_id: str | None) -> list[dict[str, Any]]:
        trail: list[dict[str, Any]] = []
        current = folder_id
        seen: set[str] = set()
        while current:
            if current in seen:
                raise VaultCorrupt("Wykryto cykl w drzewie folderów.")
            seen.add(current)
            node = self._get_node(ctx.meta, current)
            trail.append(node)
            current = node.get("parent_id")
        trail.reverse()
        return trail

    def folder_options(
        self, ctx: VaultContext, *, exclude_subtree: str | None = None
    ) -> list[dict[str, Any]]:
        hidden = self._hidden_ids(ctx.meta)
        excluded: set[str] = set()
        if exclude_subtree:
            excluded.add(exclude_subtree)
            stack = [exclude_subtree]
            while stack:
                current = stack.pop()
                for node_id, node in ctx.meta.get("nodes", {}).items():
                    if node.get("parent_id") == current:
                        excluded.add(node_id)
                        stack.append(node_id)
        options = [{"id": None, "name": "Sejf (katalog główny)", "depth": 0}]
        folders = [
            node
            for node_id, node in ctx.meta.get("nodes", {}).items()
            if node.get("type") == "dir" and node_id not in hidden and node_id not in excluded
        ]
        for node in sorted(folders, key=lambda n: str(n.get("name", "")).casefold()):
            depth = 0
            parent = node.get("parent_id")
            seen = 0
            while parent and seen < 200:
                depth += 1
                parent_node = ctx.meta.get("nodes", {}).get(parent)
                parent = parent_node.get("parent_id") if parent_node else None
                seen += 1
            options.append(
                {"id": node["id"], "name": node.get("name", ""), "depth": depth}
            )
        return options

    def create_folder(
        self, vault_id: str, key: bytes | bytearray, parent_id: str | None, name: str
    ) -> dict[str, Any]:
        clean = normalize_name(name)
        if len(clean) > 200:
            raise VaultError("Nazwa folderu jest zbyt długa.")
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                self._validate_parent(ctx.meta, parent_id)
                if self._name_taken(ctx.meta, parent_id, clean):
                    raise VaultConflict("Element o tej nazwie już istnieje.")
                now = utc_now_iso()
                node = {
                    "id": uuid.uuid4().hex,
                    "parent_id": parent_id,
                    "name": clean,
                    "type": "dir",
                    "size": 0,
                    "created_at": now,
                    "modified_at": now,
                    "trashed_at": None,
                    "blob_id": None,
                    "sha256": None,
                }
                ctx.meta.setdefault("nodes", {})[node["id"]] = node
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record(
                "folder.created", vault_id=vault_id, details={"node_type": "dir", "count": 1}
            )
        return node

    def ensure_folder(
        self, vault_id: str, key: bytes | bytearray, parent_id: str | None, name: str
    ) -> str:
        clean = normalize_name(name)
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                self._validate_parent(ctx.meta, parent_id)
                for node_id, node in ctx.meta.get("nodes", {}).items():
                    if (
                        node.get("parent_id") == parent_id
                        and node.get("type") == "dir"
                        and not node.get("trashed_at")
                        and str(node.get("name", "")).casefold() == clean.casefold()
                    ):
                        return node_id
                if self._name_taken(ctx.meta, parent_id, clean):
                    raise VaultConflict("Nazwa jest zajęta przez plik.")
                now = utc_now_iso()
                new_id = uuid.uuid4().hex
                ctx.meta.setdefault("nodes", {})[new_id] = {
                    "id": new_id,
                    "parent_id": parent_id,
                    "name": clean,
                    "type": "dir",
                    "size": 0,
                    "created_at": now,
                    "modified_at": now,
                    "trashed_at": None,
                    "blob_id": None,
                    "sha256": None,
                }
                self._save_metadata(ctx)
                return new_id
            finally:
                wipe(ctx.key)

    def add_file_node(
        self,
        vault_id: str,
        key: bytes | bytearray,
        *,
        parent_id: str | None,
        name: str,
        blob_id: str,
        size: int,
        sha256: str,
        unique_name: bool = True,
    ) -> dict[str, Any]:
        from core.security import validate_blob_id

        validate_blob_id(blob_id)
        clean = normalize_name(name)
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                self._validate_parent(ctx.meta, parent_id)
                if unique_name:
                    clean = self._unique_name(ctx.meta, parent_id, clean)
                elif self._name_taken(ctx.meta, parent_id, clean):
                    raise VaultConflict("Element o tej nazwie już istnieje.")
                now = utc_now_iso()
                node = {
                    "id": uuid.uuid4().hex,
                    "parent_id": parent_id,
                    "name": clean,
                    "type": "file",
                    "size": int(size),
                    "created_at": now,
                    "modified_at": now,
                    "trashed_at": None,
                    "blob_id": blob_id,
                    "sha256": sha256,
                }
                ctx.meta.setdefault("nodes", {})[node["id"]] = node
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record(
                "file.imported",
                vault_id=vault_id,
                details={"node_type": "file", "count": 1, "size": int(size)},
            )
        return node

    def rename_node(
        self, vault_id: str, key: bytes | bytearray, node_id: str, new_name: str
    ) -> dict[str, Any]:
        clean = normalize_name(new_name)
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                node = self._get_node(ctx.meta, node_id)
                if self._is_trashed(ctx.meta, node_id):
                    raise VaultError("Element znajduje się w koszu.")
                parent = node.get("parent_id")
                if self._name_taken(ctx.meta, parent, clean, exclude=node_id):
                    raise VaultConflict("Element o tej nazwie już istnieje.")
                old_name = node.get("name")
                node["name"] = clean
                node["modified_at"] = utc_now_iso()
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record("node.renamed", vault_id=vault_id, details={"count": 1})
        return node

    def move_node(
        self,
        vault_id: str,
        key: bytes | bytearray,
        node_id: str,
        target_parent: str | None,
    ) -> dict[str, Any]:
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                node = self._get_node(ctx.meta, node_id)
                if self._is_trashed(ctx.meta, node_id):
                    raise VaultError("Element znajduje się w koszu.")
                if target_parent == node_id:
                    raise VaultError("Nie można przenieść folderu do samego siebie.")
                self._validate_parent(ctx.meta, target_parent)
                if node.get("type") == "dir" and target_parent:
                    current = target_parent
                    seen = 0
                    while current:
                        if current == node_id:
                            raise VaultError("Nie można przenieść folderu do jego podfolderu.")
                        parent_node = ctx.meta.get("nodes", {}).get(current)
                        current = parent_node.get("parent_id") if parent_node else None
                        seen += 1
                        if seen > 200:
                            raise VaultCorrupt("Wykryto cykl w drzewie folderów.")
                if self._name_taken(
                    ctx.meta, target_parent, str(node.get("name", "")), exclude=node_id
                ):
                    raise VaultConflict("W folderze docelowym istnieje element o tej nazwie.")
                node["parent_id"] = target_parent
                node["modified_at"] = utc_now_iso()
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record("node.moved", vault_id=vault_id, details={"count": 1})
        return node

    # ------------------------------------------------------------------ trash
    def trash_node(self, vault_id: str, key: bytes | bytearray, node_id: str) -> None:
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                node = self._get_node(ctx.meta, node_id)
                if self._is_trashed(ctx.meta, node_id):
                    raise VaultError("Element już znajduje się w koszu.")
                node["trashed_at"] = utc_now_iso()
                node["trash_parent_id"] = node.get("parent_id")
                node["modified_at"] = utc_now_iso()
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record("node.trashed", vault_id=vault_id, details={"count": 1})

    def trash_roots(self, ctx: VaultContext) -> list[dict[str, Any]]:
        return sorted(
            [node for node in ctx.meta.get("nodes", {}).values() if node.get("trashed_at")],
            key=lambda n: str(n.get("trashed_at", "")),
            reverse=True,
        )

    def restore_node(self, vault_id: str, key: bytes | bytearray, node_id: str) -> dict[str, Any]:
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                node = self._get_node(ctx.meta, node_id)
                if not node.get("trashed_at"):
                    raise VaultError("Element nie znajduje się w koszu.")
                parent = node.get("trash_parent_id", node.get("parent_id"))
                if parent:
                    parent_node = ctx.meta.get("nodes", {}).get(parent)
                    if not parent_node or self._is_trashed(ctx.meta, parent):
                        parent = None
                if self._name_taken(ctx.meta, parent, str(node.get("name", "")), exclude=node_id):
                    raise VaultConflict("W folderze docelowym istnieje już element o tej nazwie.")
                node["parent_id"] = parent
                node["trashed_at"] = None
                node.pop("trash_parent_id", None)
                node["modified_at"] = utc_now_iso()
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record("node.restored", vault_id=vault_id, details={"count": 1})
        return node

    def purge_node(self, vault_id: str, key: bytes | bytearray, node_id: str) -> int:
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                node = self._get_node(ctx.meta, node_id)
                if not node.get("trashed_at"):
                    raise VaultError("Trwale usunąć można tylko element z kosza.")
                ids = self._subtree_ids(ctx.meta, node_id)
                blobs = [
                    ctx.meta["nodes"][item]["blob_id"]
                    for item in ids
                    if ctx.meta["nodes"][item].get("type") == "file"
                ]
                for item in ids:
                    ctx.meta.get("nodes", {}).pop(item, None)
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        for blob_id in blobs:
            self._delete_blob(vault_id, blob_id)
        if self.audit is not None:
            self.audit.record(
                "node.purged", vault_id=vault_id, details={"count": len(ids)}
            )
        return len(ids)

    def purge_all_trash(self, vault_id: str, key: bytes | bytearray) -> int:
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                roots = [n["id"] for n in ctx.meta.get("nodes", {}).values() if n.get("trashed_at")]
                ids: set[str] = set()
                for root in roots:
                    ids.update(self._subtree_ids(ctx.meta, root))
                blobs = [
                    ctx.meta["nodes"][item]["blob_id"]
                    for item in ids
                    if ctx.meta["nodes"][item].get("type") == "file"
                ]
                for item in ids:
                    ctx.meta.get("nodes", {}).pop(item, None)
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        for blob_id in blobs:
            self._delete_blob(vault_id, blob_id)
        if self.audit is not None and ids:
            self.audit.record("node.purged", vault_id=vault_id, details={"count": len(ids)})
        return len(ids)

    @staticmethod
    def _subtree_ids(meta: dict[str, Any], root_id: str) -> set[str]:
        ids: set[str] = set()
        stack = [root_id]
        while stack:
            current = stack.pop()
            if current in ids:
                continue
            ids.add(current)
            for node_id, node in meta.get("nodes", {}).items():
                if node.get("parent_id") == current:
                    stack.append(node_id)
        return ids

    def _delete_blob(self, vault_id: str, blob_id: str | None) -> None:
        if not blob_id:
            return
        try:
            self.blob_path(vault_id, blob_id).unlink(missing_ok=True)
        except (OSError, Exception):
            pass

    # ----------------------------------------------------------------- search
    def search(
        self,
        ctx: VaultContext,
        query: str,
        *,
        node_type: str | None = None,
        min_size: int | None = None,
        max_size: int | None = None,
    ) -> list[SearchResult]:
        hidden = self._hidden_ids(ctx.meta)
        needle = query.casefold().strip()
        results: list[SearchResult] = []
        for node_id, node in ctx.meta.get("nodes", {}).items():
            if node_id in hidden:
                continue
            if node_type in {"file", "dir"} and node.get("type") != node_type:
                continue
            size = int(node.get("size", 0) or 0)
            if min_size is not None and size < min_size:
                continue
            if max_size is not None and size > max_size:
                continue
            if needle and needle not in str(node.get("name", "")).casefold():
                continue
            path: list[str] = []
            parent = node.get("parent_id")
            seen = 0
            while parent and seen < 200:
                parent_node = ctx.meta.get("nodes", {}).get(parent)
                if not parent_node:
                    break
                path.append(str(parent_node.get("name", "")))
                parent = parent_node.get("parent_id")
                seen += 1
            path.reverse()
            results.append(SearchResult(node=node, path=path))
        results.sort(key=lambda r: str(r.node.get("name", "")).casefold())
        return results

    def get_node(self, ctx: VaultContext, node_id: str) -> dict[str, Any]:
        node = self._get_node(ctx.meta, node_id)
        if self._is_trashed(ctx.meta, node_id):
            raise VaultNotFound("Element znajduje się w koszu.")
        return node

    def rename_vault(self, vault_id: str, key: bytes | bytearray, name: str) -> None:
        clean = normalize_name(name)
        if len(clean) > MAX_VAULT_NAME:
            raise VaultError("Nazwa sejfu jest zbyt długa.")
        with self._lock(vault_id):
            ctx = self.load_with_key(vault_id, key)
            try:
                ctx.meta["name"] = clean
                self._save_metadata(ctx)
            finally:
                wipe(ctx.key)
        if self.audit is not None:
            self.audit.record("vault.renamed", vault_id=vault_id, details={"count": 1})

    # ---------------------------------------------------------------- cleanup
    def cleanup_orphan_blobs(self, ctx: VaultContext) -> int:
        referenced = {
            str(node.get("blob_id"))
            for node in ctx.meta.get("nodes", {}).values()
            if node.get("type") == "file" and node.get("blob_id")
        }
        removed = 0
        try:
            entries = list(ctx.blobs_dir.iterdir())
        except OSError:
            return 0
        for entry in entries:
            if not entry.is_file() or entry.suffix != ".enc":
                continue
            blob_id = entry.stem
            if blob_id not in referenced:
                try:
                    entry.unlink()
                    removed += 1
                except OSError:
                    pass
        return removed
