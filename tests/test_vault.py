"""Testy sejfów, zaszyfrowanych metadanych i operacji na plikach."""

from __future__ import annotations

import io
import os
import uuid
from pathlib import Path

import pytest

from core.encryption import IntegrityError, wipe
from core.file_manager import FileManager
from core.key_manager import KeyManager, KeyManagerError
from core.security import PathValidationError, normalize_name
from core.vault_manager import (
    VaultConflict,
    VaultCorrupt,
    VaultError,
    VaultManager,
    VaultNotFound,
)
from database.database import Database
from logs.audit import AuditLog
from tests.conftest import TEST_PASSWORD


@pytest.fixture
def kit(settings):
    db = Database(settings.db_path)
    db.initialize()
    audit = AuditLog(db)
    keys = KeyManager(settings)
    keyring = keys.create_master(TEST_PASSWORD, TEST_PASSWORD)
    vaults = VaultManager(settings, keys, audit=audit)
    files = FileManager(settings, vaults, audit=audit)
    yield {
        "settings": settings,
        "db": db,
        "keys": keys,
        "keyring": keyring,
        "vaults": vaults,
        "files": files,
    }
    wipe(keyring)


def open_ctx(kit, vault_id):
    key = kit["vaults"].unlock_key(vault_id, kit["keyring"])
    try:
        return kit["vaults"].load_with_key(vault_id, key)
    finally:
        wipe(key)


def test_vault_creation_hides_names_on_disk(kit):
    info = kit["vaults"].create_vault("Tajne dokumenty", kit["keyring"])
    assert len(info.id) == 32
    vault_dir = kit["settings"].vaults_dir / info.id
    assert vault_dir.is_dir()
    metadata = (vault_dir / "metadata.enc").read_bytes()
    assert "Tajne dokumenty".encode() not in metadata
    ctx = open_ctx(kit, info.id)
    try:
        node = kit["files"].import_upload(
            ctx, io.BytesIO(b"bardzo tajna tresc"), "umowa.txt", parent_id=None
        )
        blob = kit["vaults"].blob_path(ctx.id, node.blob_id)
        raw = blob.read_bytes()
        assert b"bardzo tajna tresc" not in raw
        assert "umowa.txt".encode() not in raw
        assert blob.name.endswith(".enc")
        assert len(blob.stem) == 32
        assert "umowa.txt".encode() not in (vault_dir / "metadata.enc").read_bytes()
    finally:
        wipe(ctx.key)


def test_file_roundtrip_and_integrity(kit):
    info = kit["vaults"].create_vault("Pliki", kit["keyring"])
    ctx = open_ctx(kit, info.id)
    payload = os.urandom(70_000)
    try:
        node = kit["files"].import_upload(
            ctx, io.BytesIO(payload), "dane.bin", parent_id=None
        )
        assert node.size == len(payload)
        ctx = open_ctx(kit, info.id)
        loaded = kit["vaults"].get_node(ctx, node.node["id"])
        plan = kit["files"].prepare_download(ctx, loaded)
        assert plan.kind == "stream"
        assert b"".join(plan.chunks) == payload
        result = kit["files"].verify_vault(ctx)
        assert result["ok"] is True
        assert result["checked"] == 1
    finally:
        wipe(ctx.key)


def test_folder_tree_rename_move_trash_restore(kit):
    info = kit["vaults"].create_vault("Drzewo", kit["keyring"])
    ctx = open_ctx(kit, info.id)
    try:
        folder = kit["vaults"].create_folder(info.id, ctx.key, None, "Dokumenty")
        sub = kit["vaults"].create_folder(info.id, ctx.key, folder["id"], "Umowy")
        node = kit["files"].import_upload(
            ctx, io.BytesIO(b"abc"), "umowa.pdf", parent_id=sub["id"]
        ).node
        ctx = open_ctx(kit, info.id)
        assert [n["name"] for n in kit["vaults"].children(ctx, folder["id"])] == ["Umowy"]
        assert [n["name"] for n in kit["vaults"].children(ctx, sub["id"])] == ["umowa.pdf"]
        crumbs = kit["vaults"].breadcrumbs(ctx, sub["id"])
        assert [c["name"] for c in crumbs] == ["Dokumenty", "Umowy"]

        kit["vaults"].rename_node(info.id, ctx.key, node["id"], "umowa-2026.pdf")
        ctx = open_ctx(kit, info.id)
        renamed = kit["vaults"].get_node(ctx, node["id"])
        assert renamed["name"] == "umowa-2026.pdf"

        target = kit["vaults"].create_folder(info.id, ctx.key, None, "Archiwum")
        kit["vaults"].move_node(info.id, ctx.key, node["id"], target["id"])
        ctx = open_ctx(kit, info.id)
        assert [n["name"] for n in kit["vaults"].children(ctx, target["id"])] == [
            "umowa-2026.pdf"
        ]

        kit["vaults"].trash_node(info.id, ctx.key, sub["id"])
        ctx = open_ctx(kit, info.id)
        assert kit["vaults"].children(ctx, folder["id"]) == []
        trash = kit["vaults"].trash_roots(ctx)
        assert any(item["id"] == sub["id"] for item in trash)

        kit["vaults"].restore_node(info.id, ctx.key, sub["id"])
        ctx = open_ctx(kit, info.id)
        assert [n["name"] for n in kit["vaults"].children(ctx, folder["id"])] == ["Umowy"]

        blob_id = renamed["blob_id"]
        blob_path = kit["vaults"].blob_path(info.id, blob_id)
        assert blob_path.exists()
        kit["vaults"].trash_node(info.id, ctx.key, target["id"])
        kit["vaults"].purge_node(info.id, ctx.key, target["id"])
        assert not blob_path.exists()
        ctx = open_ctx(kit, info.id)
        with pytest.raises(VaultNotFound):
            kit["vaults"].get_node(ctx, node["id"])
    finally:
        wipe(ctx.key)


def test_unique_names_and_conflicts(kit):
    info = kit["vaults"].create_vault("Nazwy", kit["keyring"])
    ctx = open_ctx(kit, info.id)
    try:
        first = kit["files"].import_upload(ctx, io.BytesIO(b"1"), "raport.txt", parent_id=None)
        second = kit["files"].import_upload(ctx, io.BytesIO(b"2"), "raport.txt", parent_id=None)
        assert first.node["name"] == "raport.txt"
        assert second.node["name"] == "raport (1).txt"
        with pytest.raises(VaultConflict):
            kit["vaults"].create_folder(info.id, ctx.key, None, "RAPORT.TXT")
    finally:
        wipe(ctx.key)


def test_multi_vault_key_isolation(kit):
    first = kit["vaults"].create_vault("Pierwszy", kit["keyring"])
    second = kit["vaults"].create_vault("Drugi", kit["keyring"])
    key_a = kit["vaults"].unlock_key(first.id, kit["keyring"])
    key_b = kit["vaults"].unlock_key(second.id, kit["keyring"])
    try:
        assert bytes(key_a) != bytes(key_b)
        with pytest.raises((VaultCorrupt, IntegrityError, KeyManagerError)):
            kit["vaults"].load_with_key(second.id, key_a)
        with pytest.raises((VaultCorrupt, IntegrityError, KeyManagerError)):
            kit["vaults"].load_with_key(first.id, key_b)
    finally:
        wipe(key_a)
        wipe(key_b)


def test_path_traversal_names_rejected(kit):
    info = kit["vaults"].create_vault("Bezpieczeństwo", kit["keyring"])
    ctx = open_ctx(kit, info.id)
    try:
        for bad in ("../evil", "..\\evil", "a/b", "", ".."):
            with pytest.raises((PathValidationError, VaultError)):
                normalize_name(bad)
            with pytest.raises((PathValidationError, VaultError)):
                kit["vaults"].create_folder(info.id, ctx.key, None, bad)
        for bad_id in ("../x", "A" * 32, "", "0" * 31):
            with pytest.raises((PathValidationError, ValueError)):
                kit["vaults"].unlock_key(bad_id, kit["keyring"])
    finally:
        wipe(ctx.key)


def test_search_ignores_trash(kit):
    info = kit["vaults"].create_vault("Szukanie", kit["keyring"])
    ctx = open_ctx(kit, info.id)
    try:
        folder = kit["vaults"].create_folder(info.id, ctx.key, None, "Faktury")
        kit["files"].import_upload(ctx, io.BytesIO(b"x"), "faktura-2026.pdf", parent_id=folder["id"])
        ctx = open_ctx(kit, info.id)
        results = kit["vaults"].search(ctx, "faktura")
        assert len(results) == 1
        assert results[0].path == ["Faktury"]
        kit["vaults"].trash_node(info.id, ctx.key, folder["id"])
        ctx = open_ctx(kit, info.id)
        assert kit["vaults"].search(ctx, "faktura") == []
    finally:
        wipe(ctx.key)


def test_wrong_keyring_cannot_unlock(kit):
    info = kit["vaults"].create_vault("Zamknięty", kit["keyring"])
    with pytest.raises(VaultCorrupt):
        kit["vaults"].unlock_key(info.id, os.urandom(32))
