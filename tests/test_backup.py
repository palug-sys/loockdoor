"""Testy szyfrowanych kopii zapasowych: tworzenie, weryfikacja, przywracanie."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from config import Settings
from core.backup_manager import (
    BackupError,
    BackupManager,
    BackupPasswordError,
)
from core.encryption import wipe
from core.file_manager import FileManager
from core.key_manager import KeyManager
from core.vault_manager import VaultManager
from database.database import Database
from logs.audit import AuditLog
from tests.conftest import LOW_COST_OVERRIDES, TEST_PASSWORD


def build_environment(base: Path, password: str = TEST_PASSWORD) -> dict:
    settings = Settings.load(data_dir=base, overrides=dict(LOW_COST_OVERRIDES))
    settings.ensure_directories()
    db = Database(settings.db_path)
    db.initialize()
    audit = AuditLog(db)
    keys = KeyManager(settings)
    keyring = keys.create_master(password, password)
    vaults = VaultManager(settings, keys, audit=audit)
    files = FileManager(settings, vaults, audit=audit)
    backups = BackupManager(settings, keys, vaults, db, audit=audit)
    return {
        "settings": settings,
        "db": db,
        "audit": audit,
        "keys": keys,
        "keyring": keyring,
        "vaults": vaults,
        "files": files,
        "backups": backups,
    }


@pytest.fixture
def env(tmp_path):
    kit = build_environment(tmp_path / "source")
    info = kit["vaults"].create_vault("Dokumenty", kit["keyring"])
    key = kit["vaults"].unlock_key(info.id, kit["keyring"])
    try:
        ctx = kit["vaults"].load_with_key(info.id, key)
        payload = b"bardzo tajna zawartosc kopii" * 100
        node = kit["files"].import_upload(
            ctx, io.BytesIO(payload), "umowa.txt", parent_id=None
        ).node
    finally:
        wipe(key)
    kit.update(vault_id=info.id, node_id=node["id"], payload=payload)
    yield kit
    wipe(kit["keyring"])


def test_backup_is_encrypted_and_verifiable(env):
    info = env["backups"].create_backup(
        "kopia-haslo-123",
        "kopia-haslo-123",
        vault_ids=[env["vault_id"]],
        keyring=env["keyring"],
    )
    assert info.path.is_file()
    assert info.path.name.endswith(".kvb")
    assert info.verified is True
    raw = info.path.read_bytes()
    assert b"Dokumenty" not in raw
    assert b"umowa.txt" not in raw
    assert env["payload"][:40] not in raw
    assert oct(info.path.stat().st_mode & 0o777) == "0o600"

    verified = env["backups"].verify_backup(info.path, "kopia-haslo-123", deep=True)
    assert verified.filename == info.filename
    assert verified.sha256 == info.sha256


def test_backup_rejects_wrong_passphrase_and_corruption(env):
    info = env["backups"].create_backup(
        "kopia-haslo-123", vault_ids=[env["vault_id"]], keyring=env["keyring"]
    )
    with pytest.raises((BackupPasswordError, BackupError)):
        env["backups"].verify_backup(info.path, "zupelnie-inne-haslo-999")

    corrupted = info.path.with_name("corrupted.kvb")
    raw = bytearray(info.path.read_bytes())
    raw[-50] ^= 0xFF
    corrupted.write_bytes(bytes(raw))
    with pytest.raises((BackupPasswordError, BackupError)):
        env["backups"].verify_backup(corrupted, "kopia-haslo-123")
    corrupted.unlink()


def test_backup_passphrase_policy(env):
    with pytest.raises(BackupError):
        env["backups"].create_backup("krotkie", vault_ids=[env["vault_id"]], keyring=env["keyring"])
    with pytest.raises(BackupError):
        env["backups"].create_backup(
            "kopia-haslo-123", "inne-haslo-456", vault_ids=[env["vault_id"]], keyring=env["keyring"]
        )
    with pytest.raises(BackupError):
        env["backups"].create_backup(
            " kopia-haslo-123", vault_ids=[env["vault_id"]], keyring=env["keyring"]
        )


def test_restore_into_new_environment(env, tmp_path):
    info = env["backups"].create_backup(
        "kopia-haslo-123", vault_ids=[env["vault_id"]], keyring=env["keyring"]
    )
    target = build_environment(tmp_path / "target")
    try:
        restored = target["backups"].restore_backup(
            info.path, "kopia-haslo-123", target["keyring"]
        )
        assert restored
        infos = target["vaults"].list_vaults(target["keyring"])
        assert len(infos) == 1
        vault = infos[0]
        assert vault.name.startswith("Dokumenty")
        assert vault.file_count == 1
        assert vault.total_size == len(env["payload"])

        key = target["vaults"].unlock_key(vault.id, target["keyring"])
        try:
            ctx = target["vaults"].load_with_key(vault.id, key)
            children = target["vaults"].children(ctx, None)
            assert [child["name"] for child in children] == ["umowa.txt"]
            plan = target["files"].prepare_download(ctx, children[0])
            assert b"".join(plan.chunks) == env["payload"]
        finally:
            wipe(key)
        list(restored)
    finally:
        wipe(target["keyring"])


def test_restore_requires_valid_backup_and_password(env, tmp_path):
    target = build_environment(tmp_path / "target2")
    try:
        missing = env["settings"].backups_dir / "nie-ma.kvb"
        with pytest.raises(BackupError):
            target["backups"].restore_backup(missing, "kopia-haslo-123", target["keyring"])
        info = env["backups"].create_backup(
            "kopia-haslo-123", vault_ids=[env["vault_id"]], keyring=env["keyring"]
        )
        with pytest.raises(BackupError):
            target["backups"].restore_backup(info.path, "zle-haslo-9999", target["keyring"])
        assert target["vaults"].list_vaults(target["keyring"]) == []
    finally:
        wipe(target["keyring"])


def test_unsafe_tar_members_are_rejected():
    manager = BackupManager.__new__(BackupManager)
    assert manager._safe_member_name("vaults/abc/metadata.enc")
    assert not manager._safe_member_name("../evil")
    assert not manager._safe_member_name("/etc/passwd")
    assert not manager._safe_member_name("a/../../b")
    assert not manager._safe_member_name("a\\b")
    assert not manager._safe_member_name("")
