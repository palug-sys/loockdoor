"""Testy strumieniowego przetwarzania dużych plików."""

from __future__ import annotations

import io

import pytest

from core.encryption import wipe
from core.file_manager import FileManager
from core.key_manager import KeyManager
from core.vault_manager import VaultManager
from database.database import Database
from logs.audit import AuditLog
from tests.conftest import TEST_PASSWORD


class RecordingStream(io.BytesIO):
    """Zapisuje największy rozmiar żądania odczytu."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.max_request = 0
        self.calls = 0

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        self.calls += 1
        if size > 0:
            self.max_request = max(self.max_request, size)
        return super().read(size)


@pytest.fixture
def kit(settings):
    db = Database(settings.db_path)
    db.initialize()
    audit = AuditLog(db)
    keys = KeyManager(settings)
    keyring = keys.create_master(TEST_PASSWORD, TEST_PASSWORD)
    vaults = VaultManager(settings, keys, audit=audit)
    files = FileManager(settings, vaults, audit=audit)
    yield settings, keyring, vaults, files
    wipe(keyring)


def test_large_file_is_streamed_in_chunks(kit):
    settings, keyring, vaults, files = kit
    info = vaults.create_vault("Duze pliki", keyring)
    key = vaults.unlock_key(info.id, keyring)
    data = (b"0123456789abcdef" * 65536) + b"koniec"  # ~1 MiB
    try:
        ctx = vaults.load_with_key(info.id, key)
        stream = RecordingStream(data)
        node = files.import_upload(
            ctx, stream, "duzy.bin", parent_id=None
        ).node
        assert node["size"] == len(data)
        assert stream.max_request <= settings.chunk_size

        ctx = vaults.load_with_key(info.id, key)
        loaded = vaults.get_node(ctx, node["id"])
        plan = files.prepare_download(ctx, loaded)
        assert plan.size == len(data)
        assert plan.kind == "stream"
        received = bytearray()
        for chunk in plan.chunks:
            assert len(chunk) <= settings.chunk_size
            received.extend(chunk)
        assert bytes(received) == data
        assert files.verify_vault(ctx)["ok"] is True
    finally:
        wipe(key)


def test_empty_filename_and_empty_file_are_handled(kit):
    settings, keyring, vaults, files = kit
    info = vaults.create_vault("Pusty", keyring)
    key = vaults.unlock_key(info.id, keyring)
    try:
        ctx = vaults.load_with_key(info.id, key)
        result = files.import_upload(ctx, io.BytesIO(b""), "", parent_id=None)
        assert result.node["name"] == "plik"
        assert result.node["size"] == 0
        ctx = vaults.load_with_key(info.id, key)
        plan = files.prepare_download(ctx, vaults.get_node(ctx, result.node["id"]))
        assert b"".join(plan.chunks) == b""
    finally:
        wipe(key)
