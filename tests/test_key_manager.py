"""Testy hierarchii kluczy i hasła głównego."""

from __future__ import annotations

import json
import os

import pytest

from core.key_manager import (
    InvalidPasswordError,
    KeyManager,
    KeyManagerError,
)
from tests.conftest import TEST_PASSWORD


def test_master_password_roundtrip(settings):
    manager = KeyManager(settings)
    assert not manager.is_initialized()
    keyring = manager.create_master(TEST_PASSWORD, TEST_PASSWORD)
    try:
        assert len(keyring) == 32
        assert manager.is_initialized()
        raw = settings.master_path.read_bytes()
        assert TEST_PASSWORD.encode() not in raw
        parsed = json.loads(raw.decode())
        assert parsed["format"] == 1
        assert "keyring" in parsed and "verifier" in parsed
        assert oct(settings.master_path.stat().st_mode & 0o777) == "0o600"
        unlocked = manager.unlock(TEST_PASSWORD)
        try:
            assert bytes(unlocked) == bytes(keyring)
        finally:
            unlocked[:] = b"\x00" * len(unlocked)
    finally:
        keyring[:] = b"\x00" * len(keyring)


def test_wrong_password_is_rejected(settings):
    manager = KeyManager(settings)
    manager.create_master(TEST_PASSWORD, TEST_PASSWORD)
    with pytest.raises(InvalidPasswordError):
        manager.unlock("zupelnie-inne-haslo-999")
    assert manager.verify_password(TEST_PASSWORD) is True
    assert manager.verify_password("zle-haslo") is False


def test_change_password_keeps_keyring(settings):
    manager = KeyManager(settings)
    old = manager.create_master(TEST_PASSWORD, TEST_PASSWORD)
    expected = bytes(old)
    new_password = "nowe-bardzo-dlugie-haslo-456"
    returned = manager.change_password(TEST_PASSWORD, new_password, new_password)
    try:
        assert bytes(returned) == expected
    finally:
        returned[:] = b"\x00" * len(returned)
    with pytest.raises(InvalidPasswordError):
        manager.unlock(TEST_PASSWORD)
    unlocked = manager.unlock(new_password)
    try:
        assert bytes(unlocked) == expected
    finally:
        unlocked[:] = b"\x00" * len(unlocked)
    old[:] = b"\x00" * len(old)


def test_vault_key_wrapping(settings):
    manager = KeyManager(settings)
    keyring = manager.create_master(TEST_PASSWORD, TEST_PASSWORD)
    vault_id = os.urandom(16).hex()
    vault_key = os.urandom(32)
    wrapped = manager.wrap_vault_key(keyring, vault_id, vault_key)
    unwrapped = manager.unwrap_vault_key(keyring, vault_id, wrapped)
    try:
        assert bytes(unwrapped) == vault_key
    finally:
        unwrapped[:] = b"\x00" * len(unwrapped)
    with pytest.raises(KeyManagerError):
        manager.unwrap_vault_key(os.urandom(32), vault_id, wrapped)
    other_id = os.urandom(16).hex()
    with pytest.raises(KeyManagerError):
        manager.unwrap_vault_key(keyring, other_id, wrapped)
    keyring[:] = b"\x00" * len(keyring)


def test_weak_password_rejected(settings):
    manager = KeyManager(settings)
    with pytest.raises(KeyManagerError):
        manager.create_master("krotkie", "krotkie")
    assert not manager.is_initialized()
