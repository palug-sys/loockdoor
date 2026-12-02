"""Zarządzanie kluczami i weryfikacją hasła głównego.

Hierarchia kluczy
=================

    hasło główne
        └─ Argon2id(sól, parametry) ──> KEK (32 B)
               ├─ HKDF("kuba-vault/keyring-wrap/v1") ──> klucz owijający keyring
               │       └─ AES-256-GCM(keyring) — keyring jest losowy
               └─ HKDF("kuba-vault/master-check/v1") ──> klucz weryfikatora

    keyring (32 B, losowy)
        └─ HKDF("kuba-vault/vault-key-wrap/v1")
               └─ AES-256-GCM(klucz sejfu) — każdy sejf ma własny losowy klucz

Hasło nigdy nie jest zapisywane.  W pliku master.json znajduje się wyłącznie
sól, parametry Argon2id, zaszyfrowany weryfikator i keyring owinięty przez KEK.
Dzięki temu zmiana hasła wymaga atomowej aktualizacji tylko jednego pliku, a
klucze sejfów pozostają nietknięte.  Klucze sejfów są zapisywane tylko w postaci
owiniętej przez keyring.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.encryption import derive_subkey, wipe
from core.security import (
    atomic_write_bytes,
    constant_time_eq,
    password_errors,
    utc_now_iso,
    validate_vault_id,
)

MASTER_FORMAT = 1
MASTER_CHECK = b"KUBA-VAULT-MASTER-CHECK-V1"
MASTER_CHECK_AAD = b"kuba-vault/master-check/v1"
KEYRING_WRAP_INFO = b"kuba-vault/keyring-wrap/v1"
KEYRING_AAD = b"kuba-vault/keyring/v1"
VAULT_WRAP_INFO = b"kuba-vault/vault-key-wrap/v1"
BACKUP_WRAP_INFO = b"kuba-vault/backup-key-wrap/v1"


class KeyManagerError(Exception):
    """Bezpieczny komunikat błędu zarządzania kluczami."""


class InvalidPasswordError(KeyManagerError):
    pass


class AlreadyInitializedError(KeyManagerError):
    pass


@dataclass(frozen=True)
class KDFParams:
    salt: bytes
    time_cost: int
    memory_cost: int
    parallelism: int
    hash_len: int = 32

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": "argon2id",
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KDFParams":
        try:
            if data.get("name") != "argon2id":
                raise KeyManagerError("Nieobsługiwany algorytm wyprowadzania klucza.")
            salt = base64.b64decode(str(data["salt"]), validate=True)
            time_cost = int(data["time_cost"])
            memory_cost = int(data["memory_cost"])
            parallelism = int(data["parallelism"])
            hash_len = int(data.get("hash_len", 32))
        except (KeyError, ValueError, TypeError) as exc:
            raise KeyManagerError("Uszkodzona konfiguracja klucza.") from exc
        if not (16 <= len(salt) <= 64):
            raise KeyManagerError("Uszkodzona sól klucza.")
        if not (1 <= time_cost <= 20):
            raise KeyManagerError("Nieprawidłowe parametry Argon2id.")
        if not (8192 <= memory_cost <= 1048576):
            raise KeyManagerError("Nieprawidłowe parametry Argon2id.")
        if not (1 <= parallelism <= 8):
            raise KeyManagerError("Nieprawidłowe parametry Argon2id.")
        if hash_len != 32:
            raise KeyManagerError("Nieprawidłowa długość klucza.")
        return cls(salt, time_cost, memory_cost, parallelism, hash_len)


def derive_argon2id(password: str, params: KDFParams) -> bytes:
    if not isinstance(password, str) or not password:
        raise InvalidPasswordError("Nieprawidłowe hasło.")
    if len(password) > 1024:
        raise InvalidPasswordError("Nieprawidłowe hasło.")
    try:
        return hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=params.salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_cost,
            parallelism=params.parallelism,
            hash_len=params.hash_len,
            type=Type.ID,
        )
    except Exception as exc:  # argon2 nie powinien ujawniać szczegółów
        raise KeyManagerError("Nie udało się wyprowadzić klucza.") from exc


class KeyManager:
    def __init__(self, settings: Any) -> None:
        self.settings = settings
        self.path: Path = settings.master_path

    # ------------------------------------------------------------------ state
    def is_initialized(self) -> bool:
        try:
            return self.path.is_file() and self.path.stat().st_size > 0
        except OSError:
            return False

    def _read_config(self) -> dict[str, Any]:
        try:
            raw = self.path.read_bytes()
            data = json.loads(raw.decode("utf-8"))
        except FileNotFoundError as exc:
            raise KeyManagerError("Aplikacja nie jest jeszcze skonfigurowana.") from exc
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KeyManagerError("Nie można odczytać konfiguracji klucza.") from exc
        if not isinstance(data, dict) or data.get("format") != MASTER_FORMAT:
            raise KeyManagerError("Nieobsługiwany format konfiguracji klucza.")
        if (
            not isinstance(data.get("kdf"), dict)
            or not isinstance(data.get("verifier"), dict)
            or not isinstance(data.get("keyring"), dict)
        ):
            raise KeyManagerError("Uszkodzona konfiguracja klucza.")
        return data

    # --------------------------------------------------------------- creation
    def create_master(self, password: str, confirm: str | None = None) -> bytearray:
        if self.is_initialized():
            raise AlreadyInitializedError("Hasło główne zostało już ustawione.")
        errors = password_errors(password)
        if confirm is not None and password != confirm:
            errors.append("Hasła nie są identyczne.")
        if errors:
            raise KeyManagerError(errors[0])
        salt = os.urandom(16)
        params = KDFParams(
            salt=salt,
            time_cost=self.settings.kdf_time_cost,
            memory_cost=self.settings.kdf_memory_cost,
            parallelism=self.settings.kdf_parallelism,
        )
        keyring = bytearray(os.urandom(32))
        self._write_master(keyring, params, password)
        return keyring

    def replace_master(self, new_password: str, keyring: bytes | bytearray) -> None:
        """Zmienia hasło, zachowując keyring i wszystkie klucze sejfów.

        Operacja jest atomowa: powstaje nowy master.json, a stary plik jest
        zastępowany dopiero po pełnym zapisie i fsync.
        """
        errors = password_errors(new_password)
        if errors:
            raise KeyManagerError(errors[0])
        if len(keyring) != 32:
            raise KeyManagerError("Uszkodzony keyring.")
        salt = os.urandom(16)
        params = KDFParams(
            salt=salt,
            time_cost=self.settings.kdf_time_cost,
            memory_cost=self.settings.kdf_memory_cost,
            parallelism=self.settings.kdf_parallelism,
        )
        self._write_master(keyring, params, new_password)

    def _write_master(
        self,
        keyring: bytes | bytearray,
        params: KDFParams,
        password: str,
    ) -> None:
        master_key = derive_argon2id(password, params)
        try:
            check_key = derive_subkey(master_key, b"kuba-vault/master-check/v1")
            check_nonce = os.urandom(12)
            check_ct = AESGCM(check_key).encrypt(
                check_nonce, MASTER_CHECK, MASTER_CHECK_AAD
            )

            keyring_key = derive_subkey(master_key, KEYRING_WRAP_INFO)
            keyring_nonce = os.urandom(12)
            keyring_ct = AESGCM(keyring_key).encrypt(
                keyring_nonce, bytes(keyring), KEYRING_AAD
            )
        finally:
            wipe(bytearray(master_key))

        data = {
            "format": MASTER_FORMAT,
            "created_at": utc_now_iso(),
            "kdf": params.to_dict(),
            "verifier": {
                "nonce": base64.b64encode(check_nonce).decode("ascii"),
                "ciphertext": base64.b64encode(check_ct).decode("ascii"),
            },
            "keyring": {
                "v": 1,
                "nonce": base64.b64encode(keyring_nonce).decode("ascii"),
                "ciphertext": base64.b64encode(keyring_ct).decode("ascii"),
            },
        }
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        atomic_write_bytes(self.path, payload, 0o600)

    # ------------------------------------------------------------ verification
    def unlock(self, password: str) -> bytearray:
        """Weryfikuje hasło i zwraca keyring (nie KEK)."""
        data = self._read_config()
        try:
            params = KDFParams.from_dict(data["kdf"])
            nonce = base64.b64decode(str(data["verifier"]["nonce"]), validate=True)
            ciphertext = base64.b64decode(
                str(data["verifier"]["ciphertext"]), validate=True
            )
            keyring_nonce = base64.b64decode(
                str(data["keyring"]["nonce"]), validate=True
            )
            keyring_ct = base64.b64decode(
                str(data["keyring"]["ciphertext"]), validate=True
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise KeyManagerError("Uszkodzona konfiguracja klucza.") from exc
        if (
            len(nonce) != 12
            or len(ciphertext) < 16
            or len(keyring_nonce) != 12
            or len(keyring_ct) != 48
        ):
            raise KeyManagerError("Uszkodzona konfiguracja klucza.")

        master_key = derive_argon2id(password, params)
        try:
            check_key = derive_subkey(master_key, b"kuba-vault/master-check/v1")
            try:
                plaintext = AESGCM(check_key).decrypt(
                    nonce, ciphertext, MASTER_CHECK_AAD
                )
            except Exception as exc:
                raise InvalidPasswordError("Nieprawidłowe hasło główne.") from exc
            if not constant_time_eq(plaintext, MASTER_CHECK):
                raise InvalidPasswordError("Nieprawidłowe hasło główne.")

            keyring_key = derive_subkey(master_key, KEYRING_WRAP_INFO)
            try:
                keyring = AESGCM(keyring_key).decrypt(
                    keyring_nonce, keyring_ct, KEYRING_AAD
                )
            except Exception as exc:
                raise KeyManagerError("Nie można odszyfrować klucza głównego.") from exc
            if len(keyring) != 32:
                raise KeyManagerError("Uszkodzony klucz główny.")
            return bytearray(keyring)
        finally:
            wipe(bytearray(master_key))

    def verify_password(self, password: str) -> bool:
        try:
            key = self.unlock(password)
        except KeyManagerError:
            return False
        wipe(key)
        return True

    def change_password(
        self, old_password: str, new_password: str, confirm: str | None = None
    ) -> bytearray:
        """Weryfikuje stare hasło, ustawia nowe i zwraca istniejący keyring."""
        if confirm is not None and new_password != confirm:
            raise KeyManagerError("Nowe hasła nie są identyczne.")
        keyring = self.unlock(old_password)
        try:
            self.replace_master(new_password, keyring)
        except Exception:
            wipe(keyring)
            raise
        return keyring

    # ------------------------------------------------------------ key wrapping
    @staticmethod
    def _wrap_key(wrapping_key: bytes, vault_key: bytes, aad: bytes) -> dict[str, Any]:
        if len(vault_key) != 32:
            raise KeyManagerError("Nieprawidłowy klucz sejfu.")
        nonce = os.urandom(12)
        ciphertext = AESGCM(wrapping_key).encrypt(nonce, vault_key, aad)
        return {
            "v": 1,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }

    @staticmethod
    def _unwrap_key(wrapping_key: bytes, wrapped: dict[str, Any], aad: bytes) -> bytearray:
        try:
            if int(wrapped.get("v", 0)) != 1:
                raise ValueError
            nonce = base64.b64decode(str(wrapped["nonce"]), validate=True)
            ciphertext = base64.b64decode(str(wrapped["ciphertext"]), validate=True)
        except (KeyError, ValueError, TypeError) as exc:
            raise KeyManagerError("Uszkodzony klucz sejfu.") from exc
        if len(nonce) != 12 or len(ciphertext) != 48:
            raise KeyManagerError("Uszkodzony klucz sejfu.")
        try:
            plaintext = AESGCM(wrapping_key).decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise KeyManagerError("Nie można odszyfrować klucza sejfu.") from exc
        if len(plaintext) != 32:
            raise KeyManagerError("Uszkodzony klucz sejfu.")
        return bytearray(plaintext)

    def wrap_vault_key(
        self, master_key: bytes | bytearray, vault_id: str, vault_key: bytes | bytearray
    ) -> dict[str, Any]:
        validate_vault_id(vault_id)
        wrapping_key = derive_subkey(master_key, VAULT_WRAP_INFO)
        return self._wrap_key(
            wrapping_key, bytes(vault_key), b"kv:vault-key:v1:" + vault_id.encode("ascii")
        )

    def unwrap_vault_key(
        self, master_key: bytes | bytearray, vault_id: str, wrapped: dict[str, Any]
    ) -> bytearray:
        validate_vault_id(vault_id)
        wrapping_key = derive_subkey(master_key, VAULT_WRAP_INFO)
        return self._unwrap_key(
            wrapping_key, wrapped, b"kv:vault-key:v1:" + vault_id.encode("ascii")
        )

    def wrap_backup_key(
        self, backup_key: bytes | bytearray, vault_id: str, vault_key: bytes | bytearray
    ) -> dict[str, Any]:
        validate_vault_id(vault_id)
        wrapping_key = derive_subkey(backup_key, BACKUP_WRAP_INFO)
        return self._wrap_key(
            wrapping_key,
            bytes(vault_key),
            b"kv:backup-vault-key:v1:" + vault_id.encode("ascii"),
        )

    def unwrap_backup_key(
        self, backup_key: bytes | bytearray, vault_id: str, wrapped: dict[str, Any]
    ) -> bytearray:
        validate_vault_id(vault_id)
        wrapping_key = derive_subkey(backup_key, BACKUP_WRAP_INFO)
        return self._unwrap_key(
            wrapping_key,
            wrapped,
            b"kv:backup-vault-key:v1:" + vault_id.encode("ascii"),
        )
