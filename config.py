"""Konfiguracja aplikacji loockdoor.

Wszystkie sekrety są wczytywane ze zmiennych środowiskowych oraz z plików
.env / instance/smtp.env.  W kodzie nie ma żadnych danych dostępowych.

Kolejność pierwszeństwa dla ustawień SMTP:
    1. rzeczywiste zmienne środowiskowe procesu,
    2. instance/smtp.env (plik zapisywany przez panel ustawień, tryb 0600),
    3. projektowy plik .env,
    4. wartości domyślne.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

BASE_DIR = Path(__file__).resolve().parent
APP_NAME = "loockdoor"
APP_VERSION = "1.0.0"
DEFAULT_PORT = 8765

# Wartości, które muszą być znane zanim wczytamy konfigurację SMTP.
_REAL_ENV = dict(os.environ)
_DOTENV = {k: v for k, v in dotenv_values(BASE_DIR / ".env").items() if v is not None}

ENV_PREFIX = "LOOCKDOOR_"
# Historyczny prefiks sprzed zmiany nazwy projektu — nadal odczytywany.
LEGACY_ENV_PREFIX = "KV_"


def _env_aliases(key: str) -> tuple[str, ...]:
    """Zwraca klucze do sprawdzenia; nowy prefiks ma pierwszeństwo."""
    if key.startswith(ENV_PREFIX):
        return (key, LEGACY_ENV_PREFIX + key[len(ENV_PREFIX):])
    return (key,)


def _raw(key: str, default: str | None = None) -> str | None:
    for candidate in _env_aliases(key):
        if candidate in _REAL_ENV:
            return _REAL_ENV[candidate]
    for candidate in _env_aliases(key):
        if candidate in _DOTENV:
            return _DOTENV[candidate]
    return default


def _resolve_data_dir(explicit: str | Path | None = None) -> Path:
    if explicit is not None:
        path = Path(explicit).expanduser()
    else:
        value = _raw("LOOCKDOOR_DATA_DIR")
        path = Path(value).expanduser() if value else BASE_DIR / "instance"
    if not path.is_absolute():
        path = (BASE_DIR / path).resolve()
    return path


def _int(value: Any, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        parsed = default
    if minimum is not None:
        parsed = max(minimum, parsed)
    if maximum is not None:
        parsed = min(maximum, parsed)
    return parsed


def _bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on", "tak"}


def _choice(value: Any, choices: tuple[str, ...], default: str) -> str:
    text = str(value or "").strip().lower()
    return text if text in choices else default


def _env_str(key: str, default: str = "") -> str:
    return str(_raw(key, default) or "").strip()


@dataclass
class Settings:
    """Efektywna konfiguracja aplikacji."""

    data_dir: Path
    port: int = DEFAULT_PORT
    auto_lock_seconds: int = 300
    session_absolute_seconds: int = 12 * 60 * 60
    reauth_otp_grace_seconds: int = 30 * 60

    otp_ttl_seconds: int = 300
    otp_max_attempts: int = 5
    otp_resend_cooldown: int = 60
    otp_max_per_hour: int = 5
    otp_recipient: str = "kuba_kuki1@proton.me"

    login_max_attempts: int = 5
    login_window_seconds: int = 15 * 60
    login_lockout_seconds: int = 15 * 60

    kdf_time_cost: int = 3
    kdf_memory_cost: int = 65536
    kdf_parallelism: int = 2
    otp_hash_time_cost: int = 2
    otp_hash_memory_cost: int = 16384
    otp_hash_parallelism: int = 1

    chunk_size: int = 1024 * 1024
    max_upload_bytes: int = 8 * 1024 * 1024 * 1024
    max_files_per_upload: int = 500
    backup_min_passphrase: int = 12
    secure_cookie: bool = False

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_timeout: int = 30

    # Ścieżki pochodne
    dirs: dict[str, Path] = field(default_factory=dict, repr=False)

    # ------------------------------------------------------------------ setup
    @classmethod
    def load(
        cls,
        data_dir: str | Path | None = None,
        overrides: dict[str, Any] | None = None,
    ) -> "Settings":
        data_path = _resolve_data_dir(data_dir)

        smtp_values: dict[str, str] = {}
        smtp_file = data_path / "smtp.env"
        if smtp_file.exists():
            try:
                smtp_values = {
                    k: str(v) for k, v in dotenv_values(smtp_file).items() if v is not None
                }
            except OSError:
                smtp_values = {}

        def smtp(key: str, default: str = "") -> str:
            for candidate in _env_aliases(key):
                if candidate in _REAL_ENV:
                    return _REAL_ENV[candidate]
            for candidate in _env_aliases(key):
                if candidate in smtp_values:
                    return smtp_values[candidate]
            for candidate in _env_aliases(key):
                if candidate in _DOTENV:
                    return str(_DOTENV[candidate])
            return default

        # Port domyślny zależy od wybranego zabezpieczenia.
        security = _choice(
            smtp("LOOCKDOOR_SMTP_SECURITY", "starttls"), ("ssl", "starttls", "none"), "starttls"
        )
        default_port = 465 if security == "ssl" else 587 if security == "starttls" else 25

        settings = cls(
            data_dir=data_path,
            port=_int(_raw("LOOCKDOOR_PORT", DEFAULT_PORT), DEFAULT_PORT, 1024, 65535),
            auto_lock_seconds=_int(
                _raw("LOOCKDOOR_AUTO_LOCK_SECONDS", 300), 300, 30, 3600
            ),
            session_absolute_seconds=_int(
                _raw("LOOCKDOOR_SESSION_ABSOLUTE_SECONDS", 12 * 3600), 12 * 3600, 600, 7 * 24 * 3600
            ),
            reauth_otp_grace_seconds=_int(
                _raw("LOOCKDOOR_REAUTH_OTP_GRACE_SECONDS", 1800), 1800, 0, 24 * 3600
            ),
            otp_ttl_seconds=_int(_raw("LOOCKDOOR_OTP_TTL_SECONDS", 300), 300, 60, 3600),
            otp_max_attempts=_int(_raw("LOOCKDOOR_OTP_MAX_ATTEMPTS", 5), 5, 1, 20),
            otp_resend_cooldown=_int(
                _raw("LOOCKDOOR_OTP_RESEND_COOLDOWN", 60), 60, 10, 3600
            ),
            otp_max_per_hour=_int(_raw("LOOCKDOOR_OTP_MAX_PER_HOUR", 5), 5, 1, 60),
            otp_recipient=_env_str("LOOCKDOOR_OTP_RECIPIENT", "kuba_kuki1@proton.me")
            or "kuba_kuki1@proton.me",
            login_max_attempts=_int(_raw("LOOCKDOOR_LOGIN_MAX_ATTEMPTS", 5), 5, 1, 50),
            login_window_seconds=_int(
                _raw("LOOCKDOOR_LOGIN_WINDOW_SECONDS", 900), 900, 60, 86400
            ),
            login_lockout_seconds=_int(
                _raw("LOOCKDOOR_LOGIN_LOCKOUT_SECONDS", 900), 900, 60, 86400
            ),
            kdf_time_cost=_int(_raw("LOOCKDOOR_ARGON2_TIME_COST", 3), 3, 1, 20),
            kdf_memory_cost=_int(
                _raw("LOOCKDOOR_ARGON2_MEMORY_COST", 65536), 65536, 8192, 1048576
            ),
            kdf_parallelism=_int(_raw("LOOCKDOOR_ARGON2_PARALLELISM", 2), 2, 1, 8),
            otp_hash_time_cost=_int(_raw("LOOCKDOOR_OTP_HASH_TIME_COST", 2), 2, 1, 10),
            otp_hash_memory_cost=_int(
                _raw("LOOCKDOOR_OTP_HASH_MEMORY_COST", 16384), 16384, 8192, 262144
            ),
            otp_hash_parallelism=_int(_raw("LOOCKDOOR_OTP_HASH_PARALLELISM", 1), 1, 1, 8),
            chunk_size=_int(
                _raw("LOOCKDOOR_CHUNK_SIZE", 1024 * 1024), 1024 * 1024, 64 * 1024, 8 * 1024 * 1024
            ),
            max_upload_bytes=_int(
                _raw("LOOCKDOOR_MAX_UPLOAD_BYTES", 8 * 1024 * 1024 * 1024),
                8 * 1024 * 1024 * 1024,
                1024 * 1024,
                64 * 1024 * 1024 * 1024,
            ),
            max_files_per_upload=_int(
                _raw("LOOCKDOOR_MAX_FILES_PER_UPLOAD", 500), 500, 1, 10000
            ),
            backup_min_passphrase=_int(
                _raw("LOOCKDOOR_BACKUP_MIN_PASSPHRASE", 12), 12, 12, 1024
            ),
            secure_cookie=_bool(_raw("LOOCKDOOR_SECURE_COOKIE", "0")),
            smtp_host=smtp("LOOCKDOOR_SMTP_HOST", "").strip(),
            smtp_port=_int(smtp("LOOCKDOOR_SMTP_PORT", default_port), default_port, 1, 65535),
            smtp_security=security,
            smtp_user=smtp("LOOCKDOOR_SMTP_USER", "").strip(),
            smtp_password=smtp("LOOCKDOOR_SMTP_PASSWORD", ""),
            smtp_from=smtp("LOOCKDOOR_SMTP_FROM", "").strip(),
            smtp_timeout=_int(smtp("LOOCKDOOR_SMTP_TIMEOUT", 30), 30, 5, 300),
        )
        settings._refresh_paths()

        if overrides:
            settings = replace(settings, **overrides)
            settings._refresh_paths()
        return settings

    def _refresh_paths(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.dirs = {
            "vaults": self.data_dir / "vaults",
            "tmp": self.data_dir / "tmp",
            "backups": self.data_dir / "backups",
            "logs": self.data_dir / "logs",
            "db": self.data_dir / "loockdoor.db",
            "master": self.data_dir / "master.json",
            "secret": self.data_dir / "secret.key",
            "smtp": self.data_dir / "smtp.env",
            "lock": self.data_dir / "app.lock",
        }

    # ------------------------------------------------------------------ paths
    @property
    def vaults_dir(self) -> Path:
        return self.dirs["vaults"]

    @property
    def tmp_dir(self) -> Path:
        return self.dirs["tmp"]

    @property
    def backups_dir(self) -> Path:
        return self.dirs["backups"]

    @property
    def db_path(self) -> Path:
        return self.dirs["db"]

    @property
    def master_path(self) -> Path:
        return self.dirs["master"]

    @property
    def secret_key_path(self) -> Path:
        return self.dirs["secret"]

    @property
    def smtp_env_path(self) -> Path:
        return self.dirs["smtp"]

    @property
    def lock_path(self) -> Path:
        return self.dirs["lock"]

    # --------------------------------------------------------------- security
    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host and (self.smtp_from or self.smtp_user))

    @property
    def effective_from_address(self) -> str:
        return self.smtp_from or self.smtp_user

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path in (self.vaults_dir, self.tmp_dir, self.backups_dir, self.dirs["logs"]):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path in (self.data_dir, self.vaults_dir, self.tmp_dir, self.backups_dir, self.dirs["logs"]):
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass

    def load_or_create_secret(self) -> bytes:
        """Klucz do podpisywania ciasteczek komunikatów (nie do szyfrowania plików)."""
        path = self.secret_key_path
        if path.exists():
            try:
                data = path.read_bytes()
                if len(data) >= 32:
                    return data
            except OSError:
                pass
        data = secrets.token_bytes(48)
        self._atomic_write(path, data, 0o600)
        return data

    @staticmethod
    def _atomic_write(path: Path, data: bytes, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(f".{path.name}.tmp-{secrets.token_hex(8)}")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            try:
                os.chmod(path, mode)
            except OSError:
                pass
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def save_smtp(self, values: dict[str, str]) -> None:
        """Zapisuje konfigurację SMTP do instance/smtp.env (0600).

        Puste hasło oznacza zachowanie dotychczasowego hasła.
        """
        password = values.get("password", "")
        if not password:
            password = self.smtp_password

        payload = {
            "LOOCKDOOR_SMTP_HOST": values.get("host", "").strip(),
            "LOOCKDOOR_SMTP_PORT": str(values.get("port", self.smtp_port)),
            "LOOCKDOOR_SMTP_SECURITY": values.get("security", self.smtp_security),
            "LOOCKDOOR_SMTP_USER": values.get("user", "").strip(),
            "LOOCKDOOR_SMTP_PASSWORD": password,
            "LOOCKDOOR_SMTP_FROM": values.get("from", "").strip(),
            "LOOCKDOOR_SMTP_TIMEOUT": str(values.get("timeout", self.smtp_timeout)),
        }
        lines = ["# Plik generowany przez loockdoor. Nie publikuj go.", ""]
        for key, value in payload.items():
            lines.append(f"{key}={json.dumps(str(value))}")
        content = ("\n".join(lines) + "\n").encode("utf-8")
        self._atomic_write(self.smtp_env_path, content, 0o600)

        self.smtp_host = payload["LOOCKDOOR_SMTP_HOST"]
        self.smtp_port = _int(payload["LOOCKDOOR_SMTP_PORT"], self.smtp_port, 1, 65535)
        self.smtp_security = _choice(
            payload["LOOCKDOOR_SMTP_SECURITY"], ("ssl", "starttls", "none"), "starttls"
        )
        self.smtp_user = payload["LOOCKDOOR_SMTP_USER"]
        self.smtp_password = payload["LOOCKDOOR_SMTP_PASSWORD"]
        self.smtp_from = payload["LOOCKDOOR_SMTP_FROM"]
        self.smtp_timeout = _int(payload["LOOCKDOOR_SMTP_TIMEOUT"], self.smtp_timeout, 5, 300)

    def masked_smtp(self) -> dict[str, Any]:
        return {
            "host": self.smtp_host,
            "port": self.smtp_port,
            "security": self.smtp_security,
            "user": self.smtp_user,
            "from": self.smtp_from,
            "timeout": self.smtp_timeout,
            "configured": self.smtp_configured,
            "has_password": bool(self.smtp_password),
        }
