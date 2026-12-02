"""Narzędzia bezpieczeństwa wspólne dla całej aplikacji.

Ten moduł nie zawiera własnej kryptografii.  Ogranicza się do walidacji danych,
bezpiecznego zapisu plików, nagłówków pobierania i best-effort czyszczenia
danych tymczasowych.
"""

from __future__ import annotations

import contextlib
import hmac
import math
import os
import re
import secrets
import stat
import time
import unicodedata
from pathlib import Path
from typing import Iterator

# --------------------------------------------------------------------------- #
# Nazwy i ścieżki
# --------------------------------------------------------------------------- #

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_VAULT_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_BLOB_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_NODE_ID_RE = re.compile(r"^[a-f0-9]{32}$")

MAX_NAME_BYTES = 200
MAX_PATH_DEPTH = 32
_RESERVED_NAMES = {".", "..", ""}


class PathValidationError(ValueError):
    """Niebezpieczna lub niepoprawna nazwa/ścieżka."""


def normalize_name(name: str) -> str:
    """Waliduje pojedynczą nazwę pliku/folderu (bez ścieżki)."""
    if not isinstance(name, str):
        raise PathValidationError("Nazwa musi być tekstem.")
    candidate = unicodedata.normalize("NFC", name).strip()
    if candidate in _RESERVED_NAMES:
        raise PathValidationError("Niedozwolona nazwa.")
    if "/" in candidate or "\\" in candidate:
        raise PathValidationError("Nazwa nie może zawierać separatorów ścieżki.")
    if _CONTROL_CHARS.search(candidate):
        raise PathValidationError("Nazwa zawiera niedozwolone znaki sterujące.")
    if candidate.startswith(".") and candidate in {".", ".."}:
        raise PathValidationError("Niedozwolona nazwa.")
    if len(candidate.encode("utf-8")) > MAX_NAME_BYTES:
        raise PathValidationError("Nazwa jest zbyt długa.")
    return candidate


def validate_relative_parts(parts: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Waliduje ścieżkę względną przesłaną przez przeglądarkę (import folderu)."""
    if len(parts) > MAX_PATH_DEPTH:
        raise PathValidationError("Ścieżka jest zbyt głęboka.")
    result: list[str] = []
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise PathValidationError("Próba path traversal.")
        result.append(normalize_name(part))
    if not result:
        raise PathValidationError("Pusta ścieżka.")
    return tuple(result)


def validate_vault_id(value: str) -> str:
    if not isinstance(value, str) or not _VAULT_ID_RE.fullmatch(value):
        raise PathValidationError("Niepoprawny identyfikator sejfu.")
    return value


def validate_node_id(value: str) -> str:
    if not isinstance(value, str) or not _NODE_ID_RE.fullmatch(value):
        raise PathValidationError("Niepoprawny identyfikator elementu.")
    return value


def validate_blob_id(value: str) -> str:
    if not isinstance(value, str) or not _BLOB_ID_RE.fullmatch(value):
        raise PathValidationError("Niepoprawny identyfikator danych.")
    return value


def safe_join(root: Path, *parts: str) -> Path:
    """Łączy ścieżki i gwarantuje, że wynik pozostaje wewnątrz root."""
    root_resolved = Path(root).resolve()
    target = root_resolved.joinpath(*parts).resolve()
    if target != root_resolved and root_resolved not in target.parents:
        raise PathValidationError("Ścieżka poza dozwolonym katalogiem.")
    return target


def validate_hex_token(value: str, length: int = 64) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[a-f0-9]{{{length}}}", value):
        raise PathValidationError("Niepoprawny token.")
    return value


def sanitize_download_name(name: str, fallback: str = "plik") -> str:
    """Bezpieczna nazwa do nagłówka Content-Disposition."""
    candidate = unicodedata.normalize("NFC", str(name)).strip()
    candidate = candidate.replace("/", "_").replace("\\", "_")
    candidate = _CONTROL_CHARS.sub("", candidate)
    candidate = candidate.replace('"', "").replace(";", "_").replace(",", "_")
    candidate = candidate.strip(" .")
    if not candidate:
        candidate = fallback
    return candidate[:180]


# --------------------------------------------------------------------------- #
# Hasła, tokeny, porównania
# --------------------------------------------------------------------------- #

COMMON_PASSWORDS = {
    "password",
    "password123",
    "123456789012",
    "qwertyuiopas",
    "zaq12wsxcde3",
    "haslo123456",
    "hasło123456",
    "loockdoor123",
    "adminadmin12",
    "letmein12345",
    "iloveyou1234",
    "passphrase12",
}


def password_errors(password: str, minimum: int = 12) -> list[str]:
    """Polityka hasła głównego. Długość jest ważniejsza niż sztuczna złożoność."""
    errors: list[str] = []
    if not isinstance(password, str):
        return ["Hasło musi być tekstem."]
    if len(password) < minimum:
        errors.append(f"Hasło musi mieć co najmniej {minimum} znaków.")
    if len(password) > 1024:
        errors.append("Hasło jest zbyt długie.")
    if password.strip() != password:
        errors.append("Hasło nie może zaczynać się ani kończyć spacją.")
    if password and len(set(password)) < 4:
        errors.append("Hasło jest zbyt mało zróżnicowane.")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("To hasło jest zbyt popularne.")
    return errors


def password_entropy_bits(password: str) -> float:
    """Przybliżona entropia (na potrzeby wskaźnika w UI)."""
    if not password:
        return 0.0
    pools = 0
    if any(c.islower() for c in password):
        pools += 26
    if any(c.isupper() for c in password):
        pools += 26
    if any(c.isdigit() for c in password):
        pools += 10
    if any(not c.isalnum() for c in password):
        pools += 33
    if pools <= 0:
        return 0.0
    return len(password) * math.log2(pools)


def constant_time_eq(left: str | bytes, right: str | bytes) -> bool:
    if isinstance(left, str):
        left = left.encode("utf-8")
    if isinstance(right, str):
        right = right.encode("utf-8")
    return hmac.compare_digest(left, right)


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def new_hex(nbytes: int = 16) -> str:
    return secrets.token_hex(nbytes)


# --------------------------------------------------------------------------- #
# Pliki i dane tymczasowe
# --------------------------------------------------------------------------- #

def chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomowy zapis pliku w tym samym katalogu + fsync."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f".{path.name}.tmp-{secrets.token_hex(8)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        chmod_private(path) if mode == 0o600 else None
        _fsync_dir(path.parent)
    except Exception:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def secure_unlink(path: Path, *, scrub: bool = False) -> None:
    """Usuwa plik; opcjonalnie nadpisuje go losowymi danymi.

    Na pamięci flash Androida nadpisanie NIE gwarantuje fizycznego usunięcia.
    Domyślnie używamy tylko unlink, aby nie zużywać nośnika bez realnej korzyści.
    """
    path = Path(path)
    if not path.exists():
        return
    if scrub and path.is_file():
        try:
            size = path.stat().st_size
            if 0 < size <= 64 * 1024 * 1024:
                with open(path, "r+b", buffering=0) as handle:
                    remaining = size
                    while remaining > 0:
                        block = secrets.token_bytes(min(65536, remaining))
                        handle.write(block)
                        remaining -= len(block)
                    handle.flush()
                    os.fsync(handle.fileno())
        except OSError:
            pass
    with contextlib.suppress(OSError):
        path.unlink()


@contextlib.contextmanager
def atomic_output(path: Path, mode: int = 0o600, overwrite: bool = False) -> Iterator[object]:
    """Kontekst zapisu atomowego. W razie wyjątku plik tymczasowy jest usuwany."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists() and not overwrite:
        raise FileExistsError(str(path))
    tmp = path.with_name(f".{path.name}.part-{secrets.token_hex(8)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    handle = os.fdopen(fd, "wb")
    try:
        yield handle
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        if path.exists() and not overwrite:
            raise FileExistsError(str(path))
        os.replace(tmp, path)
        with contextlib.suppress(OSError):
            os.chmod(path, mode)
        _fsync_dir(path.parent)
    except Exception:
        with contextlib.suppress(Exception):
            handle.close()
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def disk_usage(path: Path) -> int:
    total = 0
    for entry in Path(path).rglob("*"):
        try:
            st = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(st.st_mode):
                total += st.st_size
        except OSError:
            continue
    return total


def free_space(path: Path) -> int:
    try:
        st = os.statvfs(str(path))
        return st.f_bavail * st.f_frsize
    except OSError:
        return 0


def is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.stat(follow_symlinks=False).st_mode)
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# Czas
# --------------------------------------------------------------------------- #

def utc_now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def format_timestamp(value: str | float | int | None) -> str:
    from datetime import datetime, timezone

    if value in (None, ""):
        return "—"
    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(str(value))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return "—"


def human_size(num: int | float | None) -> str:
    if num is None:
        return "—"
    try:
        value = float(num)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def parse_float(value: str | None, default: float = 0.0) -> float:
    try:
        return float(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def now() -> float:
    return time.time()
