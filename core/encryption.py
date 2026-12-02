"""Silnik kryptograficzny loockdoor.

Format pliku (wersja 1)
=======================

Nagłówek (34 bajty), uwierzytelniany jako AAD każdego rekordu::

    magic      4 B   b"KUBV"
    version    1 B   1
    suite      1 B   1 = AES-256-GCM
    chunk_size 4 B   big-endian, rozmiar jawnego fragmentu
    nonce_seed 8 B   losowy prefiks nonce
    file_id   16 B   losowy identyfikator pliku (domain separation)

Rekordy::

    ct_len     4 B   długość ciphertextu łącznie z tagiem GCM (>= 16)
    flags      1 B   bit 0: rekord końcowy
    ciphertext ...

Nonce GCM (12 B) = nonce_seed (8 B) || numer rekordu (4 B, big-endian).
AAD = nagłówek || ct_len || flags || opcjonalny kontekst.

Każdy plik jest szyfrowany niezależnie losowym kluczem pliku (pochodnym od
klucza sejfu) i losowym nonce_seed.  Ostatni rekord jest zawsze pustym,
uwierzytelnionym rekordem końcowym — dzięki temu obcięcie pliku jest wykrywane,
nawet jeśli kończy się na granicy fragmentu.

Klucze i nonce pochodzą wyłącznie z `secrets`/`os.urandom` oraz AESGCM z
biblioteki `cryptography`.  Nie implementujemy własnych algorytmów.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import struct
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core.security import atomic_output

MAGIC = b"KUBV"
FORMAT_VERSION = 1
SUITE_AES_256_GCM = 1
TAG_LEN = 16
MIN_CHUNK_SIZE = 16 * 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 1024 * 1024
HEADER = struct.Struct(">4sBBI8s16s")
RECORD = struct.Struct(">IB")
HEADER_SIZE = HEADER.size
SEALED_MAGIC = b"KVS1"
SEALED_NONCE_LEN = 12


class CryptoError(Exception):
    """Bazowy błąd kryptograficzny (komunikat bezpieczny dla użytkownika)."""


class IntegrityError(CryptoError):
    """Dane zostały zmodyfikowane, obcięte lub klucz jest nieprawidłowy."""


class InvalidHeaderError(CryptoError):
    """Nieobsługiwany lub uszkodzony nagłówek pliku."""


ProgressCallback = Callable[[int, int | None], None]


def _validate_key(key: bytes | bytearray) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise CryptoError("Nieprawidłowy klucz.")
    return bytes(key)


def _validate_chunk_size(chunk_size: int) -> int:
    if not isinstance(chunk_size, int) or not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise CryptoError("Nieprawidłowy rozmiar fragmentu.")
    return chunk_size


def derive_subkey(key: bytes | bytearray, info: bytes) -> bytes:
    """HKDF-SHA256 do rozdzielenia zastosowań klucza sejfu."""
    raw = _validate_key(key)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info)
    return hkdf.derive(raw)


def generate_key() -> bytes:
    return os.urandom(32)


def _read_chunk(handle: BinaryIO, size: int) -> bytes:
    """Czyta dokładnie `size` bajtów, o ile strumień na to pozwala."""
    parts: list[bytes] = []
    remaining = size
    while remaining > 0:
        block = handle.read(remaining)
        if not block:
            break
        parts.append(block)
        remaining -= len(block)
    return b"".join(parts)


def _read_exact(handle: BinaryIO, size: int) -> bytes:
    data = _read_chunk(handle, size)
    if len(data) != size:
        raise IntegrityError("Plik zaszyfrowany jest niekompletny.")
    return data


def _write_all(handle: BinaryIO, data: bytes) -> None:
    written = handle.write(data)
    if written is not None and written != len(data):
        raise CryptoError("Nie udało się zapisać danych.")


def _nonce(seed: bytes, index: int) -> bytes:
    if index < 0 or index > 0xFFFFFFFF:
        raise CryptoError("Plik przekracza obsługiwany rozmiar.")
    return seed + index.to_bytes(4, "big")


def _record_aad(header: bytes, context: bytes, ct_len: int, flags: int) -> bytes:
    return header + context + RECORD.pack(ct_len, flags)


def _new_header(chunk_size: int) -> tuple[bytes, bytes, bytes]:
    seed = os.urandom(8)
    file_id = os.urandom(16)
    header = HEADER.pack(
        MAGIC, FORMAT_VERSION, SUITE_AES_256_GCM, chunk_size, seed, file_id
    )
    return header, seed, file_id


def _parse_header(header: bytes) -> tuple[int, bytes, bytes]:
    try:
        magic, version, suite, chunk_size, seed, file_id = HEADER.unpack(header)
    except struct.error as exc:
        raise InvalidHeaderError("Uszkodzony nagłówek pliku.") from exc
    if magic != MAGIC:
        raise InvalidHeaderError("To nie jest plik loockdoor.")
    if version != FORMAT_VERSION or suite != SUITE_AES_256_GCM:
        raise InvalidHeaderError("Nieobsługiwana wersja formatu.")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise InvalidHeaderError("Nieprawidłowy parametr formatu.")
    return chunk_size, seed, file_id


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    key: bytes | bytearray,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    context: bytes = b"",
    total: int | None = None,
    progress: ProgressCallback | None = None,
) -> dict[str, object]:
    """Szyfruje strumień bez ładowania całości do pamięci."""
    raw_key = _validate_key(key)
    chunk_size = _validate_chunk_size(chunk_size)
    if not isinstance(context, bytes):
        raise CryptoError("Nieprawidłowy kontekst kryptograficzny.")
    aes = AESGCM(raw_key)
    header, seed, file_id = _new_header(chunk_size)
    _write_all(dst, header)

    index = 0
    processed = 0
    while True:
        data = _read_chunk(src, chunk_size)
        final = len(data) < chunk_size
        ct_len = len(data) + TAG_LEN
        flags = 1 if final else 0
        nonce = _nonce(seed, index)
        aad = _record_aad(header, context, ct_len, flags)
        ciphertext = aes.encrypt(nonce, data, aad)
        _write_all(dst, RECORD.pack(ct_len, flags) + ciphertext)
        processed += len(data)
        index += 1
        if progress is not None:
            progress(processed, total)
        if final:
            break

    return {
        "format": FORMAT_VERSION,
        "chunk_size": chunk_size,
        "file_id": file_id.hex(),
        "plaintext_size": processed,
        "records": index + 1,
    }


def encrypt_file(
    src_path: str | Path,
    dst_path: str | Path,
    key: bytes | bytearray,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    context: bytes = b"",
    progress: ProgressCallback | None = None,
    overwrite: bool = False,
) -> dict[str, object]:
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    total = src_path.stat().st_size
    with open(src_path, "rb") as src, atomic_output(dst_path, overwrite=overwrite) as dst:
        return encrypt_stream(
            src, dst, key, chunk_size=chunk_size, context=context, total=total, progress=progress
        )


def _decrypt_records(
    src: BinaryIO,
    key: bytes | bytearray,
    *,
    context: bytes = b"",
    total: int | None = None,
    progress: ProgressCallback | None = None,
    emit: Callable[[bytes], None] | None = None,
) -> dict[str, object]:
    raw_key = _validate_key(key)
    aes = AESGCM(raw_key)
    header = _read_exact(src, HEADER_SIZE)
    chunk_size, seed, file_id = _parse_header(header)

    index = 0
    processed = 0
    saw_final = False
    while not saw_final:
        raw_record = _read_exact(src, RECORD.size)
        ct_len, flags = RECORD.unpack(raw_record)
        if flags & ~0x01:
            raise InvalidHeaderError("Nieprawidłowe flagi rekordu.")
        if ct_len < TAG_LEN or ct_len > chunk_size + TAG_LEN:
            raise InvalidHeaderError("Nieprawidłowa długość rekordu.")
        final = bool(flags & 0x01)
        ciphertext = _read_exact(src, ct_len)
        nonce = _nonce(seed, index)
        aad = _record_aad(header, context, ct_len, flags)
        try:
            plaintext = aes.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise IntegrityError(
                "Weryfikacja integralności nie powiodła się. Plik jest uszkodzony lub klucz jest nieprawidłowy."
            ) from exc

        if final:
            if plaintext:
                if len(plaintext) > chunk_size:
                    raise InvalidHeaderError("Nieprawidłowy rekord końcowy.")
                if emit is not None:
                    emit(plaintext)
                processed += len(plaintext)
                if progress is not None:
                    progress(processed, total)
            # Po rekordzie końcowym nie może być żadnych danych.
            if src.read(1):
                raise IntegrityError("Wykryto nieoczekiwane dane po końcu pliku.")
            saw_final = True
        else:
            if len(plaintext) != chunk_size:
                raise IntegrityError("Wykryto uszkodzoną strukturę fragmentów.")
            if emit is not None:
                emit(plaintext)
            processed += len(plaintext)
            index += 1
            if progress is not None:
                progress(processed, total)

    return {
        "format": FORMAT_VERSION,
        "chunk_size": chunk_size,
        "file_id": file_id.hex(),
        "plaintext_size": processed,
    }


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO | None,
    key: bytes | bytearray,
    *,
    context: bytes = b"",
    total: int | None = None,
    progress: ProgressCallback | None = None,
) -> dict[str, object]:
    """Odszyfrowuje strumień. `dst=None` oznacza tylko weryfikację AEAD."""
    if dst is None:
        emit = None
    else:
        def emit(chunk: bytes) -> None:
            _write_all(dst, chunk)

    return _decrypt_records(
        src, key, context=context, total=total, progress=progress, emit=emit
    )


def decrypt_file(
    src_path: str | Path,
    dst_path: str | Path,
    key: bytes | bytearray,
    *,
    context: bytes = b"",
    progress: ProgressCallback | None = None,
    overwrite: bool = False,
) -> dict[str, object]:
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    total = src_path.stat().st_size
    with open(src_path, "rb") as src, atomic_output(dst_path, overwrite=overwrite) as dst:
        return decrypt_stream(
            src, dst, key, context=context, total=total, progress=progress
        )


def iter_decrypt_file(
    src_path: str | Path,
    key: bytes | bytearray,
    *,
    context: bytes = b"",
) -> Iterator[bytes]:
    """Generator strumieniowego odszyfrowywania (np. do pobierania pliku)."""
    src_path = Path(src_path)
    with open(src_path, "rb") as src:
        header = _read_exact(src, HEADER_SIZE)
        chunk_size, seed, file_id = _parse_header(header)
        aes = AESGCM(_validate_key(key))
        index = 0
        while True:
            raw_record = _read_exact(src, RECORD.size)
            ct_len, flags = RECORD.unpack(raw_record)
            if flags & ~0x01:
                raise InvalidHeaderError("Nieprawidłowe flagi rekordu.")
            if ct_len < TAG_LEN or ct_len > chunk_size + TAG_LEN:
                raise InvalidHeaderError("Nieprawidłowa długość rekordu.")
            final = bool(flags & 0x01)
            ciphertext = _read_exact(src, ct_len)
            nonce = _nonce(seed, index)
            aad = _record_aad(header, context, ct_len, flags)
            try:
                plaintext = aes.decrypt(nonce, ciphertext, aad)
            except InvalidTag as exc:
                raise IntegrityError(
                    "Weryfikacja integralności nie powiodła się. Plik jest uszkodzony."
                ) from exc
            if final:
                if len(plaintext) > chunk_size:
                    raise InvalidHeaderError("Nieprawidłowy rekord końcowy.")
                if plaintext:
                    yield plaintext
                if src.read(1):
                    raise IntegrityError("Wykryto nieoczekiwane dane po końcu pliku.")
                return
            if len(plaintext) != chunk_size:
                raise IntegrityError("Wykryto uszkodzoną strukturę fragmentów.")
            yield plaintext
            index += 1


def verify_file(src_path: str | Path, key: bytes | bytearray, *, context: bytes = b"") -> dict[str, object]:
    src_path = Path(src_path)
    total = src_path.stat().st_size
    with open(src_path, "rb") as src:
        return decrypt_stream(src, None, key, context=context, total=total)


def verify_and_hash_file(
    src_path: str | Path, key: bytes | bytearray, *, context: bytes = b""
) -> tuple[dict[str, object], str]:
    """Weryfikuje AEAD i zwraca SHA-256 jawnej treści (bez zapisu na dysk)."""
    import hashlib

    digest = hashlib.sha256()
    info = decrypt_stream_with_hasher(src_path, key, digest, context=context)
    return info, digest.hexdigest()


def decrypt_stream_with_hasher(
    src_path: str | Path,
    key: bytes | bytearray,
    digest: "hashlib._Hash",
    *,
    context: bytes = b"",
) -> dict[str, object]:
    src_path = Path(src_path)
    total = src_path.stat().st_size
    with open(src_path, "rb") as src:
        return _decrypt_records(
            src,
            key,
            context=context,
            total=total,
            emit=digest.update,
        )


def seal(key: bytes | bytearray, plaintext: bytes, *, aad: bytes = b"") -> bytes:
    """Szyfruje małe dane (metadane) AES-256-GCM z losowym nonce."""
    raw_key = _validate_key(key)
    if not isinstance(plaintext, bytes) or not isinstance(aad, bytes):
        raise CryptoError("Nieprawidłowe dane do zaszyfrowania.")
    nonce = os.urandom(SEALED_NONCE_LEN)
    ciphertext = AESGCM(raw_key).encrypt(nonce, plaintext, aad)
    return SEALED_MAGIC + nonce + ciphertext


def open_sealed(key: bytes | bytearray, blob: bytes, *, aad: bytes = b"") -> bytes:
    raw_key = _validate_key(key)
    if not isinstance(blob, bytes) or len(blob) < len(SEALED_MAGIC) + SEALED_NONCE_LEN + TAG_LEN:
        raise InvalidHeaderError("Uszkodzone dane zaszyfrowane.")
    if not hmac.compare_digest(blob[: len(SEALED_MAGIC)], SEALED_MAGIC):
        raise InvalidHeaderError("Nieobsługiwany format danych.")
    nonce = blob[len(SEALED_MAGIC) : len(SEALED_MAGIC) + SEALED_NONCE_LEN]
    ciphertext = blob[len(SEALED_MAGIC) + SEALED_NONCE_LEN :]
    try:
        return AESGCM(raw_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError("Weryfikacja integralności metadanych nie powiodła się.") from exc


def wipe(buffer: bytearray | None) -> None:
    """Best-effort czyszczenie bufora klucza w pamięci Pythona."""
    if buffer is None:
        return
    try:
        buffer[:] = b"\x00" * len(buffer)
    except Exception:
        pass


def random_file_id() -> str:
    return os.urandom(16).hex()
