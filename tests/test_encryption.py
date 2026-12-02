"""Testy silnika szyfrowania AES-256-GCM."""

from __future__ import annotations

import io
import os

import pytest

from core.encryption import (
    IntegrityError,
    InvalidHeaderError,
    decrypt_stream,
    encrypt_stream,
    iter_decrypt_file,
    open_sealed,
    seal,
    verify_file,
)

CHUNK = 16 * 1024


def encrypt_bytes(data: bytes, key: bytes | bytearray) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, key, chunk_size=CHUNK)
    return out.getvalue()


def decrypt_bytes(blob: bytes, key: bytes | bytearray) -> bytes:
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, key)
    return out.getvalue()


@pytest.mark.parametrize(
    "size", [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1, 100_000, 250_000]
)
def test_roundtrip_various_sizes(size):
    key = os.urandom(32)
    data = os.urandom(size)
    blob = encrypt_bytes(data, key)
    assert blob != data
    assert decrypt_bytes(blob, key) == data


def test_nonce_and_file_id_are_unique():
    key = os.urandom(32)
    first = encrypt_bytes(b"ten sam plik", key)
    second = encrypt_bytes(b"ten sam plik", key)
    assert first != second
    # Nagłówek: magic 4 + wersja 1 + suite 1 + chunk 4 + seed 8 + id 16.
    assert first[10:18] != second[10:18]
    assert first[18:34] != second[18:34]


def test_wrong_key_is_rejected():
    blob = encrypt_bytes(b"tajna tresc", os.urandom(32))
    with pytest.raises(IntegrityError):
        decrypt_bytes(blob, os.urandom(32))


@pytest.mark.parametrize("position", [0, 5, 10, 20, 34, 40, -1])
def test_tampering_is_detected(position):
    key = os.urandom(32)
    blob = bytearray(encrypt_bytes(os.urandom(40_000), key))
    blob[position] ^= 0x01
    with pytest.raises((IntegrityError, InvalidHeaderError)):
        decrypt_bytes(bytes(blob), key)


def test_truncation_is_detected():
    key = os.urandom(32)
    blob = bytearray(encrypt_bytes(os.urandom(40_000), key))
    for cut in (1, 5, 20, 1000):
        with pytest.raises((IntegrityError, InvalidHeaderError)):
            decrypt_bytes(bytes(blob[:-cut]), key)


def test_trailing_data_is_detected():
    key = os.urandom(32)
    blob = encrypt_bytes(os.urandom(500), key) + b"dodatek"
    with pytest.raises(IntegrityError):
        decrypt_bytes(blob, key)


def test_verify_file_and_iterator(tmp_path):
    key = os.urandom(32)
    data = os.urandom(CHUNK * 3 + 123)
    path = tmp_path / "blob.enc"
    path.write_bytes(encrypt_bytes(data, key))
    info = verify_file(path, key)
    assert info["plaintext_size"] == len(data)
    assert b"".join(iter_decrypt_file(path, key)) == data


def test_verify_file_rejects_corruption(tmp_path):
    key = os.urandom(32)
    path = tmp_path / "blob.enc"
    path.write_bytes(encrypt_bytes(os.urandom(1000), key))
    raw = bytearray(path.read_bytes())
    raw[60] ^= 0xFF
    path.write_bytes(bytes(raw))
    with pytest.raises(IntegrityError):
        verify_file(path, key)


def test_seal_roundtrip_and_tamper():
    key = os.urandom(32)
    blob = seal(key, b"metadane", aad=b"aad")
    assert open_sealed(key, blob, aad=b"aad") == b"metadane"
    with pytest.raises(IntegrityError):
        open_sealed(key, blob, aad=b"inne")
    with pytest.raises(IntegrityError):
        open_sealed(os.urandom(32), blob, aad=b"aad")
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(IntegrityError):
        open_sealed(key, bytes(tampered), aad=b"aad")


def test_invalid_key_and_context_are_rejected():
    with pytest.raises(Exception):
        encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), b"krotki")
    with pytest.raises(Exception):
        encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), os.urandom(32), context="niebytes")  # type: ignore[arg-type]
