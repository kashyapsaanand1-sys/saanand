"""Recovery-key generation, formatting and master-key wrapping."""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .key_management import DecryptionError, KEY_LEN, open_sealed, seal


def generate_recovery_key() -> bytes:
    return os.urandom(32)


def format_recovery_key(raw: bytes) -> str:
    """256-bit key + 4-byte SHA-256 checksum, base32, grouped for transcription."""
    body = raw + hashlib.sha256(raw).digest()[:4]
    s = base64.b32encode(body).decode().rstrip("=")
    return "-".join(s[i:i + 5] for i in range(0, len(s), 5))


def parse_recovery_key(text: str) -> bytes:
    s = "".join(text.split()).replace("-", "").upper()
    s += "=" * (-len(s) % 8)
    try:
        body = base64.b32decode(s)
    except Exception as e:
        raise ValueError("Malformed recovery key") from e
    raw, chk = body[:32], body[32:]
    if len(body) != 36 or hashlib.sha256(raw).digest()[:4] != chk:
        raise ValueError("Recovery key checksum mismatch (typo?)")
    return raw


def _kek(raw: bytes) -> bytes:
    return HKDF(hashes.SHA256(), KEY_LEN, None, b"SAANAND/v1/RECOVERY").derive(raw)


def wrap_master(master: bytes, raw: bytes, vault_id: bytes) -> bytes:
    return seal(_kek(raw), bytes(master), b"SAANAND/v1/recovery|" + vault_id)


def unwrap_master(blob: bytes, raw: bytes, vault_id: bytes) -> bytes:
    return open_sealed(_kek(raw), blob, b"SAANAND/v1/recovery|" + vault_id)
