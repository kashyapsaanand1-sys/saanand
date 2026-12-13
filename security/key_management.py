"""SAANAND key hierarchy (format v1). See SECURITY.md for the full design.

    Argon2id(password1)  \
    Argon2id(password2)   >-- HKDF-SHA256 --> KEK_q  (one per security question q)
    Argon2id(answer_q)   /          ^
    device_secret ------------------+
    KEK_q --AES-256-GCM--> wrapped copy of MASTER KEY   (3 copies, one per question)
    RecoveryKey --HKDF--> AES-256-GCM --> another wrapped copy of MASTER KEY
    MASTER KEY --HKDF(label, context)--> index key, per-file keys
"""
from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass, asdict

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT_VERSION = 1
KEY_LEN = 32
NONCE_LEN = 12
SALT_LEN = 16
_PREFIX = b"SAANAND/v1/"


class DecryptionError(Exception):
    """Wrong key or tampered ciphertext (deliberately indistinguishable)."""


@dataclass(frozen=True)
class KdfParams:
    time_cost: int = 3
    memory_kib: int = 65536  # 64 MiB per factor
    parallelism: int = 4

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "KdfParams":
        return KdfParams(int(d["time_cost"]), int(d["memory_kib"]), int(d["parallelism"]))


def normalize_password(s: str) -> bytes:
    return unicodedata.normalize("NFKC", s).encode("utf-8")


def normalize_answer(s: str) -> bytes:
    s = unicodedata.normalize("NFKC", s)
    return " ".join(s.split()).casefold().encode("utf-8")


def stretch(secret: bytes, salt: bytes, p: KdfParams) -> bytes:
    return hash_secret_raw(secret=secret, salt=salt, time_cost=p.time_cost,
                           memory_cost=p.memory_kib, parallelism=p.parallelism,
                           hash_len=KEY_LEN, type=Type.ID)


def _lp(*parts: bytes) -> bytes:
    """Length-prefixed concatenation (prevents ambiguity between fields)."""
    return b"".join(len(x).to_bytes(4, "big") + x for x in parts)


def derive_kek(password1: str, password2: str, answer: str, *, salt1: bytes, salt2: bytes,
               salt3: bytes, install_salt: bytes, question_index: int,
               device_secret: bytes, params: KdfParams) -> bytes:
    k1 = stretch(normalize_password(password1), salt1, params)
    k2 = stretch(normalize_password(password2), salt2, params)
    k3 = stretch(normalize_answer(answer), salt3, params)
    ikm = _lp(k1, k2, k3, device_secret)
    return HKDF(hashes.SHA256(), KEY_LEN, install_salt,
                _PREFIX + b"KEK/q" + str(question_index).encode()).derive(ikm)


def derive_subkey(master: bytes, label: bytes, context: bytes = b"") -> bytes:
    return HKDF(hashes.SHA256(), KEY_LEN, None, _PREFIX + label + b"/" + context).derive(bytes(master))


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_LEN + 16:
        raise DecryptionError("blob too short")
    try:
        return AESGCM(bytes(key)).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag as e:
        raise DecryptionError("authentication failed") from e


def zeroize(buf) -> None:
    """Best-effort in-place wipe of a bytearray (CPython cannot guarantee no other copies)."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0
