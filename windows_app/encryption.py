"""SAANAND file encryption: chunked AES-256-GCM with per-file subkeys.

File layout:  MAGIC(8) | file_id(16) | nonce_prefix(8) | { ct_len(4,BE) | ct }*
  - per-file key  = HKDF(master, "file", file_id)
  - nonce         = nonce_prefix(8) || chunk_counter(4)
  - AAD           = MAGIC | file_id | chunk_counter(4) | final_flag(1)
Counter + final flag in the AAD defeat chunk reordering, duplication and truncation.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security.key_management import DecryptionError, derive_subkey

MAGIC = b"SAANAND1"
CHUNK = 1 << 20
TAG = 16


def _aad(file_id: bytes, counter: int, final: bool) -> bytes:
    return MAGIC + file_id + struct.pack(">I", counter) + (b"\x01" if final else b"\x00")


def encrypt_file(master: bytes, src: Path, dst: Path, file_id: bytes) -> None:
    key = derive_subkey(master, b"file", file_id)
    aes = AESGCM(key)
    prefix = os.urandom(8)
    tmp = Path(str(dst) + ".part")
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            fo.write(MAGIC + file_id + prefix)
            cur, counter = fi.read(CHUNK), 0
            while True:
                nxt = fi.read(CHUNK) if len(cur) == CHUNK else b""
                final = not nxt
                ct = aes.encrypt(prefix + struct.pack(">I", counter), cur, _aad(file_id, counter, final))
                fo.write(struct.pack(">I", len(ct)) + ct)
                if final:
                    break
                cur, counter = nxt, counter + 1
            fo.flush()
            os.fsync(fo.fileno())
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            tmp.unlink()


def decrypt_file(master: bytes, src: Path, dst: Path) -> None:
    """Decrypt to a temp file and move into place only after every chunk verified."""
    total = os.path.getsize(src)
    tmp = Path(str(dst) + ".part")
    try:
        with open(src, "rb") as fi, open(tmp, "wb") as fo:
            head = fi.read(32)
            if len(head) != 32 or head[:8] != MAGIC:
                raise DecryptionError("not a SAANAND file")
            file_id, prefix = head[8:24], head[24:32]
            aes = AESGCM(derive_subkey(master, b"file", file_id))
            counter = 0
            while True:
                raw = fi.read(4)
                if len(raw) != 4:
                    raise DecryptionError("truncated file")
                (n,) = struct.unpack(">I", raw)
                if n < TAG or n > CHUNK + TAG:
                    raise DecryptionError("bad chunk length")
                ct = fi.read(n)
                if len(ct) != n:
                    raise DecryptionError("truncated file")
                final = fi.tell() == total
                try:
                    fo.write(aes.decrypt(prefix + struct.pack(">I", counter), ct, _aad(file_id, counter, final)))
                except InvalidTag as e:
                    raise DecryptionError("authentication failed") from e
                if final:
                    break
                counter += 1
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            tmp.unlink()
