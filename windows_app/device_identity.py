"""Per-installation cryptographic identity and device binding.

install.key holds {vault/installation id, 32-byte random install secret}, protected with
Windows DPAPI (bound to the Windows user account) where available. The device secret mixes
that install secret with a machine fingerprint, so a copied vault is useless without BOTH the
original install.key and the same machine -- or the recovery key.
"""
from __future__ import annotations

import hashlib
import os
import sys
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def machine_fingerprint() -> bytes:
    guid = None
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                                0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                guid = winreg.QueryValueEx(k, "MachineGuid")[0]
        except OSError:
            guid = None
    else:
        for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                guid = Path(p).read_text().strip()
                break
            except OSError:
                continue
    if not guid:
        guid = f"mac-{uuid.getnode():012x}"
    return hashlib.sha256(b"SAANAND/v1/device|" + guid.encode()).digest()


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def mk(b: bytes):
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    inb, keep1 = mk(data)
    ent, keep2 = mk(b"SAANAND/v1/dpapi")
    out = BLOB()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if protect:
        ok = fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out))
    else:
        ok = fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out))
    if not ok:
        raise OSError("DPAPI operation failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


class DeviceIdentity:
    def __init__(self, data_dir: Path):
        self.path = Path(data_dir) / "install.key"
        if self.path.exists():
            raw = self.path.read_bytes()
            plain = _dpapi(raw, False) if sys.platform == "win32" else raw
        else:
            plain = os.urandom(16) + os.urandom(32)
            raw = _dpapi(plain, True) if sys.platform == "win32" else plain
            self.path.write_bytes(raw)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        if len(plain) != 48:
            raise ValueError("install.key is corrupt")
        self.install_id = plain[:16]
        self._secret = plain[16:]

    @property
    def install_secret(self) -> bytes:
        return self._secret

    def device_secret(self) -> bytes:
        return HKDF(hashes.SHA256(), 32, self.install_id,
                    b"SAANAND/v1/device-secret").derive(self._secret + machine_fingerprint())

    def lockout_mac_key(self) -> bytes:
        return HKDF(hashes.SHA256(), 32, None, b"SAANAND/v1/lockout-mac").derive(self._secret)
