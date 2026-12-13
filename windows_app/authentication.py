"""Three-factor authentication: password 1 + password 2 + one randomly chosen security question.

The master key is wrapped three times (once per question). Logging in derives the KEK for the
challenged question only. A wrong factor is indistinguishable from any other wrong factor.
Lockout is exponential back-off. NO input can ever trigger data destruction.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from security import recovery as rec
from security.key_management import (DecryptionError, FORMAT_VERSION, KdfParams, SALT_LEN,
                                     derive_kek, open_sealed, seal, zeroize)
from .config import Config
from .device_identity import DeviceIdentity

b64e = lambda b: base64.b64encode(b).decode()
b64d = lambda s: base64.b64decode(s)


class AuthError(Exception):
    pass


class LockedOut(AuthError):
    def __init__(self, seconds: int):
        super().__init__(f"Too many failed attempts. Try again in {seconds}s.")
        self.seconds = seconds


def _aad(vault_id: bytes, idx: int) -> bytes:
    return b"SAANAND/v1/master|" + vault_id + b"|q" + str(idx).encode()


class AuthManager:
    MIN_PW, MIN_ANS = 8, 3

    def __init__(self, cfg: Config, identity: DeviceIdentity, kdf: KdfParams | None = None):
        self.cfg, self.identity = cfg, identity
        self.kdf = kdf or KdfParams()
        self.state_path = cfg.dir / "auth_state.json"

    # ---------- header ----------
    @property
    def header_path(self) -> Path:
        return self.cfg.vault_dir / "vault.json"

    def is_initialized(self) -> bool:
        return self.header_path.exists()

    def _header(self) -> dict:
        return json.loads(self.header_path.read_text("utf-8"))

    def _write_header(self, h: dict) -> None:
        tmp = self.header_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(h, indent=2), "utf-8")
        os.replace(tmp, self.header_path)

    def _validate(self, p1, p2, qas):
        if len(p1) < self.MIN_PW or len(p2) < self.MIN_PW:
            raise ValueError(f"Passwords must be at least {self.MIN_PW} characters.")
        if p1 == p2:
            raise ValueError("The two passwords must differ.")
        if len(qas) != 3 or len({q.strip().casefold() for q, _ in qas}) != 3:
            raise ValueError("Provide three different security questions.")
        for q, a in qas:
            if not q.strip() or len(a.strip()) < self.MIN_ANS:
                raise ValueError(f"Each answer needs at least {self.MIN_ANS} characters.")

    def _build_header(self, master: bytes, vault_id: bytes, p1, p2, qas, recovery_blob: str) -> dict:
        install_salt = os.urandom(SALT_LEN)
        s1, s2 = os.urandom(SALT_LEN), os.urandom(SALT_LEN)
        dev = self.identity.device_secret()
        wrapped, qsalts = [], []
        for i, (_, ans) in enumerate(qas):
            s3 = os.urandom(SALT_LEN)
            kek = derive_kek(p1, p2, ans, salt1=s1, salt2=s2, salt3=s3, install_salt=install_salt,
                             question_index=i, device_secret=dev, params=self.kdf)
            wrapped.append(b64e(seal(kek, bytes(master), _aad(vault_id, i))))
            qsalts.append(b64e(s3))
        return {"app": "SAANAND", "format": FORMAT_VERSION, "vault_id": vault_id.hex(),
                "kdf": self.kdf.to_dict(), "install_salt": b64e(install_salt),
                "salt_p1": b64e(s1), "salt_p2": b64e(s2), "salt_q": qsalts,
                "questions": [q.strip() for q, _ in qas], "wrapped_master": wrapped,
                "recovery_wrapped": recovery_blob, "created": int(time.time())}

    # ---------- lockout state (HMAC-protected, tamper -> penalty) ----------
    def _mac(self, body: dict) -> str:
        msg = json.dumps(body, sort_keys=True).encode()
        return hmac.new(self.identity.lockout_mac_key(), msg, hashlib.sha256).hexdigest()

    def _load_state(self) -> dict:
        fresh = {"failed": 0, "locked_until": 0, "challenge": None}
        if not self.state_path.exists():
            return fresh
        try:
            d = json.loads(self.state_path.read_text("utf-8"))
            mac = d.pop("mac", "")
            if hmac.compare_digest(mac, self._mac(d)):
                return d
        except (OSError, ValueError):
            pass
        return {"failed": self.cfg.get("max_failed_attempts"), "locked_until": time.time() + 60,
                "challenge": None}  # tampering -> short lockout

    def _save_state(self, d: dict) -> None:
        d = {k: d[k] for k in ("failed", "locked_until", "challenge")}
        d["mac"] = self._mac(d)
        self.state_path.write_text(json.dumps(d), "utf-8")

    def _check_lock(self, st: dict) -> None:
        if st["locked_until"] > time.time():
            raise LockedOut(int(st["locked_until"] - time.time()) + 1)

    def attempts_left(self) -> int:
        return max(0, self.cfg.get("max_failed_attempts") - self._load_state()["failed"])

    # ---------- public API ----------
    def challenge(self) -> tuple[int, str]:
        st = self._load_state()
        if st["challenge"] not in (0, 1, 2):
            st["challenge"] = secrets.randbelow(3)   # sticky until success: no re-rolling
            self._save_state(st)
        return st["challenge"], self._header()["questions"][st["challenge"]]

    def setup(self, p1: str, p2: str, qas: list[tuple[str, str]]) -> tuple[str, bytearray]:
        if self.is_initialized():
            raise AuthError("Vault already initialised.")
        self._validate(p1, p2, qas)
        master = bytearray(os.urandom(32))
        vault_id = os.urandom(16)
        rk = rec.generate_recovery_key()
        blob = b64e(rec.wrap_master(bytes(master), rk, vault_id))
        self._write_header(self._build_header(bytes(master), vault_id, p1, p2, qas, blob))
        self._save_state({"failed": 0, "locked_until": 0, "challenge": None})
        return rec.format_recovery_key(rk), master

    def login(self, p1: str, p2: str, answer: str) -> bytearray:
        st = self._load_state()
        self._check_lock(st)
        idx, _ = self.challenge()
        st = self._load_state()
        h = self._header()
        try:
            kek = derive_kek(p1, p2, answer, salt1=b64d(h["salt_p1"]), salt2=b64d(h["salt_p2"]),
                             salt3=b64d(h["salt_q"][idx]), install_salt=b64d(h["install_salt"]),
                             question_index=idx, device_secret=self.identity.device_secret(),
                             params=KdfParams.from_dict(h["kdf"]))
            master = open_sealed(kek, b64d(h["wrapped_master"][idx]), _aad(bytes.fromhex(h["vault_id"]), idx))
        except DecryptionError:
            st["failed"] += 1
            over = st["failed"] - self.cfg.get("max_failed_attempts")
            if over >= 0:
                st["locked_until"] = time.time() + min(86400, self.cfg.get("lockout_base_seconds") * 2 ** over)
            self._save_state(st)
            raise AuthError("Authentication failed.") from None
        self._save_state({"failed": 0, "locked_until": 0, "challenge": None})
        return bytearray(master)

    def recover(self, recovery_key: str, p1: str, p2: str, qas) -> bytearray:
        """Regain access with the recovery key and set NEW credentials (also on a new machine)."""
        self._validate(p1, p2, qas)
        h = self._header()
        vid = bytes.fromhex(h["vault_id"])
        try:
            master = rec.unwrap_master(b64d(h["recovery_wrapped"]), rec.parse_recovery_key(recovery_key), vid)
        except DecryptionError:
            raise AuthError("Recovery key rejected.") from None
        self._write_header(self._build_header(master, vid, p1, p2, qas, h["recovery_wrapped"]))
        self._save_state({"failed": 0, "locked_until": 0, "challenge": None})
        return bytearray(master)

    def change_credentials(self, master: bytes, p1: str, p2: str, qas) -> None:
        self._validate(p1, p2, qas)
        h = self._header()
        self._write_header(self._build_header(bytes(master), bytes.fromhex(h["vault_id"]),
                                              p1, p2, qas, h["recovery_wrapped"]))
        self._save_state({"failed": 0, "locked_until": 0, "challenge": None})

    def forget_local_state(self) -> None:
        for p in (self.state_path,):
            if p.exists():
                p.unlink()
