"""Encrypted vault: random blob names, encrypted index (names/sizes/dates), backup & restore."""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import time
import zipfile
from pathlib import Path

from security.key_management import DecryptionError, derive_subkey, open_sealed, seal, zeroize
from .encryption import decrypt_file, encrypt_file

WIPE_PHRASE = "WIPE SAANAND VAULT"
_ALLOWED = re.compile(r"^(data/[0-9a-f]{32}\.sae|index\.sae|vault\.json)$")


class VaultLocked(Exception):
    pass


class Vault:
    def __init__(self, root: Path, master: bytearray):
        self.root = Path(root)
        self.data = self.root / "data"
        self.data.mkdir(parents=True, exist_ok=True)
        self._master = master
        self._index_path = self.root / "index.sae"

    # --- key handling ---
    def _key(self) -> bytes:
        if self._master is None:
            raise VaultLocked("Vault is locked.")
        return bytes(self._master)

    @property
    def locked(self) -> bool:
        return self._master is None

    def lock(self) -> None:
        if self._master is not None:
            zeroize(self._master)
        self._master = None

    # --- index ---
    def _load_index(self) -> dict:
        if not self._index_path.exists():
            return {}
        blob = self._index_path.read_bytes()
        return json.loads(open_sealed(derive_subkey(self._key(), b"index"), blob, b"SAANAND/v1/index"))

    def _save_index(self, idx: dict) -> None:
        blob = seal(derive_subkey(self._key(), b"index"), json.dumps(idx).encode(), b"SAANAND/v1/index")
        tmp = self._index_path.with_suffix(".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, self._index_path)

    # --- operations ---
    def list_files(self) -> list[dict]:
        idx = self._load_index()
        return sorted(({"id": k, **v} for k, v in idx.items()), key=lambda r: r["name"].lower())

    def import_file(self, src: Path) -> str:
        src = Path(src)
        idx = self._load_index()
        fid = secrets.token_bytes(16)
        encrypt_file(self._key(), src, self.data / f"{fid.hex()}.sae", fid)
        idx[fid.hex()] = {"name": src.name, "size": src.stat().st_size, "added": int(time.time())}
        self._save_index(idx)
        return fid.hex()

    def _blob(self, fid: str) -> Path:
        return self.data / f"{fid}.sae"

    def export_file(self, fid: str, dest: Path) -> None:
        if fid not in self._load_index():
            raise KeyError(fid)
        decrypt_file(self._key(), self._blob(fid), Path(dest))

    def delete(self, fid: str) -> None:
        idx = self._load_index()
        if fid not in idx:
            raise KeyError(fid)
        self._shred(self._blob(fid))
        del idx[fid]
        self._save_index(idx)

    @staticmethod
    def _shred(p: Path) -> None:
        """Single-pass overwrite then unlink. Best effort only: SSD wear-levelling/journaling can
        retain old blocks. Real protection comes from the data being ciphertext."""
        if not p.exists():
            return
        try:
            with open(p, "r+b") as f:
                n = f.seek(0, 2)
                f.seek(0)
                left = n
                while left > 0:
                    k = min(left, 1 << 20)
                    f.write(os.urandom(k))
                    left -= k
                f.flush()
                os.fsync(f.fileno())
        finally:
            p.unlink()

    def wipe_all(self, confirmation: str) -> None:
        """Irreversibly destroy this vault. Requires the exact typed phrase."""
        if confirmation != WIPE_PHRASE:
            raise PermissionError("Confirmation phrase mismatch; nothing was deleted.")
        self.lock()
        for p in self.data.glob("*.sae"):
            self._shred(p)
        for p in (self._index_path, self.root / "vault.json"):
            if p.exists():
                p.unlink()
        shutil.rmtree(self.data, ignore_errors=True)

    # --- backup / restore (ciphertext only; useless without credentials or recovery key) ---
    def backup(self, dest_zip: Path) -> int:
        n = 0
        with zipfile.ZipFile(dest_zip, "w", zipfile.ZIP_STORED) as z:
            for rel in ["vault.json", "index.sae"]:
                if (self.root / rel).exists():
                    z.write(self.root / rel, rel); n += 1
            for p in sorted(self.data.glob("*.sae")):
                z.write(p, f"data/{p.name}"); n += 1
        return n

    @staticmethod
    def restore(src_zip: Path, target: Path) -> int:
        target = Path(target)
        if (target / "vault.json").exists():
            raise FileExistsError("Target already contains a vault; refusing to overwrite.")
        n = 0
        with zipfile.ZipFile(src_zip) as z:
            names = z.namelist()
            for name in names:
                if not _ALLOWED.match(name):
                    raise ValueError(f"Unexpected entry in backup: {name}")
            for name in names:
                out = target / name
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(z.read(name)); n += 1
        return n
