"""Headless tests for the crypto/auth/storage core.  Run:  python -m tests.test_core"""
import os, tempfile, time, zipfile
from pathlib import Path

from security.key_management import KdfParams, DecryptionError
from security import integrity, recovery as rec
from windows_app.config import Config
from windows_app.device_identity import DeviceIdentity
from windows_app.authentication import AuthManager, AuthError, LockedOut
from windows_app.storage import Vault, WIPE_PHRASE
from windows_app.encryption import CHUNK, decrypt_file, encrypt_file

FAST = KdfParams(1, 8192, 1)
QAS = [("First pet?", "Rex"), ("Street?", "Elm Road"), ("Teacher?", "Mrs Rao")]
P1, P2 = "correct horse 1", "battery staple 2"


def mk(tmp):
    cfg = Config(Path(tmp)); return cfg, AuthManager(cfg, DeviceIdentity(cfg.dir), FAST)


def answer_for(auth):
    idx, _ = auth.challenge(); return QAS[idx][1]


def test_auth_and_lockout():
    with tempfile.TemporaryDirectory() as t:
        cfg, a = mk(t)
        rk, m = a.setup(P1, P2, QAS)
        assert a.login(P1, P2, answer_for(a)) == m
        assert a.login(P1, P2, answer_for(a).upper() + "  ") == m   # case/space-insensitive answers
        for _ in range(cfg.get("max_failed_attempts")):
            try: a.login(P1, "wrong-password", answer_for(a)); assert False
            except AuthError: pass
        try: a.login(P1, P2, answer_for(a)); assert False, "should be locked"
        except LockedOut: pass
        st = a._load_state(); st["locked_until"] = 0; a._save_state(st)
        assert a.login(P1, P2, answer_for(a)) == m                   # lockout never destroys data
        (cfg.dir / "auth_state.json").write_text('{"failed":0,"locked_until":0,"challenge":1,"mac":"x"}')
        try: a.login(P1, P2, QAS[1][1]); assert False
        except LockedOut: pass                                       # tampered state => penalty


def test_device_binding_and_recovery():
    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        cfg, a = mk(t1); rk, m = a.setup(P1, P2, QAS)
        cfg2 = Config(Path(t2)); cfg2.set("vault_path", str(cfg.vault_dir))   # same vault, other "machine"
        b = AuthManager(cfg2, DeviceIdentity(cfg2.dir), FAST)
        try: b.login(P1, P2, answer_for(b)); assert False
        except AuthError: pass
        assert b.recover(rk.lower(), "new pass 12345", "other pass 6789", QAS) == m
        assert b.login("new pass 12345", "other pass 6789", answer_for(b)) == m
        try: b.recover("AAAAA-AAAAA", P1, P2, QAS); assert False
        except (ValueError, AuthError): pass


def test_unique_keys_per_install():
    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        (_, m1), (_, m2) = mk(t1)[1].setup(P1, P2, QAS), mk(t2)[1].setup(P1, P2, QAS)
        assert m1 != m2


def test_file_encryption_edges():
    with tempfile.TemporaryDirectory() as t:
        t = Path(t); m = os.urandom(32); fid = os.urandom(16)
        for size in (0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5):
            src = t / "s"; src.write_bytes(os.urandom(size))
            encrypt_file(m, src, t / "e", fid); decrypt_file(m, t / "e", t / "d")
            assert (t / "d").read_bytes() == src.read_bytes(), size
            (t / "d").unlink()
        # tamper / truncate / wrong key
        raw = (t / "e").read_bytes()
        for bad in (raw[:-1], raw[:40], raw[:50] + bytes([raw[50] ^ 1]) + raw[51:]):
            (t / "bad").write_bytes(bad)
            try: decrypt_file(m, t / "bad", t / "o"); assert False
            except DecryptionError: pass
            assert not (t / "o").exists() and not (t / "o.part").exists()
        try: decrypt_file(os.urandom(32), t / "e", t / "o"); assert False
        except DecryptionError: pass


def test_vault_backup_wipe():
    with tempfile.TemporaryDirectory() as t:
        t = Path(t); cfg, a = mk(t / "app"); _, m = a.setup(P1, P2, QAS)
        v = Vault(cfg.vault_dir, bytearray(m))
        f = t / "secret-plans.txt"; f.write_bytes(b"top secret " * 1000)
        fid = v.import_file(f)
        assert all(b"secret-plans" not in p.name.encode() and b"secret-plans" not in p.read_bytes()
                   for p in cfg.vault_dir.rglob("*") if p.is_file())      # names not in plaintext
        v.export_file(fid, t / "out.txt"); assert (t / "out.txt").read_bytes() == f.read_bytes()
        v.backup(t / "bk.zip")
        v2 = Vault.restore(t / "bk.zip", t / "restored"); assert v2 >= 3
        v3 = Vault(t / "restored", bytearray(m)); assert v3.list_files()[0]["name"] == "secret-plans.txt"
        try: v.wipe_all("wipe"); assert False
        except PermissionError: pass
        assert len(v.list_files()) == 1                                   # nothing deleted
        v.lock()
        try: v.list_files(); assert False
        except Exception: pass
        Vault(cfg.vault_dir, bytearray(m)).wipe_all(WIPE_PHRASE)
        assert not (cfg.vault_dir / "vault.json").exists()
        with zipfile.ZipFile(t / "evil.zip", "w") as z: z.writestr("../x", "1")
        try: Vault.restore(t / "evil.zip", t / "r2"); assert False
        except ValueError: pass


def test_integrity_and_recovery_format():
    with tempfile.TemporaryDirectory() as t:
        t = Path(t); (t / "a").write_text("x"); (t / "b").write_text("y")
        integrity.generate_manifest(t, t / "SHA256SUMS")
        assert integrity.verify_manifest(t / "SHA256SUMS") == []
        (t / "a").write_text("z"); assert integrity.verify_manifest(t / "SHA256SUMS") == ["MISMATCH a"]
    k = rec.generate_recovery_key(); assert rec.parse_recovery_key(rec.format_recovery_key(k)) == k


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            s = time.time(); f(); print(f"PASS {n} ({time.time()-s:.1f}s)")
