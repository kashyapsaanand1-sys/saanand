# SAANAND cryptographic design (v1)

All code is in `security/` and `windows_app/{encryption,authentication,storage,device_identity}.py` (~600 lines total).
Primitives come only from `cryptography` (AES-GCM, HKDF-SHA256) and `argon2-cffi` (Argon2id). No custom primitives.

## Key hierarchy
```
Argon2id(password1, salt1) ┐
Argon2id(password2, salt2) ├─ length-prefixed ─ HKDF-SHA256(salt=install_salt, info="…KEK/q<i>") ─ KEK_i
Argon2id(answer_i, salt3_i)┘          ^
device_secret ───────────────────────┘
KEK_i ─ AES-256-GCM(aad = vault_id | i) ─> wrapped MASTER KEY   (i = 0,1,2: one copy per question)
RecoveryKey(256-bit) ─ HKDF ─ AES-256-GCM ─> wrapped MASTER KEY
MASTER KEY ─ HKDF("index") ─> index key          MASTER KEY ─ HKDF("file", file_id) ─> per-file key
```
- Argon2id: 64 MiB, t=3, p=4 per factor (stored in header, tunable). Answers are NFKC + casefold + whitespace-collapsed.
- Master key: 256 bits from `os.urandom`, unique per installation — **no two installs share keys**.
- `device_secret = HKDF(install_secret || machine_fingerprint)`. `install_secret` is random, kept in `install.key`
  (Windows DPAPI-protected). A copied vault will not open elsewhere with credentials alone; the recovery key is the
  deliberate migration path.
- Only the *challenged* question's wrap is attempted at login; the challenge is sticky until success (no re-rolling).

## Files
Chunked AES-256-GCM (1 MiB), nonce = random 64-bit prefix + 32-bit counter, AAD = magic + file_id + counter + final-flag.
Defeats reordering, duplication, truncation. Decryption writes to `.part` and renames only after all chunks verify.
Blob names are random 128-bit IDs. Original names, sizes and dates live in an AES-GCM-encrypted index.

## Lockout / destruction policy
Exponential back-off (configurable) stored in an HMAC-protected state file. **No password input ever deletes data.**
Destruction exists in exactly one place: `Vault.wipe_all()`, which requires the exact phrase `WIPE SAANAND VAULT`
typed after a warning dialog. "Emergency lock" is non-destructive.

## Known limitations (read these)
1. **Lockout is not a cryptographic control.** An attacker with the files can brute-force offline; Argon2id cost and
   password strength are the real defence. Use long, unique passwords.
2. Device binding is only as strong as `install.key` protection: DPAPI protects against other Windows accounts,
   not against malware running as you.
3. Python cannot guarantee key zeroization; `zeroize()` is best effort. Hibernation/pagefile may capture keys.
4. Secure delete overwrites once; SSD/journaling filesystems may retain copies. Ciphertext-at-rest is the real protection.
5. Ciphertext sizes leak approximate file sizes; file count is visible. The index has no rollback protection
   (an attacker with write access could restore an older index/blobs).
6. Question text is stored in clear in `vault.json` (needed before login) — do not put secrets in questions.
7. The wallpaper disguise is obscurity, not security. Assume an adversary can read the source (it's open).
8. This code has **not been independently audited**. Treat it as review-ready, not review-passed.
