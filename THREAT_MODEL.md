# Threat model

## In scope (defended)
| Threat | Mitigation |
|---|---|
| Lost/stolen drive or copied vault folder | AES-256-GCM, Argon2id×3, random names, encrypted index, device binding |
| Casual snooping at an unlocked PC | Idle auto-lock, privacy screen, remote-support mode, emergency lock, no decrypted previews |
| File tampering/truncation | GCM + counter/final-flag AAD; atomic writes; SHA-256 release manifests |
| Accidental data loss | Wipe only via typed phrase; lockout never deletes; backups; recovery key |
| Cross-install key reuse | Random master key + install secret per installation |
| Supply chain (ISO) | Tor Browser GPG-verified with pinned fingerprint; SHA256SUMS for releases |

## Out of scope (not defended)
- Malware/keyloggers/screen-capture running on the host, or a compromised OS.
- Cold-boot / memory forensics while unlocked; hibernation files.
- Coercion ("rubber-hose") — no deniable/hidden volume is implemented.
- Traffic analysis beyond what Tor Browser itself provides; the Linux VM's network is off unless enabled.
- A determined adversary who identifies the app as SAANAND (the disguise is cosmetic).

## Deliberate non-features
- No auto-wipe on failed logins (conflicts with accident-safety requirement).
- No disabling of OS security, accessibility or monitoring; privacy features only act on SAANAND's own windows.
- No telemetry, update checks, or network calls from the Windows app.
