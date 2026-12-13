# SAANAND — portable encrypted workspace

Windows app (Python/Tkinter) that presents as a wallpaper manager; clicking the logo **four times**
opens a three-factor-protected AES-256-GCM encrypted vault. Companion Debian-based live ISO
(Xfce, terminal, Python, Git, net tools, official Tor Browser) fits on a DVD-R.
Fully offline by default; no telemetry; no cloud dependency.

## Status — what is tested vs. not
| Component | State |
|---|---|
| Crypto, auth, lockout, vault, backup/restore, recovery, integrity | **Implemented, unit-tested** (`python -m tests.test_core`) |
| Tkinter GUI (logo gesture, setup/login, workspace, privacy screen, emergency lock) | **Implemented, smoke-tested headlessly on Linux**; not yet run on real Windows |
| PyInstaller EXE (`scripts\\build_windows.bat`) | Written; **not built here** (needs Windows) |
| Windows DPAPI / MachineGuid / wallpaper-setter paths | Written; **not run here** (Windows-only) |
| Linux ISO (`linux_environment/build.sh`) | Written; **not built here**. Expect to debug live-build on first run |
| QEMU launcher | Written; untested |

## Quick start (development)
```
pip install -r requirements.txt
python -m tests.test_core
python -m windows_app.main
```
Click the **S** logo 4× within 3 s → first run shows setup (2 passwords, 3 questions, recovery key).

## Build the Windows EXE
`scripts\\build_windows.bat` → `dist\\SAANAND.exe` + `dist\\SHA256SUMS`.

## Build the ISO (Debian/Ubuntu host, root)
```
sudo TOR_VERSION=<current Tor Browser version> scripts/build_linux.sh
scripts/build_iso.sh          # size check (<= DVD-R) + SHA256SUMS in release/
```
Tor Browser is downloaded at build time and GPG-verified against a pinned key fingerprint;
**verify that fingerprint yourself** against torproject.org. Expected ISO size ≈ 1.5–2.5 GB.

## Persistent storage (DVD-R is read-only)
- Windows: set `vault_path` in `%APPDATA%\\SAANAND\\config.json` to a folder on an external drive.
- Linux live: `saanand-vault init /dev/sdXN` (LUKS2/Argon2id, double-confirmation), then `open`/`close`.

## Networking
SAANAND itself never opens a network connection (the status indicator only checks for a local route,
sending no packets). Linux boots with NetworkManager disabled; `saanand-net on|off`. The QEMU
launcher defaults to `-nic none` and asks per session.

## Layout
`windows_app/` GUI + auth + vault · `security/` key hierarchy, recovery, integrity ·
`linux_environment/` live-build config · `scripts/` builds · `tests/`
See `SECURITY.md` (design) and `THREAT_MODEL.md`.

## Publish to GitHub

1. Create an empty repository on GitHub named `SAANAND` (do not add a README if this folder already has one).
2. Open PowerShell in this project folder and run:

```powershell
git init
git add .
git commit -m "Initial SAANAND source"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/SAANAND.git
git push -u origin main
```

3. On GitHub, open **Actions** and run **Build SAANAND for Windows** (or push a version tag such as `v0.1.0`).
4. Open the completed workflow run and download the `SAANAND-Windows` artifact. It contains `SAANAND.exe`.

Do not commit vault contents, recovery keys, passwords, local config files, or personal data. The `.gitignore` excludes common local/build artifacts, but inspect `git status` before every push.

## Build the EXE locally on Windows

Install Python 3.12 (64-bit) and Git. Then double-click `scripts\\build_windows.bat`, or run it from PowerShell:

```powershell
.\\scripts\\build_windows.bat
```

The output is `dist\\SAANAND.exe`. The first build requires internet access to install Python packages. Run the EXE on a test account and test recovery/backup before storing important files.

## Important build limitations

The source archive contains the Windows application and Linux live-build configuration; it is not itself a finished EXE or ISO. The Windows executable must be built on Windows (or via the included GitHub Actions workflow). The Linux ISO must be built on a compatible Debian/Ubuntu host with `live-build`, root privileges, and network access to fetch packages and the Tor Browser. The ISO build has not been executed in this environment.
