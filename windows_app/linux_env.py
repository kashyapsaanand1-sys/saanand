"""Launch the SAANAND Linux ISO in QEMU (optional). Networking is OFF unless explicitly enabled."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


def find_qemu() -> str | None:
    exe = shutil.which("qemu-system-x86_64")
    if exe:
        return exe
    for base in (os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")):
        cand = Path(base) / "qemu" / "qemu-system-x86_64.exe"
        if base and cand.exists():
            return str(cand)
    return None


def build_command(qemu: str, iso: Path, *, memory_mb: int = 2048, network: bool = False,
                  data_drive: Path | None = None) -> list[str]:
    cmd = [qemu, "-m", str(memory_mb), "-smp", "2", "-cdrom", str(iso), "-boot", "d",
           "-name", "SAANAND Linux", "-device", "virtio-vga", "-display", "gtk"]
    cmd += ["-nic", "user,model=virtio-net-pci"] if network else ["-nic", "none"]
    if data_drive:
        cmd += ["-drive", f"file={data_drive},format=raw,if=virtio"]
    return cmd


def launch(iso: Path, **kw) -> subprocess.Popen:
    qemu = find_qemu()
    if not qemu:
        raise FileNotFoundError("QEMU not found. Install QEMU, or boot the ISO from DVD/USB directly.")
    if not Path(iso).is_file():
        raise FileNotFoundError(f"ISO not found: {iso}")
    return subprocess.Popen(build_command(qemu, Path(iso), **kw))
