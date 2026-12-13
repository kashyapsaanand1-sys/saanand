"""SHA-256 manifests (sha256sum-compatible) for release and vault verification.

    python -m security.integrity generate <dir> <out_manifest>
    python -m security.integrity verify   <manifest> [base_dir]
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_manifest(base: Path, out: Path) -> int:
    base, out = Path(base).resolve(), Path(out).resolve()
    lines = []
    for p in sorted(base.rglob("*")):
        if p.is_file() and p.resolve() != out:
            lines.append(f"{sha256_file(p)}  {p.relative_to(base).as_posix()}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def verify_manifest(manifest: Path, base: Path | None = None) -> list[str]:
    manifest = Path(manifest)
    base = Path(base) if base else manifest.parent
    problems = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        target = (base / name).resolve()
        if base.resolve() not in target.parents:
            problems.append(f"REJECTED path outside base: {name}")
        elif not target.is_file():
            problems.append(f"MISSING {name}")
        elif sha256_file(target) != digest:
            problems.append(f"MISMATCH {name}")
    return problems


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "generate":
        print(f"{generate_manifest(Path(sys.argv[2]), Path(sys.argv[3]))} files hashed")
    elif len(sys.argv) >= 3 and sys.argv[1] == "verify":
        bad = verify_manifest(Path(sys.argv[2]), Path(sys.argv[3]) if len(sys.argv) > 3 else None)
        print("\n".join(bad) if bad else "OK: all files match")
        sys.exit(1 if bad else 0)
    else:
        print(__doc__)
        sys.exit(2)
