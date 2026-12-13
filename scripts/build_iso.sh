#!/usr/bin/env bash
# Post-build: size check against DVD-R capacity + SHA-256 manifest for the release folder.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; ISO="${1:-$ROOT/saanand-linux.iso}"
LIMIT=$((4400*1024*1024))   # DVD-R 4.7 GB = ~4.38 GiB usable
SIZE=$(stat -c %s "$ISO"); echo "ISO size: $((SIZE/1024/1024)) MiB"
[ "$SIZE" -le "$LIMIT" ] || { echo "ISO too large for single-layer DVD-R"; exit 1; }
mkdir -p "$ROOT/release"; cp "$ISO" "$ROOT/release/"
[ -f "$ROOT/dist/SAANAND.exe" ] && cp "$ROOT/dist/SAANAND.exe" "$ROOT/release/"
cd "$ROOT/release" && python3 -m security.integrity generate . SHA256SUMS 2>/dev/null \
  || (cd "$ROOT" && PYTHONPATH="$ROOT" python3 -m security.integrity generate release release/SHA256SUMS)
echo "Burn the contents of release/ (or the ISO alone) to DVD-R, then verify:  sha256sum -c SHA256SUMS"
