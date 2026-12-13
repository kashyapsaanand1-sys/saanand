#!/usr/bin/env bash
# Builds the SAANAND live ISO with Debian live-build. Run as root on Debian/Ubuntu.
#   sudo TOR_VERSION=<current Tor Browser version> ./build.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HERE/build}"
: "${TOR_VERSION:?Set TOR_VERSION to the current Tor Browser release (see torproject.org/download)}"
[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }
apt-get update -q && apt-get install -y -q live-build debootstrap squashfs-tools xorriso curl gnupg
mkdir -p "$WORK" && cd "$WORK"
lb clean --purge >/dev/null 2>&1 || true
lb config --distribution bookworm --architectures amd64 --binary-images iso-hybrid \
  --debian-installer none --archive-areas main --apt-recommends false \
  --iso-application SAANAND --iso-volume SAANAND --memtest none \
  --chroot-squashfs-compression-type xz --firmware-chroot false --firmware-binary false \
  --bootappend-live "boot=live components username=user hostname=saanand quiet"
mkdir -p config/package-lists config/includes.chroot/etc config/hooks/live
grep -v '^\s*#' "$HERE/packages.txt" | grep -v '^\s*$' > config/package-lists/saanand.list.chroot
cp -a "$HERE/configuration/includes.chroot/." config/includes.chroot/
cp -a "$HERE/configuration/hooks/." config/hooks/live/
echo "TOR_VERSION=$TOR_VERSION" > config/includes.chroot/etc/saanand-build.env
lb build 2>&1 | tee build.log
ISO="$(ls -1 *.iso | head -1)"
mv "$ISO" "$HERE/../saanand-linux.iso"
echo "ISO: $(readlink -f "$HERE/../saanand-linux.iso")"
