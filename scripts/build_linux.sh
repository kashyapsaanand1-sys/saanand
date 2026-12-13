#!/usr/bin/env bash
set -euo pipefail
exec "$(dirname "$0")/../linux_environment/build.sh" "$@"
