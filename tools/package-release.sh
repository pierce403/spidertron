#!/usr/bin/env bash
set -euo pipefail
# Wrapper preserving `bash tools/package-release.sh [out_dir] [--target ...]` compatibility.
exec python3 "$(dirname "$0")/package-release.py" "$@"
