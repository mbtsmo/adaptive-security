#!/usr/bin/env bash
# Kept for notes and sessions that call this script by name. The detector
# checks now live in asec/detectors.py and cover every adopted tool; this runs
# the ones this script always ran (Nuclei and testssl.sh) through
# `asec tools check`. Fixtures run on this machine only.
#
# Every tool:   scripts/asec tools check
# Exit 0 when every check passes. Anything else (1 failed, 4 blocked because a
# tool is missing or changed) means a clean scan from that tool is not a pass.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ "$#" -eq 0 ]; then
  set -- nuclei testssl
fi
exec "$here/asec" tools check "$@"
