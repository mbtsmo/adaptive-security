#!/usr/bin/env bash
# Kept for notes and sessions that call this script by name. The pins and the
# install steps now live in tools/registry.json; this installs what it always
# installed (Nuclei, its templates and testssl.sh) through `asec tools install`,
# which also checks each tool against its pin and records what it installed.
#
# Other tools, or all of them:   scripts/asec tools install [tool ...]
# Where they go: $ASEC_TOOLS, else $PREFIX, else /opt/adaptive-security-tools
# when that can be written, else ~/.local/share/adaptive-security-tools.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ "$#" -eq 0 ]; then
  # As before, missing system packages (hexdump, openssl) are installed with
  # apt when this runs as root; otherwise the command to run is printed.
  set -- --system-packages nuclei testssl
fi
exec "$here/asec" tools install "$@"
