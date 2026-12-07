#!/usr/bin/env bash
# Install the pinned dynamic-testing tools listed in references/DYNAMIC-TESTING.md.
# Idempotent. Installs into $PREFIX (default /opt/adaptive-security-tools).
# Sources: the Go module proxy (checksum-verified through the Go checksum
# database), git clones from GitHub checked against pinned commits, and the
# system apt mirror. Nothing downloaded here is run during installation.
set -euo pipefail

PREFIX="${PREFIX:-/opt/adaptive-security-tools}"
NUCLEI_VERSION="v3.11.1"
NUCLEI_TEMPLATES_TAG="v10.5.3"
NUCLEI_TEMPLATES_COMMIT="06e2a782a9a17331248f1d5b970e155b825213df"
TESTSSL_TAG="v3.2.5"
TESTSSL_COMMIT="4f17be931a9d60f3f987975aea8221f1a8eaf7aa"

need() { command -v "$1" >/dev/null 2>&1; }

mkdir -p "$PREFIX/bin"

# testssl.sh needs hexdump and a DNS client.
if ! need hexdump || ! need dig; then
  if need apt-get; then
    apt-get install -y -qq bsdextrautils dnsutils >/dev/null 2>&1 \
      || { apt-get update -qq >/dev/null && apt-get install -y -qq bsdextrautils dnsutils >/dev/null; }
  else
    echo "error: install hexdump and dig (bsdextrautils, dnsutils) first" >&2
    exit 1
  fi
fi

clone_pinned() { # url dir tag commit
  local url=$1 dir=$2 tag=$3 commit=$4 head
  if [ ! -d "$dir/.git" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "$url" "$dir"
  fi
  head=$(git -C "$dir" rev-parse HEAD)
  if [ "$head" != "$commit" ]; then
    echo "error: $dir is at $head, expected $commit ($tag)" >&2
    exit 1
  fi
}

clone_pinned https://github.com/testssl/testssl.sh "$PREFIX/testssl" "$TESTSSL_TAG" "$TESTSSL_COMMIT"
ln -sf "$PREFIX/testssl/testssl.sh" "$PREFIX/bin/testssl.sh"

clone_pinned https://github.com/projectdiscovery/nuclei-templates "$PREFIX/nuclei-templates" \
  "$NUCLEI_TEMPLATES_TAG" "$NUCLEI_TEMPLATES_COMMIT"

if ! "$PREFIX/bin/nuclei" -version 2>&1 | grep -q "Engine Version: $NUCLEI_VERSION"; then
  need go || { echo "error: Go is required to install nuclei" >&2; exit 1; }
  GOBIN="$PREFIX/bin" go install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@$NUCLEI_VERSION"
fi

echo "installed in $PREFIX: nuclei $NUCLEI_VERSION, nuclei-templates $NUCLEI_TEMPLATES_TAG, testssl.sh $TESTSSL_TAG"
