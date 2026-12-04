#!/usr/bin/env bash
# Prove the dynamic-testing detectors still work before trusting a clean scan
# (RUNNER-ASSURANCE.md, "Verify detection and improvement"). Uses only local
# throwaway targets on 127.0.0.1; it sends nothing to any real site.
# Exit 0 when every known-positive is found and the known-negative stays clean.
set -euo pipefail

PREFIX="${PREFIX:-/opt/adaptive-security-tools}"
WORK=$(mktemp -d)
PIDS=()
# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

fail=0
report() { printf '%-44s %s\n' "$1" "$2"; [ "$2" = PASS ] || fail=1; }

# Nuclei: an exposed .git/config is a known positive; a clean site is a known negative.
mkdir -p "$WORK/positive/.git" "$WORK/negative"
printf '[core]\n\trepositoryformatversion = 0\n' > "$WORK/positive/.git/config"
echo ok > "$WORK/positive/index.html"
echo ok > "$WORK/negative/index.html"
(cd "$WORK/positive" && exec python3 -m http.server 18099 --bind 127.0.0.1 >/dev/null 2>&1) & PIDS+=($!)
(cd "$WORK/negative" && exec python3 -m http.server 18098 --bind 127.0.0.1 >/dev/null 2>&1) & PIDS+=($!)

TEMPLATE="$PREFIX/nuclei-templates/http/exposures/configs/git-config.yaml"
# Prints the hit count, or "error" when nuclei fails or exceeds its time bound:
# a stalled run must never read as a clean one.
nuclei_hits() {
  local out
  if ! out=$(timeout "${NUCLEI_TIMEOUT:-120}" "$PREFIX/bin/nuclei" -u "$1" -t "$TEMPLATE" -rl 2 -ni -duc -nc -silent 2>/dev/null); then
    echo error
    return
  fi
  grep -c 'git-config' <<< "$out" || true
}
sleep 1
hits=$(nuclei_hits http://127.0.0.1:18099)
if [ "$hits" != error ] && [ "$hits" -ge 1 ]; then result=PASS; else result=FAIL; fi
report "nuclei finds exposed .git/config" "$result"
hits=$(nuclei_hits http://127.0.0.1:18098)
if [ "$hits" = 0 ]; then result=PASS; else result=FAIL; fi
report "nuclei stays quiet on a clean site" "$result"

# testssl.sh: a self-signed certificate is a known positive.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/k.pem" -out "$WORK/c.pem" -days 1 \
  -subj /CN=localhost >/dev/null 2>&1
openssl s_server -accept 18443 -cert "$WORK/c.pem" -key "$WORK/k.pem" -www -quiet >/dev/null 2>&1 & PIDS+=($!)
sleep 1
timeout 300 "$PREFIX/bin/testssl.sh" --quiet --color 0 --warnings off --jsonfile "$WORK/tls.json" \
  -S https://localhost:18443 >/dev/null 2>&1 || true
if python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))
sys.exit(0 if any(x["id"]=="cert_chain_of_trust" and x["severity"]=="CRITICAL" for x in d) else 1)' "$WORK/tls.json" 2>/dev/null
then report "testssl.sh flags a self-signed certificate" PASS
else report "testssl.sh flags a self-signed certificate" FAIL
fi

exit "$fail"
