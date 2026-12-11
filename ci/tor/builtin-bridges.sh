#!/usr/bin/env bash
# Refresh Enclave's built-in Tor bridges from the Tor Project's
# Circumvention Settings API (the list Tor Browser uses):
#   ci/tor/builtin-bridges.sh            write crates/enclave-tord/bridges/{obfs4,snowflake,meek}.txt
#   ci/tor/builtin-bridges.sh --check    fail if a committed list is out of date
# All run through lyrebird (docs/09-transport.md §7). The API's meek line
# names no bridge identity, which arti needs: the one in meek.txt (learned
# from the bridge, ENCLAVE_TOR_LOG_UNSAFE in an arti-log build) is kept.
# Standard tools only (curl, python3).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
json=$(curl -fsS --max-time 60 -X POST -H 'Content-Type: application/vnd.api+json' \
  https://bridges.torproject.org/moat/circumvention/builtin -d '{}')
stale=0
for kind in obfs4 snowflake meek; do
  OUT=$ROOT/crates/enclave-tord/bridges/$kind.txt
  new=$(printf '%s' "$json" | python3 -c '
import json, re, sys
kind, old = sys.argv[1], sys.argv[2]
prefix = {"meek": "meek_lite"}.get(kind, kind)
lines = sorted(json.load(sys.stdin).get(kind, []))
assert lines and all(l.startswith(prefix + " ") for l in lines), "no " + kind + " bridges"
fp = re.compile(r"^[0-9A-Fa-f]{40}$")
pinned = [w for w in old.split() if fp.match(w)]
out = []
for l in lines:
    w = l.split()
    if not fp.match(w[2]) and pinned:
        w.insert(2, pinned[0])
    out.append(" ".join(w))
print("\n".join(out))
' "$kind" "$(cat "$OUT" 2>/dev/null || true)")
  if [ "${1:-}" = --check ]; then
    if [ "$new" != "$(cat "$OUT")" ]; then
      echo "::warning::The Tor Project's built-in $kind bridges changed: run ci/tor/builtin-bridges.sh"
      diff <(cat "$OUT") <(printf '%s\n' "$new") || true
      stale=1
    fi
  else
    printf '%s\n' "$new" > "$OUT"
    echo "$(wc -l < "$OUT") $kind bridges → $OUT"
  fi
done
if [ "${1:-}" = --check ]; then
  [ "$stale" = 0 ] || exit 1
  echo "built-in bridges are current"
fi
