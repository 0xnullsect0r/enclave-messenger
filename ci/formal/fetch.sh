#!/usr/bin/env bash
# Fetch a prover's release tarball (CI's formal jobs): OUT SHA256 URL.
# INRIA's pages time out or answer 504 for hours at a time, so each try
# goes to the release URL, then opam's source cache (content-addressed by
# the same SHA-256), with retries. The file must match SHA256 either way.
set -euo pipefail
out=$1 sha=$2 url=$3
mirror=https://opam.ocaml.org/cache/sha256/${sha:0:2}/$sha
for wait in 0 30 90; do
  sleep "$wait"
  for u in "$url" "$mirror"; do
    if curl -sSfL --max-time 120 -o "$out" "$u" \
      && echo "$sha  $out" | sha256sum -c --quiet; then
      echo "fetch.sh: $out from $u"
      exit 0
    fi
  done
done
echo "fetch.sh: $url can't be fetched (nor from opam's cache)" >&2
exit 1
