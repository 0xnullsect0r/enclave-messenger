#!/usr/bin/env bash
# enclave-tord's obfs4 client against lyrebird, the reference obfs4 server
# (third_party/PATCHES.md, obfs4): a lyrebird server in front of an echo
# server, reached directly and through a relay that passes 7 bytes at a time
# (a handshake arriving in many reads, as over a real network).
#
#   ci/tor/obfs4-interop.sh [LYREBIRD]   (built with ci/tor/lyrebird.sh if absent)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LYREBIRD=${1:-$ROOT/target/release/lyrebird}
[ -x "$LYREBIRD" ] || "$ROOT/ci/tor/lyrebird.sh" build "$LYREBIRD"
work=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"' EXIT

free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
echo_port=$(free_port); obfs_port=$(free_port); relay_port=$(free_port)

python3 -I - "$echo_port" <<'EOF' &
import socket, sys, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen()
def echo(c):
    while (d := c.recv(4096)): c.sendall(d)
while True:
    c, _ = s.accept(); threading.Thread(target=echo, args=(c,), daemon=True).start()
EOF
pids+=($!)

mkdir "$work/state"
TOR_PT_MANAGED_TRANSPORT_VER=1 TOR_PT_SERVER_TRANSPORTS=obfs4 \
  TOR_PT_SERVER_BINDADDR="obfs4-127.0.0.1:$obfs_port" TOR_PT_ORPORT="127.0.0.1:$echo_port" \
  TOR_PT_STATE_LOCATION="$work/state" TOR_PT_EXIT_ON_STDIN_CLOSE=0 \
  "$LYREBIRD" < /dev/null > "$work/lyrebird.out" 2>&1 &
pids+=($!)
for _ in $(seq 50); do [ -s "$work/state/obfs4_bridgeline.txt" ] && break; sleep 0.2; done
cert=$(grep -oE 'cert=[^ ]+' "$work/state/obfs4_bridgeline.txt")

python3 -I - "$relay_port" "$obfs_port" <<'EOF' &
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen()
def pump(a, b):
    try:
        while (d := a.recv(65536)):
            for i in range(0, len(d), 7): b.sendall(d[i:i + 7]); time.sleep(0.001)
    except OSError: pass
    try: b.shutdown(socket.SHUT_WR)
    except OSError: pass
while True:
    c, _ = s.accept(); u = socket.create_connection(("127.0.0.1", int(sys.argv[2])))
    for x in (c, u): x.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=pump, args=(c, u), daemon=True).start()
    threading.Thread(target=pump, args=(u, c), daemon=True).start()
EOF
pids+=($!)
sleep 0.5

for port in "$obfs_port" "$relay_port"; do
  echo "obfs4 interop through 127.0.0.1:$port"
  OBFS4_INTEROP="127.0.0.1:$port $cert;iat-mode=0" \
    cargo test --release --locked -p enclave-tord --features tor --lib interop_with_lyrebird -- --ignored
done
