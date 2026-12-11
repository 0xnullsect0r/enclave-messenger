#!/usr/bin/env bash
# A network that blocks Tor, on this machine (Linux, root through sudo), to
# show Enclave's Tor still gets through it with its built-in bridges and
# how fast (docs/09-transport.md §7, "a network that blocks Tor").
#
#   ci/tor/blocked-net.sh up [school|strict]  make the network namespace
#   ci/tor/blocked-net.sh run CMD…            run CMD in it as the caller
#   ci/tor/blocked-net.sh down                remove it
#   ci/tor/blocked-net.sh test TORD LYREBIRD [school|strict]
#                                             the whole check (up, the runs, down)
#
# The namespace `enclave-blocked` reaches the internet through this host
# (a veth pair, NAT), and the host filters what it forwards the way a
# school or office firewall does:
#
# - Every public Tor relay and directory authority is dropped on every port
#   (their addresses from Onionoo, the Tor Project's relay list, fetched
#   when the network comes up): the address list those firewalls' "Tor"
#   category is built from. Plain Tor gets no further than its first
#   connection attempts.
# - TCP only to ports 80 and 443 (web), DNS only to two named resolvers.
# - `school`: other UDP is let through (calls, QUIC, WebRTC); `strict`:
#   no other UDP at all, so WebRTC (Snowflake) can't reach its proxies.
#
# What gets through: obfs4 bridges listening on 80 or 443 (four of the
# seven built-in ones), Snowflake on `school` (its broker is reached
# through a CDN, its proxies over WebRTC), meek on both (HTTPS to a CDN).
#
# `test` runs enclave-tord inside: with no bridges (it must say `blocked`),
# then with each built-in kind (each must fetch a page through Tor), and
# prints how long each took to bootstrap and to the first page. It fails if
# plain Tor gets through or a bridge kind that should doesn't. CI runs it in
# Live networks; locally, after `cargo build --release -p enclave-tord` and
# `ci/tor/lyrebird.sh build target/release/lyrebird`:
#   ci/tor/blocked-net.sh test target/release/enclave-tord target/release/lyrebird
set -euo pipefail
NS=enclave-blocked
HOST_IF=ebl0 NS_IF=ebl1
HOST_IP=10.213.0.1 NS_IP=10.213.0.2 NET=10.213.0.0/30
RESOLVERS="9.9.9.9 1.1.1.1"
TABLE=enclave_blocked
ME=${SUDO_USER:-$(id -un)}

sudo() { if [ "$(id -u)" = 0 ]; then "$@"; else command sudo "$@"; fi; }

relays() {
  # IPv4 addresses of every relay Onionoo lists as running (authorities
  # included), one per line. The namespace has no IPv6 route at all.
  curl -fsS --max-time 120 --retry 3 \
    'https://onionoo.torproject.org/details?type=relay&running=true&fields=or_addresses,dir_address' |
    python3 -c '
import json, sys, re
seen = set()
for r in json.load(sys.stdin)["relays"]:
    for a in r.get("or_addresses", []) + [r.get("dir_address") or ""]:
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+):\d+$", a)
        if m: seen.add(m.group(1))
print("\n".join(sorted(seen)))'
}

up() {
  local profile=${1:-school}
  case $profile in school|strict) ;; *) echo "profile: school or strict" >&2; exit 2 ;; esac
  down 2>/dev/null || true
  local list n
  list=$(relays)
  n=$(printf '%s\n' "$list" | wc -l)
  [ "$n" -gt 1000 ] || { echo "only $n relay addresses from Onionoo" >&2; exit 1; }

  sudo ip netns add $NS
  sudo ip link add $HOST_IF type veth peer name $NS_IF
  sudo ip link set $NS_IF netns $NS
  sudo ip addr add $HOST_IP/30 dev $HOST_IF
  sudo ip link set $HOST_IF up
  sudo ip -n $NS addr add $NS_IP/30 dev $NS_IF
  sudo ip -n $NS link set $NS_IF up
  sudo ip -n $NS link set lo up
  sudo ip -n $NS route add default via $HOST_IP
  sudo mkdir -p /etc/netns/$NS
  # shellcheck disable=SC2086 # one line per resolver
  printf 'nameserver %s\n' $RESOLVERS | sudo tee /etc/netns/$NS/resolv.conf > /dev/null
  # Names through those resolvers only (`ip netns exec` puts these files
  # over /etc's): not the host's systemd-resolved, which isn't behind the
  # filter.
  printf 'passwd: files\ngroup: files\nhosts: files dns\n' | sudo tee /etc/netns/$NS/nsswitch.conf > /dev/null
  sudo chmod 755 /etc/netns /etc/netns/$NS
  sudo chmod 644 /etc/netns/$NS/resolv.conf /etc/netns/$NS/nsswitch.conf
  sudo sysctl -qw net.ipv4.ip_forward=1

  # Forwarding and NAT for the namespace (iptables: on hosts where Docker
  # set FORWARD's policy to DROP, this lets the namespace's traffic reach
  # the filter below at all).
  sudo iptables -I FORWARD 1 -i $HOST_IF -j ACCEPT -m comment --comment $TABLE
  sudo iptables -I FORWARD 1 -o $HOST_IF -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT -m comment --comment $TABLE
  sudo iptables -t nat -I POSTROUTING 1 -s $NET -j MASQUERADE -m comment --comment $TABLE

  # The firewall itself.
  local udp_rule='meta l4proto udp counter accept'
  [ "$profile" = strict ] && udp_rule='meta l4proto udp counter drop'
  {
    echo "table inet $TABLE {"
    echo "  set tor { type ipv4_addr; flags interval; auto-merge; elements = {"
    printf '%s\n' "$list" | paste -sd, -
    echo "  } }"
    echo "  set dns { type ipv4_addr; elements = { $(echo "$RESOLVERS" | tr ' ' ,) } }"
    echo "  chain forward {"
    echo "    type filter hook forward priority -10; policy accept;"
    echo "    iifname \"$HOST_IF\" jump school"
    echo "  }"
    echo "  chain school {"
    echo "    ip daddr @tor counter drop comment \"Tor relays and directory authorities\""
    echo "    meta nfproto ipv6 counter drop"
    echo "    ip daddr @dns meta l4proto { tcp, udp } th dport 53 accept"
    echo "    th dport 53 counter drop comment \"other resolvers\""
    echo "    tcp dport { 80, 443 } accept"
    echo "    meta l4proto tcp counter drop comment \"other TCP ports\""
    echo "    meta l4proto icmp accept"
    echo "    $udp_rule"
    echo "    counter drop"
    echo "  }"
    echo "}"
  } > "/tmp/$TABLE.nft"
  sudo nft -f "/tmp/$TABLE.nft"
  echo "blocked network up ($profile): $n Tor relay addresses dropped, TCP 80/443 only"
}

down() {
  sudo nft delete table inet $TABLE 2>/dev/null || true
  while sudo iptables -D FORWARD -i $HOST_IF -j ACCEPT -m comment --comment $TABLE 2>/dev/null; do :; done
  while sudo iptables -D FORWARD -o $HOST_IF -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT -m comment --comment $TABLE 2>/dev/null; do :; done
  while sudo iptables -t nat -D POSTROUTING -s $NET -j MASQUERADE -m comment --comment $TABLE 2>/dev/null; do :; done
  sudo ip link del $HOST_IF 2>/dev/null || true
  sudo ip netns del $NS 2>/dev/null || true
  sudo rm -rf /etc/netns/$NS
}

run() { sudo ip netns exec $NS sudo -u "$ME" -- env "PATH=$PATH" "HOME=$HOME" "$@"; }

# tord NAME ARGS…: enclave-tord in the namespace; prints "NAME STATE BOOT
# FIRST" (STATE ready/blocked/none, seconds to it, seconds to the first
# page through Tor or "-").
tord() {
  local name=$1; shift
  local d secret t0 port state boot first=-
  d=$(mktemp -d); secret=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  mkfifo "$d/in"
  (echo "$secret"; sleep 900) > "$d/in" &
  local feeder=$!
  t0=$(date +%s.%N)
  run "$TORD" --state "$d/state" --pt "$LYREBIRD" --report "$@" < "$d/in" > "$d/out" 2> "$d/log" &
  local pid=$!
  for _ in $(seq 400); do grep -q 'ready\|blocked' "$d/out" && break; kill -0 $pid 2>/dev/null || break; sleep 0.5; done
  boot=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{print b-a}')
  state=$(grep -o 'ready\|blocked' "$d/out" | head -1 || true)
  port=$(awk '/ready/{print $2}' "$d/out")
  if [ -n "$port" ]; then
    for _ in 1 2 3 4 5; do
      if run curl -sS --max-time 90 --socks5-hostname "enclave:$secret@127.0.0.1:$port" \
          https://check.torproject.org/api/ip > "$d/json" 2>> "$d/curl" && grep -q '"IsTor":true' "$d/json"; then
        first=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN{print b-a}'); break
      fi
      sleep 5
    done
  fi
  printf '%-10s %-8s boot %6.1f s  first page %s\n' "$name" "${state:-none}" "$boot" \
    "$([ "$first" = - ] && echo - || printf '%.1f s' "$first")"
  [ "$first" = - ] && [ -n "${KEEP_LOGS:-}" ] && { echo "--- $name log"; tail -n 60 "$d/log"; }
  sudo pkill -f -- "--state $d/state" 2>/dev/null || true
  kill $pid $feeder 2>/dev/null; wait $pid 2>/dev/null || true
  rm -rf "$d"
  RESULT_STATE=${state:-none} RESULT_FIRST=$first
}

test_all() {
  TORD=$(realpath "$1") LYREBIRD=$(realpath "$2")
  local profile=${3:-school} fail=0
  trap down EXIT
  up "$profile"
  # The filter holds: a direct connection to a directory authority
  # (moria1) fails, a web page loads.
  if run curl -sS --max-time 10 -o /dev/null http://128.31.0.39:9231/tor/status-vote/current/consensus 2>/dev/null; then
    echo "FAIL: a directory authority answered through the blocked network"; fail=1
  fi
  run curl -fsS --max-time 30 -o /dev/null https://www.wikipedia.org/ || { echo "FAIL: no web through the blocked network"; fail=1; }

  tord "no bridge"
  [ "$RESULT_FIRST" = - ] || { echo "FAIL: plain Tor got through"; fail=1; }
  [ "$RESULT_STATE" = blocked ] || echo "note: plain Tor ended '$RESULT_STATE', not 'blocked'"
  tord obfs4 --builtin-bridges
  [ "$RESULT_FIRST" != - ] || { echo "FAIL: obfs4 didn't get through"; fail=1; }
  tord meek --meek
  [ "$RESULT_FIRST" != - ] || { echo "FAIL: meek didn't get through"; fail=1; }
  tord snowflake --snowflake
  if [ "$profile" = school ]; then
    [ "$RESULT_FIRST" != - ] || { echo "FAIL: Snowflake didn't get through"; fail=1; }
  fi
  sudo nft list table inet $TABLE | grep -E 'counter packets [1-9]' | sed 's/^\s*/  /' | cut -c1-120
  return $fail
}

case ${1:-} in
  up) shift; up "$@" ;;
  down) down ;;
  run) shift; run "$@" ;;
  test) shift; test_all "$@" ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2 ;;
esac
