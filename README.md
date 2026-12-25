# Enclave

Enclave is an open-source messenger with the features people expect from
Signal (chats, groups, voice and video calls, photos, voice notes, reactions,
disappearing messages) and a much stronger design against surveillance:

* **Post-quantum from the first message.** Every session combines three
  independent key-exchange families (X448, ML-KEM-1024 and Classic
  McEliece-8192128), and every ratchet turn takes a full post-quantum step.
* **Metadata hidden, not just content.** Traffic goes through Tor to each
  server's front (a short exit route, the default) or to its onion service
  (the slowest, most hidden way, and the only one Maximum privacy uses),
  every message is the same size, and constant-rate cover traffic hides
  when you are talking. Servers never learn who writes to whom.
* **No phone number, no email.** Your account is a key. Usernames are optional
  and checked by public key-transparency logs with independent witnesses.
* **No trusted server.** Anyone can run one; none of them can read messages,
  see your contacts or change your keys without being caught.
* **Rust everywhere possible**, including the UI.

The full design is in [`docs/PLAN.md`](docs/PLAN.md). Specifications are in
[`docs/`](docs/).

## Status

The protocol, the servers, the network layer (Tor onion services, with the
Nym mixnet as an option), the desktop
app and the release pipeline are built and tested in CI; Android and iOS
are being built (`docs/completion.md` tracks every item). Enclave has not
been audited yet: don't rely on it to protect anyone until it has.

## How it works

**Which server your account lives on.** Every build carries the
foundation's signed list of servers (a community root; anyone can fork the
build with their own). Setting up an account, the app offers that list and
pre-picks one at random, weighted by how many accounts each server should
take (the foundation sets the weight; a server can be listed at weight 0,
meaning reachable but not offered). You can change it before you finish,
and move to another listed server later without changing your identity
(Settings → Your server).

**How messages travel.** Every request is sealed end to end to the
destination server's daily post-quantum keys, so no server — and nothing
in front of one — can read what it carries. The route is a setting
(Settings → Message speed):

| Route | What it gives up | Round trips (measured, live) |
|---|---|---|
| **Faster** (the default) | Nothing that matters: the server sees a Tor exit, never your address | ~0.6 s, steady |
| **Tor only** | Nothing; the slowest, most hidden way | ~0.9 s median, seconds at the tail |
| **Fastest** | The server learns the address you send from | ~0.1 s |

Maximum privacy always uses the onion route, whatever the setting. On a
network that blocks Tor, built-in Snowflake and obfs4 bridges are one tap
away in Settings.

**Servers don't talk to each other about you.** A message is sent
one-way, sealed, to the recipient's server; there is no server-to-server
relay. What a server holds is sealed units it can't open, pseudonymous
inbox addresses that rotate weekly, and a public key-transparency log
that stops it lying about anyone's keys.

## Install

Every release is on the [releases page](https://github.com/0xnullsect0r/enclave-messenger/releases/latest).
`VERSION` below is its version (for example `1.2.0`).

### Linux

| Distribution | Install |
|---|---|
| Debian, Ubuntu and derivatives | `sudo apt install ./enclave-messenger_VERSION_amd64.deb` (`arm64` on ARM) |
| Fedora, RHEL, Rocky, Alma, openSUSE | `sudo dnf install ./enclave-messenger-VERSION-1.x86_64.rpm` (`aarch64` on ARM) |
| Arch, Manjaro | `yay -S enclave-messenger-bin` (the release's programs) or `yay -S enclave-messenger` (built from source), from the AUR |
| Any distribution, Flatpak | `flatpak install --user ./Enclave-VERSION-x86_64.flatpak` (`aarch64` on ARM), then `flatpak run com.aricummings.Enclave` |
| Any distribution, AppImage | `chmod +x Enclave-VERSION-x86_64.AppImage && ./Enclave-VERSION-x86_64.AppImage` |
| Any distribution, tarball | unpack `enclave-VERSION-x86_64-unknown-linux-gnu.tar.gz` and run `enclave` from that folder (its programs start each other from there) |

The packages need glibc 2.34 or newer (Debian 12, Ubuntu 22.04, Fedora 35,
RHEL 9 and later). To keep your profile's key in the system keyring, have a
Secret Service running (GNOME Keyring, KWallet or KeePassXC); without one the
key is kept in a file in the profile.

### macOS

Open `Enclave-VERSION-macos.dmg` and drag Enclave to Applications. One
build runs on Apple silicon and Intel Macs, macOS 12 or later; it is signed
and notarized, so it opens without warnings. (`Enclave-VERSION-macos.app.zip`
holds the same app.)

### Windows

Run `Enclave-VERSION-x86_64-setup.exe` (installs for you, no administrator
rights needed) or `Enclave-VERSION-x86_64.msi` (installs for every user of
the PC); `aarch64` for Windows on ARM. Windows 10 or later. The installers
aren't signed with a Windows certificate yet, so SmartScreen asks first:
choose "More info", then "Run anyway". `enclave-VERSION-x86_64-pc-windows-msvc.zip`
holds the programs without an installer.

### Android

Install `Enclave-VERSION-android.apk` (or the one for your phone's
processor, `-arm64-v8a` or `-x86_64`): open it on the phone and allow
installing from your browser or file manager when Android asks. Android 9
or later. Google Play and F-Droid listings will follow (`Enclave-VERSION.aab`
is the bundle for Play).

### iOS and iPadOS

Join the TestFlight beta from the link in the release notes until Enclave is
on the App Store. The release's `Enclave-VERSION-ios.ipa` can also be
installed with a sideloading tool such as AltStore or SideStore, which signs
it with your own Apple ID. iOS 16 or later.

### Check what you downloaded

Every file of a release is listed in `SHA256SUMS` and `SHA3-512SUMS`,
whose Sigstore bundles prove they come from this repository's release
workflow:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/0xnullsect0r/enclave-messenger/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify FILE --repo 0xnullsect0r/enclave-messenger   # build provenance
```

## Run a server

An operator runs one stack: the server (keys, inboxes, the
key-transparency log), a witness that cosigns other operators' logs, the
front (the stack's only HTTPS surface), a call relay, the onion service
through which devices reach the server over Tor, and an updater. Nothing in
it costs money to run beyond the host. The images are on
GHCR, built and signed by the release workflow:

| Image | What |
|---|---|
| `ghcr.io/0xnullsect0r/enclave-server` | server, witness, front, relay, push relay, credential gate, onion service, `enclave-admin` |
| `ghcr.io/0xnullsect0r/enclave-nym` | the Nym ingress and push egress, only for the optional mixnet |
| `ghcr.io/0xnullsect0r/enclave-updater` | keeps the stack on the newest signed release |

You need a Linux host with Docker Engine 24 or later and the compose
plugin, a domain whose A/AAAA records point at it, and ports 80 and
443/tcp and 51820/udp open. The stack joins the federation by itself
(RFC 0012): bring it up, give it **one existing server's address**, and
the foundation's registrar checks the stack from the outside — domain,
certificate, front, the descriptor it serves — and signs it into the next
server list, which every stack then serves to its clients.

```sh
# The stack: compose.yml (below), .env.example, config examples and the
# operator guide, from the latest release.
curl -fsSL https://github.com/0xnullsect0r/enclave-messenger/releases/latest/download/enclave-operator-kit.tar.gz | tar xz
cd enclave-stack

./setup.sh     # asks: domain, operator name, family, certificate email,
               # one existing server's address — then does everything below
```

What `setup.sh` does, if you'd rather run the steps yourself:

```sh
cp .env.example .env && $EDITOR .env           # DOMAIN, OPERATOR, FAMILY, ACME_EMAIL, RELAY_PUBLIC_ADDR,
                                              # FEDERATION_API=0.0.0.0:7447, REGISTRAR=https://AN_EXISTING_SERVER
for f in config/*.toml.example; do cp "$f" "${f%.example}"; done
cp /path/to/foundation.pub foundation/         # the foundation's public key (signed lists verify against it)

docker compose run --rm server init            # creates the keys, prints the server id
docker compose run --rm witness init           # prints the witness id
docker compose run --rm relay init             # prints the relay descriptor
docker compose up -d
docker compose run --rm witness -- enclave-witness descriptor /var/lib/enclave/public/witness-descriptor.bin
docker compose exec server enclave-server apply AN_EXISTING_SERVER   # the application (RFC 0012)
```

The registrar takes the application into the next list; clients see the
new server at their next list refresh (once a day). To update the served
list by hand instead — the ceremony of record for the first list — copy a
signed `server-list.bin` into `foundation/` and set `server.server_list`
to its path; with `FEDERATION_API` set, the stack also accepts pushed
lists at `/federation/list` (verified against `foundation.pub`, only
signed and only fresher).

Devices reach the server through Tor (the default "Faster" route leaves
through a Tor exit to the stack's front; "Tor only" uses the `onion`
service). The `onion` service writes the stack's onion address to
`public/onion.addr` once Tor says it is reachable (this can take a few
minutes), and the server puts it in its descriptor for the foundation's
list. Back up the `onion-data` volume with the keys: losing it changes
the address. There is no Nym account to fund; the Nym mixnet is optional
(`COMPOSE_PROFILES=nym` in `.env`, with a funded Nyx account).

The same stack is published as an OCI artifact with each release
(`docker compose -f oci://ghcr.io/0xnullsect0r/enclave-stack:VERSION up -d`).

**Updates are automatic.** With `ENCLAVE_VERSION=latest` (the default) the
`updater` service checks every hour for a new release, takes it only if
every image carries a valid signature from this repository's release
workflow, pulls exactly the digests it checked and restarts what changed.
`ENCLAVE_VERSION=1.2.0` stays on one release; `ENCLAVE_AUTO_UPDATE=0`
leaves updating to you (`docker compose pull && docker compose up -d`).
The updater holds the Docker socket (root on the host), the price of
updating unattended. Run compose from the stack's folder.

Joining (RFC 0012), backups, key rotation, the onion service, push and
the optional mixnet are in
[`ops/operator-kit/deployment.md`](ops/operator-kit/deployment.md) and
[`docs/13-operators.md`](docs/13-operators.md).

<details>
<summary><code>compose.yml</code></summary>

<!-- BEGIN ops/compose/compose.yml (ci/readme-compose.sh keeps this copy current) -->
```yaml
# One operator's Enclave stack (docs/13-operators.md, ops/operator-kit/deployment.md).
#
#   cp .env.example .env                      # and fill it in
#   for f in config/*.toml.example; do cp "$f" "${f%.example}"; done
#   docker compose run --rm server init       # prints the server id
#   docker compose run --rm witness init      # prints the witness id
#   docker compose run --rm relay init        # prints the relay descriptor
#   docker compose up -d
#
# Devices reach the server through Tor, at the stack's onion service
# (`onion`, RFC 0010): nothing to pay for, no account to fund. The Nym
# mixnet is optional (profile `nym`: the ingress, its push egress and the
# foundation's credential gate, which need a funded Nyx account).
#
# The stack follows the newest release by itself: `updater` checks the
# images' signatures every hour and restarts what changed (set
# ENCLAVE_VERSION to a release to stay on it, ENCLAVE_AUTO_UPDATE=0 to
# update by hand with `docker compose pull && docker compose up -d`).
#
# What faces the internet: the front (80 and 443, TLS with the Enclave
# profile) and the call relay (UDP). The server holds the keys and has no
# HTTP surface; it sits on the internal `backend` network, reached only
# through the stack's onion service (and its Nym ingress with profile
# `nym`; compose.dev.yml maps its port for development). Setting
# NET_UPSTREAM in .env opens the fast routes (RFC 0011): the front carries
# sealed requests to the server at POST /net for users who consent to a
# faster route (out of Tor's exit, or straight to it — never in Maximum
# privacy, and the onion route answers whenever the front doesn't). Every
# container runs as
# an unprivileged user with no capabilities and a read-only root
# filesystem; state lives in the named volumes below.

name: enclave

x-service: &service
  image: ${ENCLAVE_IMAGE:-ghcr.io/0xnullsect0r/enclave-server}:${ENCLAVE_VERSION:-latest}
  restart: unless-stopped
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  logging:
    driver: local
    options: { max-size: "10m", max-file: "3" }

services:
  server:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-server"]
    command: ["run", "--config", "/etc/enclave/server.toml"]
    environment:
      ENCLAVE_SERVER__DOMAIN: ${DOMAIN}
      ENCLAVE_SERVER__OPERATOR: ${OPERATOR}
      ENCLAVE_SERVER__FAMILY: ${FAMILY}
      # Auto-federation (RFC 0012): the API the front proxies
      # /federation/* to, the foundation's public key a pushed list is
      # verified against, and the registrar applications are handed to
      # (any listed server's address works). FEDERATION_API empty keeps
      # today's file-based list only.
      ENCLAVE_SERVER__LISTEN_API: ${FEDERATION_API:-}
      ENCLAVE_SERVER__FOUNDATION: ${FOUNDATION_PUB:-/etc/enclave/foundation/foundation.pub}
      ENCLAVE_SERVER__SERVER_LIST: /var/lib/enclave/server/server-list.bin
      ENCLAVE_SERVER__REGISTRAR: ${REGISTRAR:-}
    volumes:
      - ./config/server.toml:/etc/enclave/server.toml:ro
      - ./foundation:/etc/enclave/foundation:ro
      - server-keys:/var/lib/enclave/keys
      - server-data:/var/lib/enclave/server
      - public:/var/lib/enclave/public
      - backups:/var/lib/enclave/backups
      - updates:/var/lib/enclave/updates:ro
    networks: [backend, egress]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-server", "healthcheck", "--config", "/etc/enclave/server.toml"]
      interval: 30s
      timeout: 10s
      retries: 3

  # The foundation's federation registrar (RFC 0012): takes a new stack's
  # application, checks the stack works from the outside, and signs and
  # pushes the next server list to every listed stack. Holds the
  # foundation's signing key — the one trust-relevant thing on this
  # profile; a stack that only wants to hand applications over sets
  # REGISTRAR to this stack's domain and needs none of it.
  registrar:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-registrar"]
    command: ["run", "--config", "/etc/enclave/registrar.toml"]
    environment:
      ENCLAVE_REGISTRAR__FOUNDATION_KEY: /run/secrets/foundation-key/foundation.key
      ENCLAVE_REGISTRAR__STATIC_SPEC: /etc/enclave/registrar-spec.toml
      ENCLAVE_REGISTRAR__LIST: /var/lib/enclave/registrar/list.bin
      ENCLAVE_REGISTRAR__QUEUE: /var/lib/enclave/registrar/queue
    volumes:
      - ./config/registrar.toml:/etc/enclave/registrar.toml:ro
      - ./config/registrar-spec.toml:/etc/enclave/registrar-spec.toml:ro
      - ./foundation:/run/secrets/foundation:ro
      # The signing key, apart from ./foundation: other services mount that.
      - ./foundation-secret:/run/secrets/foundation-key:ro
      - registrar-data:/var/lib/enclave/registrar
    networks: [backend, egress]
    profiles: [registrar]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-registrar", "list", "--config", "/etc/enclave/registrar.toml"]
      interval: 60s
      timeout: 10s
      retries: 3

  witness:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-witness"]
    command: ["run", "--config", "/etc/enclave/witness.toml"]
    # One-off outputs (`enclave-witness descriptor /tmp/…`, RFC 0012's
    # setup) land here: the root filesystem is read-only.
    tmpfs: [/tmp]
    environment:
      ENCLAVE_WITNESS__OPERATOR: ${OPERATOR}
      ENCLAVE_WITNESS__FAMILY: ${FAMILY}
      ENCLAVE_WITNESS__URL: https://${DOMAIN}
      # The list the server keeps current (registrar pushes; it publishes
      # a copy to the public volume), not the copy from setup: that one
      # goes stale and then expires. Until the server has published one the
      # setup copy beside the foundation key is used.
      ENCLAVE_WITNESS__SERVER_LIST: /var/lib/enclave/public/server-list.bin
    volumes:
      - ./config/witness.toml:/etc/enclave/witness.toml:ro
      - ./foundation:/etc/enclave/foundation:ro
      - public:/var/lib/enclave/public:ro
      - witness-keys:/var/lib/enclave/witness-keys
      - witness-data:/var/lib/enclave/witness
    networks: [backend]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-witness", "healthcheck", "--config", "/etc/enclave/witness.toml"]
      interval: 30s
      timeout: 10s
      retries: 3

  # How devices reach the server (RFC 0010): an onion service in front of
  # it. Its address (public/onion.addr, written once Tor says the service
  # is reachable) goes in the server's descriptor and the foundation's
  # list; its Tor identity key stays in the onion-data volume. Back it up
  # with the keys: losing it changes the address, and the list must be
  # signed again.
  onion:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-onion"]
    command: ["run", "--forward", "server:7443"]
    volumes:
      - onion-data:/var/lib/enclave/onion
      - public:/var/lib/enclave/public
    networks: [backend, egress]
    depends_on: [server]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-onion", "healthcheck"]
      interval: 30s
      timeout: 10s
      retries: 10
      start_period: 5m

  front:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-front"]
    command: ["run", "--config", "/etc/enclave/front.toml"]
    environment:
      ENCLAVE_FRONT__DOMAIN: ${DOMAIN}
      ENCLAVE_FRONT__TLS: ${TLS_MODE:-acme}
      ENCLAVE_FRONT__ACME_EMAIL: ${ACME_EMAIL:-}
      ENCLAVE_FRONT__CREDGATE: ${CREDGATE_UPSTREAM:-}
      # The fast routes (RFC 0011): the server for POST /net. Empty (the
      # default) keeps them closed.
      ENCLAVE_FRONT__NET: ${NET_UPSTREAM:-}
      # Auto-federation (RFC 0012): the server's internal API on this
      # stack's network (its compose service name; FEDERATION_API in .env
      # only sets the address the server itself binds).
      ENCLAVE_FRONT__FEDERATION: ${FEDERATION_UPSTREAM:-http://server:7447}
      # The foundation's stack only: the registrar behind /registrar/v1/.
      ENCLAVE_FRONT__REGISTRAR: ${REGISTRAR_UPSTREAM:-}
    ports:
      - "${FRONT_HTTP_PORT:-80}:80"
      - "${FRONT_HTTPS_PORT:-443}:443"
    volumes:
      - ./config/front.toml:/etc/enclave/front.toml:ro
      - front-data:/var/lib/enclave/front
      - public:/var/lib/enclave/public:ro
      # The release update bundle, fetched for the server to relay.
      - updates:/var/lib/enclave/updates
    networks: [backend, edge]
    depends_on: [witness]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-front", "healthcheck", "--config", "/etc/enclave/front.toml"]
      interval: 30s
      timeout: 10s
      retries: 3

  relay:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-relay"]
    command: ["run", "--config", "/etc/enclave/relay.toml"]
    environment:
      ENCLAVE_RELAY__OPERATOR: ${OPERATOR}
      ENCLAVE_RELAY__FAMILY: ${FAMILY}
      ENCLAVE_RELAY__PUBLIC_ADDR: ${RELAY_PUBLIC_ADDR}
      # The list the server keeps current (its peers), as the witness.
      ENCLAVE_RELAY__SERVER_LIST: /var/lib/enclave/public/server-list.bin
    ports:
      - "${RELAY_PORT:-51820}:51820/udp"
    volumes:
      - ./config/relay.toml:/etc/enclave/relay.toml:ro
      - ./foundation:/etc/enclave/foundation:ro
      - public:/var/lib/enclave/public:ro
      - relay-keys:/var/lib/enclave/relay-keys
      - relay-data:/var/lib/enclave/relay
    networks: [edge]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-relay", "healthcheck", "--config", "/etc/enclave/relay.toml"]
      interval: 30s
      timeout: 10s
      retries: 3

  # The optional mixnet route (profile `nym`; docs/09-transport.md §1): the
  # stack's Nym client in front of the server takes requests off the
  # mixnet and hands them to the server on the internal network. Its Nym
  # address goes into the server's descriptor (through the shared public
  # volume).
  ingress:
    <<: *service
    profiles: [nym]
    image: ${ENCLAVE_NYM_IMAGE:-ghcr.io/0xnullsect0r/enclave-nym}:${ENCLAVE_VERSION:-latest}
    entrypoint: ["/usr/local/bin/enclave-ingress"]
    # On Nym's networks it buys its own zk-nym tickets from the operator's
    # Nyx account: the mnemonic in secrets/nym/mnemonic (mode 0444; empty or
    # missing on a local mixnet). Unhealthy while it runs out and can't buy.
    command: ["run", "--server", "server:7443", "--mnemonic-file", "/run/secrets/nym/mnemonic"]
    volumes:
      - ingress-data:/var/lib/enclave/ingress
      - public:/var/lib/enclave/public
      - ./secrets/nym:/run/secrets/nym:ro
    networks: [backend, egress]
    depends_on: [server]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-ingress", "healthcheck"]
      interval: 30s
      timeout: 10s
      retries: 3

  # The stack's push egress (docs/10-push.md, RFC 0010): the server hands
  # it due wakes ([push] forward = "push-egress:7446") and it sends them
  # through Tor to the push relay's onion service (PUSH_RELAY_ONION, from
  # the foundation's list), so the relay can't tell which server woke
  # whom. Without PUSH_RELAY_ONION the wakes are dropped.
  push-egress:
    <<: *service
    entrypoint: ["/usr/local/bin/enclave-onion"]
    command: ["forward", "--listen", "0.0.0.0:7446", "--to", "${PUSH_RELAY_ONION:-}", "--state", "/var/lib/enclave/onion"]
    volumes:
      - push-egress-tor:/var/lib/enclave/onion
    networks: [backend, egress]

  # The same over the mixnet (profile `nym`): to the push relay's Nym
  # address (PUSH_RELAY_NYM), a fresh mixnet identity each start; the
  # server's `[push] forward` is then "push-egress-nym:7446".
  push-egress-nym:
    <<: *service
    profiles: [nym]
    image: ${ENCLAVE_NYM_IMAGE:-ghcr.io/0xnullsect0r/enclave-nym}:${ENCLAVE_VERSION:-latest}
    entrypoint: ["/usr/local/bin/enclave-ingress"]
    command: ["forward", "--listen", "0.0.0.0:7446", "--to", "${PUSH_RELAY_NYM:-}", "--mnemonic-file", "/run/secrets/nym/mnemonic"]
    volumes:
      - ./secrets/nym:/run/secrets/nym:ro
      - push-egress-data:/var/lib/enclave/public
    networks: [backend, egress]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-ingress", "healthcheck", "--addr-file", "push-egress.addr"]
      interval: 30s
      timeout: 10s
      retries: 3

  # Only for operators who run a push relay for the foundation's list.
  push-relay:
    <<: *service
    profiles: [push]
    entrypoint: ["/usr/local/bin/enclave-push-relay"]
    command: ["run", "--config", "/etc/enclave/push-relay.toml"]
    volumes:
      - ./config/push-relay.toml:/etc/enclave/push-relay.toml:ro
      # APNs and FCM credentials (apns.p8, fcm.json), named in the config.
      - ./secrets/push:/run/secrets/push:ro
      - push-keys:/var/lib/enclave/push-keys
      - public:/var/lib/enclave/public
    networks: [backend, egress]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-push-relay", "healthcheck", "--config", "/etc/enclave/push-relay.toml"]
      interval: 30s
      timeout: 10s
      retries: 3

  # The push relay's onion service: takes wakes from other stacks' push
  # egress through Tor and hands them to the relay. Its address
  # (public/push-onion.addr) goes in the foundation's list; its key stays
  # in the push-onion-data volume.
  push-onion:
    <<: *service
    profiles: [push]
    entrypoint: ["/usr/local/bin/enclave-onion"]
    command: ["run", "--forward", "push-relay:7445", "--addr-file", "push-onion.addr"]
    volumes:
      - push-onion-data:/var/lib/enclave/onion
      - public:/var/lib/enclave/public
    networks: [backend, egress]
    depends_on: [push-relay]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-onion", "healthcheck", "--addr-file", "push-onion.addr"]
      interval: 30s
      timeout: 10s
      retries: 10
      start_period: 5m

  # The push relay's Nym client (profile `push-nym`: a push relay's stack
  # with the optional mixnet): takes wakes off the mixnet and hands them to
  # the relay. Its address (public/push-ingress.addr) goes in the
  # foundation's list.
  push-ingress:
    <<: *service
    profiles: [push-nym]
    image: ${ENCLAVE_NYM_IMAGE:-ghcr.io/0xnullsect0r/enclave-nym}:${ENCLAVE_VERSION:-latest}
    entrypoint: ["/usr/local/bin/enclave-ingress"]
    command: ["oneway", "--relay", "push-relay:7445", "--mnemonic-file", "/run/secrets/nym/mnemonic"]
    volumes:
      - ./secrets/nym:/run/secrets/nym:ro
      - push-ingress-data:/var/lib/enclave/ingress
      - public:/var/lib/enclave/public
    networks: [backend, egress]
    depends_on: [push-relay]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-ingress", "healthcheck", "--addr-file", "push-ingress.addr"]
      interval: 30s
      timeout: 10s
      retries: 3

  # The foundation's credential gate, only with the optional mixnet
  # (docs/09-transport.md §7): proof of work for Privacy Pass tokens, a
  # token for a Nym ticketbook from the foundation's nym-credential-proxy
  # (CREDGATE_PROXY_URL, its bearer token in
  # secrets/credgate-proxy-token). The front serves it at
  # https://DOMAIN/credgate/v1/ when CREDGATE_UPSTREAM is
  # http://credgate:7448. Only the foundation's stack runs it.
  credgate:
    <<: *service
    profiles: [foundation]
    entrypoint: ["/usr/local/bin/enclave-credgate"]
    command: ["run", "--config", "/etc/enclave/credgate.toml"]
    environment:
      ENCLAVE_CREDGATE__ISSUER_NAME: ${DOMAIN}
      ENCLAVE_CREDGATE__PROXY_URL: ${CREDGATE_PROXY_URL:-}
    volumes:
      - ./config/credgate.toml:/etc/enclave/credgate.toml:ro
      - ./secrets/credgate-proxy-token:/run/secrets/credgate-proxy-token:ro
      - credgate-keys:/var/lib/enclave/credgate-keys
      - credgate-data:/var/lib/enclave/credgate
    networks: [backend, egress]
    healthcheck:
      test: ["CMD", "/usr/local/bin/enclave-credgate", "healthcheck", "--config", "/etc/enclave/credgate.toml"]
      interval: 30s
      timeout: 10s
      retries: 3

  # Keeps the stack on the newest release (ops/updater/update.sh): every
  # ENCLAVE_UPDATE_INTERVAL seconds it checks each image at its tag
  # (ENCLAVE_VERSION, `latest` by default) against the release workflow's
  # Sigstore signature, pulls the digest it verified and recreates the
  # containers whose image changed, then itself. It needs the Docker
  # socket, which is root on this host; ENCLAVE_AUTO_UPDATE=0 leaves it
  # out. Run compose from the stack's folder: the folder is mounted at the
  # same path inside, so the stack's relative paths still hold.
  # The App Review account (profile `review`, docs/19-ops.md §6): a demo
  # account and a contact who answers, for app store reviewers, who link
  # their device on a password page. It reaches the server through Tor at
  # the onion service the server list gives, as a device does. The page
  # listens on REVIEW_BIND (localhost by default): put it behind TLS.
  # REVIEW_SERVER_ID is the id `server init` printed; the password is
  # ./review-password (one line, at least 12 characters).
  review:
    <<: *service
    profiles: [review]
    entrypoint: ["/usr/local/bin/enclave-review"]
    command:
      - --state
      - /var/lib/enclave/review
      - --server
      - ${REVIEW_SERVER_ID:-}
      - --foundation
      - ${FOUNDATION_PUB:-/etc/enclave/foundation/foundation.pub}
      - --server-list
      - /var/lib/enclave/public/server-list.bin
      - --password-file
      - /run/secrets/review-password
      - --tord
      - /usr/local/bin/enclave-tord
      - --listen
      - 0.0.0.0:8099
    ports:
      - "${REVIEW_BIND:-127.0.0.1:8099}:8099"
    volumes:
      - ./foundation:/etc/enclave/foundation:ro
      - ./review-password:/run/secrets/review-password:ro
      - public:/var/lib/enclave/public:ro
      - review-data:/var/lib/enclave/review
    tmpfs: [/tmp]
    networks: [egress, edge]
    depends_on: [onion]

  updater:
    image: ${ENCLAVE_UPDATER_IMAGE:-ghcr.io/0xnullsect0r/enclave-updater}:${ENCLAVE_VERSION:-latest}
    restart: unless-stopped
    read_only: true
    tmpfs: [/root, /tmp]
    security_opt: ["no-new-privileges:true"]
    deploy:
      replicas: ${ENCLAVE_AUTO_UPDATE:-1}
    environment:
      ENCLAVE_VERSION: ${ENCLAVE_VERSION:-latest}
      ENCLAVE_IMAGE: ${ENCLAVE_IMAGE:-ghcr.io/0xnullsect0r/enclave-server}
      ENCLAVE_NYM_IMAGE: ${ENCLAVE_NYM_IMAGE:-ghcr.io/0xnullsect0r/enclave-nym}
      ENCLAVE_UPDATER_IMAGE: ${ENCLAVE_UPDATER_IMAGE:-ghcr.io/0xnullsect0r/enclave-updater}
      ENCLAVE_UPDATE_INTERVAL: ${ENCLAVE_UPDATE_INTERVAL:-3600}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ${PWD}:${PWD}:ro
    working_dir: ${PWD}
    networks: [egress]
    logging:
      driver: local
      options: { max-size: "10m", max-file: "3" }

networks:
  # Between the stack's own services only: no route out.
  backend:
    internal: true
  # Outbound only (other operators' witnesses, UnifiedPush endpoints).
  egress: {}
  # Published ports (front, relay).
  edge: {}

volumes:
  server-keys:
  server-data:
  public:
  backups:
  witness-keys:
  witness-data:
  front-data:
  updates:
  relay-keys:
  relay-data:
  push-keys:
  ingress-data:
  push-egress-data:
  push-ingress-data:
  push-onion-data:
  push-egress-tor:
  review-data:
  credgate-keys:
  credgate-data:
  registrar-data:
  onion-data:
```
<!-- END ops/compose/compose.yml -->

</details>

## Building

Requires Rust 1.94.1 (pinned in `rust-toolchain.toml`). The test suite also
uses the system OpenSSL as an independent reference implementation for Ed448
and X448; it is never linked into Enclave itself.

```
cargo test --workspace --release
cargo clippy --workspace --all-targets -- -D warnings
cargo xtask labels
```

The packages are built the way the release workflow builds them
(`.github/workflows/release.yml`):

```
cargo xtask dist                         # the desktop programs and a .tar.gz/.zip (needs Go for lyrebird)
cargo xtask packager --formats wix,nsis  # Windows installers; --formats appimage on Linux
cargo xtask bundle-macos                 # Enclave.app and the .dmg (on a Mac)
apps/android/build.sh out                # APKs and the app bundle (Android SDK, NDK r28, cargo-ndk)
apps/ios/bundle.sh out                   # the .ipa (on a Mac with Xcode); --simulator for the simulator
```

## Cryptography at a glance

| Role | Primitive |
|---|---|
| Account root | SLH-DSA-SHAKE-256s |
| Device signatures | Ed448 + ML-DSA-87 (both must verify) |
| Key agreement | X448 + ML-KEM-1024 + Classic McEliece-8192128 |
| KDF / MAC | KMAC256 |
| Encryption | EnclaveSeal: XChaCha20 then AES-256-CTR, KMAC256 256-bit tag |
| Passwords | Argon2id |

Enclave invents no new ciphers. What is new is how proven primitives are
combined; every combination is designed to stay secure if any one of its
parts holds, and will be proven with formal tools and audited before 1.0.

## License

GPL-3.0-only, with the additional permissions in
[`legal/ADDITIONAL-PERMISSIONS.md`](legal/ADDITIONAL-PERMISSIONS.md) (app-store
distribution and linking with Slint). See [`CONTRIBUTING.md`](CONTRIBUTING.md)
for the sign-off every commit needs, and [`SECURITY.md`](SECURITY.md) to report
a vulnerability.

Third-party notices are in [`LICENSES/`](LICENSES/). This software is based in
part on the work of the Independent JPEG Group (the JPEG encoder's forward DCT,
via the `jpeg-encoder` crate).

## Try the desktop app

```sh
# Offline demo (local server and a demo contact; feature demo, never in a release):
cargo build --release -p enclave-app -p enclave-vault --features enclave-app/demo
target/release/enclave --demo
# Against a dev server over TCP: a development build (feature dev-transport,
# never in a release).
cargo build --release -p enclave-app -p enclave-vault -p enclave-netd --features enclave-net/dev-transport
cargo run --release -p enclave-server -- 127.0.0.1:7443 --kt-pins /tmp/kt-pins   # prints its id…
target/release/enclave --server SERVER_ID=127.0.0.1:7443 --profile ~/.enclave-dev --kt-pins /tmp/kt-pins
```

The app starts `enclave-vault` from next to its own binary and keeps every
key there; the window only receives what it displays. Without the vault
binary (or with `--single-process`) the same engine runs inside the app.

Without `--profile` the profile lives in the platform's data directory
(`~/.local/share/enclave` on Linux, `~/Library/Application
Support/com.aricummings.Enclave` on macOS,
`%LOCALAPPDATA%\aricummings\Enclave\data` on Windows). Without `--server`
the home server is the profile's or, when setting up, one picked from the
server list (built into release builds; `--foundation FILE --server-list
FILE` otherwise), which can be changed on the name screen.

`SERVER_ID` is the 32-hex-digit id the dev server prints when it starts; the
app checks that the server's request keys are signed by the identity that id
names. More `--server ID=HOST:PORT` flags let it reach other dev servers, and
`--foundation FILE --server-list FILE` (from `enclave-admin`) give it a signed
server list. In the demo, the demo contact has the username `@sam@demo.enclave`; choose
your own under Settings. `--kt-pins` is the file where the dev server writes
its key-transparency keys and witnesses, which the app pins to check lookups.
To add a second device to an account, start another profile against the same
server, choose "I already have Enclave", and paste its link code on the first
device under Settings → Your devices.

![Conversation](docs/screenshots/05-conversation-dark.png)
