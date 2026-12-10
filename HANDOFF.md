# Handoff: where Enclave stands (2026-12-09)

Written for the next agent (Jarvis / Claude Code). Rebuilt from the ZCode sessions
("Enclave", last run 2026-12-04, and the 2026-11-24 sessions), ZCode's project notes
and the working tree. ZCode ran on GLM; from here on work happens in Claude Code.

## Where the code lives
- Repo: `0xnullsect0r/enclave-messenger`, working copy on AriPC's main Linux disk at
  `/home/aric/enclave-messenger` (moved off the old "Drive 2" NVMe; no mount step any more).
- Everything was committed and fast-forwarded onto `main` on 2026-12-09 (it had been on
  `fix/stack-ops`: the 2026-11-30 "things" commit plus 48 files of uncommitted 2026-12-04 work).
  The Dec 4 work was **not built or tested before the commit**. CI runs on push; check it first.
- Latest release: **v0.2.4** (2026-11-24). Ari's stack runs it: LXC `Enclave` 60628 in Proxmox
  pool P606 (10.83.6.28), `~/enclave-stack`, image `ghcr.io/0xnullsect0r/enclave-server`.

## 2026-12-10 (Claude Code): CI, obfs4, v0.2.5
- CI on `main` (9782455): every job green; the Android dry run failed once on Maven Central 429
  and was re-run. rav1d `read_golomb` fix verified in `--release` (control with it reverted panics).
- **obfs4 bug (real, not network):** the `obfs4` crate (0.1.0-alpha.1, the only release) parsed
  only the *last* read of the server handshake and dropped a PrngSeed frame that arrived split.
  Over real networks enclave-tord's built-in obfs4 bridges never connected ("handshake timed out",
  "framing: bytes remaining on stream"); C-tor + lyrebird with the same bridges worked. Vendored as
  `third_party/obfs4` with both fixes (`third_party/PATCHES.md`); test `obfs4_handshake_in_pieces`,
  and `ci/tor/obfs4-interop.sh` (lyrebird server, direct and in 7-byte pieces). Even patched, the
  crate stalls on a fast 1 MB echo and still failed through the real bridges, so **obfs4 now runs
  in lyrebird** like Snowflake/WebTunnel (`managed::PROTOCOLS`); the Rust crate is only the
  fallback when lyrebird can't start. Verified on AriPC: `--builtin-bridges` → IsTor on attempt 1.
- The Live networks C-tor step's failures were `apt-get` exits (100), not Tor.
- **Lost releases:** v0.1.6–v0.1.8 were cut from branch `claude/kind-goodall-44koll`, which `main`
  never merged (main went 0.1.5 → 0.1.9 on its own line). Of its 13 commits: the server's
  "tomorrow's published key" fix and the Android per-processor APK check are picked onto branch
  `port/0.1.6-0.1.8`; the light theme is **not** ported (Ari made the app dark-only on purpose,
  c6181ce); obfs4-through-lyrebird is superseded by today's change. Still to port by hand (main's
  engine setup was refactored): 3bf1a66 (a profile in use is waited for, never setup over an
  account; the Enclave PIN), 7cac82b and 93a94e0 (progress bars and per-command labels, queued
  taps, leftovers no longer lock the profile on Linux).

## What the last sessions were doing
### 2026-12-04 (ZCode, "Enclave"): Android, slow taps and blocked networks
Driving two Android emulators to find why the app "never connects" and why taps were slow:
- **Cause 1, the network:** the laptop's Wi-Fi (school) DPI-blocks Tor. obfs4 bridges bootstrap
  but every onion connect fails. Snowflake works, unevenly. Don't hunt client stalls on that
  network without a bridge.
- **Cause 2, the app:** the engine's network round ran on the same task as the window's commands,
  so a tap waited for the round (tens of seconds over a slow bridge). Fixed by the new
  `crates/enclave-vault/src/engine/line.rs` ("the switch, the door, the connect"): commands go
  first, the mixnet connect doesn't block a tap, and a bridge change restarts netd under the line
  so the account doesn't stay offline.
- Also in that work: bridges offered on the failure screens; setup retries once on its own; a
  stalled upload stops after 10 unanswered requests; tord exits with "blocked" when arti reports
  `Filtering` (about 60 s) instead of at the 150 s budget; Shift/capitals fixed in
  `third_party/i-slint-backend-android-activity`; i18n catalogs regenerated for new strings.
- `third_party/rav1d/src/recon.rs`: `read_golomb` overflow found by the nightly fuzzer
  (reproduces only in `--release`; see notes below).

### 2026-11-24 (ZCode + Claude Code): fixes now in the "things" commit
- Android JNI calls went to `android.app.Application` instead of the Activity
  (fixed with `jvm::attach_activity`). This was the real cause of the broken camera and
  passphrase field on phones.
- accesskit_android 0.7.5 crashed the app whenever an accessibility service was on;
  vendored in `third_party/accesskit_android` with the 0.9.1 fixes.
- Device linking: Cancel writes a sealed cancel record; StartJoin retries while Tor bootstraps.
- App Store Connect: age rating, China removed, version 0.2.4 / build 20499. TestFlight group
  "Testers" has Andrew invited.

## Open work (in rough priority)
1. Get CI green on `main` with the Dec 4 work. Then test on the emulators (rig below) and on a
   real phone: taps are prompt over Snowflake; bridges on failure screens; account recovers
   after a bridge change.
2. Cut **v0.2.5** with it (release ritual: root Cargo.toml, both Cargo.locks via
   `cargo update -w`, AppStream metainfo entry, both AUR PKGBUILDs, Android gradle default,
   annotated tag `vX.Y.Z`). Then update the stack on LXC 60628 (`docker compose pull && up -d`).
3. App Store review needs reviewer access: build the review bot `crates/enclave-review`
   (only a Cargo.toml so far; `LinkOffer::right_choice()` was added for it).
4. Older open items: Weblate translations for new strings; arti's fixed 150 s bootstrap budget is
   tight on bridged networks; the aarch64 release job has no retry (one flaky mirror killed a
   1.5 h release once); Tor-less mode and e2e-join CI.
5. Branches `fix/ci-green-federation`, `fix/registrar-push-keys`, `fix/windows-zip` are already
   in `main` and can be deleted. Two Dependabot PRs (#35 actions, #36 cargo, 57 updates) are open.

## Environment notes (Ari's machines)
- **Toolchain:** Arch's `/usr/bin/cargo` shadows rustup, even `rustup run`. Use the pinned one:
  `PATH="$HOME/.rustup/toolchains/$(sed -n 's/.*channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)-x86_64-unknown-linux-gnu/bin:$PATH" cargo ...`
  (`cargo clippy --version` printing 0.1.100 means you're on the wrong one).
- **Fuzz finds** in rav1d can pass in debug: verify with
  `cargo test -p enclave-fuzz --release --test smoke`, and run a control with the fix reverted.
- `grep` is ugrep on these machines: `\|` is literal; use `grep -E`.
- **Android rig:** `~/enclave-emu-test` on the laptop (AVDs `enclave-a` = emulator-5556,
  `enclave-b` = emulator-5554; `build-x86.sh`, `ui.py`, `lat.py`, `watch.py` (one per device),
  `sample.sh`). SDK is `~/Android/Sdk` (`/opt/android-sdk` is broken). The app sets FLAG_SECURE,
  so screenshot with `adb emu screenrecord screenshot`, not `screencap`.
- **Network probes:** `~/enclave-emu-test/onion-probe.sh` tells a working bridge from a
  bootstrapped-but-dead one.
- Never route the laptop through a Tailscale exit node (kills Ari's internet).
- Full past context: ZCode notes in `~/.zcode/cli/memories/projects/enclave-messenger-*/memory/`
  and Claude Code transcripts in `~/.claude/projects/-run-media-aric-Drive-2-enclave-messenger/`
  (on the laptop).
