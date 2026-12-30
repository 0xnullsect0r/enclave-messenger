# Handoff: where Enclave stands (2026-12-13)

Written for the next agent (Jarvis / Claude Code). Rebuilt from the ZCode sessions
("Enclave", last run 2026-12-04, and the 2026-11-24 sessions), ZCode's project notes
and the working tree. ZCode ran on GLM; from here on work happens in Claude Code.

## Where the code lives
- Repo: `0xnullsect0r/enclave-messenger`, working copy on AriPC's main Linux disk at
  `/home/aric/enclave-messenger` (moved off the old "Drive 2" NVMe; no mount step any more).
- Everything was committed and fast-forwarded onto `main` on 2026-12-09 (it had been on
  `fix/stack-ops`: the 2026-11-30 "things" commit plus 48 files of uncommitted 2026-12-04 work).
  The Dec 4 work was **not built or tested before the commit**. CI runs on push; check it first.
- Latest release: **v0.2.5** (tagged 2026-12-10 on b295bed). Ari's stack: LXC `Enclave` 60628 in
  Proxmox pool P606 (ssh host `enclave`, 10.83.6.32), `/root/enclave-stack`, images
  `ghcr.io/0xnullsect0r/enclave-server:latest` with an auto-updater container (it follows each
  signed release within the hour; stop it first when deploying by hand:
  `docker compose stop updater`). Rollback notes: `/root/enclave-backups/`.

## 2026-12-30: 0.2.10 released
- Release run 52761911232 green: GitHub release (34 assets; APK sha256 3568a1d7… matches
  SHA256SUMS), Play upload, signed images (the stack runs them: images of 13:50 UTC, all
  healthy, `/healthz` ok), TestFlight build **21099** (VALID; internal testers have it; added to
  External testers and submitted for Beta App Review, waiting).
- **v0.2.10** tagged on 48ce4e9 (main fast-forwarded): netd's writer drain (bridge switch),
  zbus 5.19.2/6.11 + zvariant 5.15.2 (RUSTSEC-2026-0740/-0741; the -0724 ignore removed),
  crypto majors (#49), Settings phone fixes. CI 52696079072 green after re-runs: Windows
  `a_group_call_through_an_sfu_relay` flaked once ("Ben saw 1 of Ada's pictures"), and a
  second Windows attempt hung in `cargo test --release` for ~3 h (cancelled; the third passed).
- hax extraction is `continue-on-error` (experimental, never blocks): libcrux-ml-kem 0.0.13
  doesn't build under hax 0.4.2 or 0.5.1.
- Live networks 52735354181 (2026-12-30) failed only in "The same route over a system Tor
  (C-tor, --tor-socks)": `socks: connect failed (4)` to the onion; same commit green the two
  nights before and green on re-run: a Tor-network flake. **Again on 48ce4e9** (run
  52761912592, push): same step, same error, green on re-run (job 163470876293). Two in a day
  on the C-tor step only (arti's steps pass): C-tor's first onion connects after bootstrap fail
  for longer than carrier-bench waits. That step now retries once after 60 s (7c144ea; Live networks 52814019485 green).
- Andrew (andrew@artistechendeavors.com, internal tester): no install recorded yet
  (2026-12-30 18:30 UTC); a 2-hourly check records it.

## 2026-12-29 (evening): Andrew's TestFlight access, redone
- Andrew's Apple ID is **andrew@artistechendeavors.com** (ASC Account Holder; beta tester
  16c7afe1… in Enclave's internal "Testers" group, which has every build). Internal invite
  resent via API (betaTesterInvitations 201). The andrew@hauchmahler.com user invitation
  (a253b27f…, Marketing) can't be deleted with the App Manager key (403): withdraw it in
  App Store Connect → Users if it's not his mailbox.
- External testers group: public link enabled, limit 3: https://testflight.apple.com/join/Qyb8V4xk
  (0.2.9 build 20999 is BETA_APPROVED there). Guests have no access to this agent, so
  ping_guest fails ("no guest has this agent"): messages to Andrew go via Ari.

## 2026-12-29 (Claude Code): emulator test of next (0.2.9 + fixes) on AVD enclave-pin
- Built with `~/enclave-emu-aripc/build-x86.sh` (2–9 min), installed over 0.2.8 (same dev key).
  Screen lock 1357; fingerprint `adb emu finger touch 1`. The fingerprint prompt's button now
  reads **"Use Enclave PIN"** (27aa711 works); finger → home screen.
- Settings opened at the top; Connection jump button fine.
- **Bridge switching still not right on Android** (the arti-lock fix 0643002 removed the
  instant "Tor didn't start", but): meek → Built-in and Built-in → meek both sat on **"Another
  copy of Enclave is using Tor on this profile"** for 190 s and 390 s+ (once never cleared). The
  vault logs "old netd let go in 0 ms", but the old tord thread keeps our claim
  (`enclave-tord.lock`) far longer: it doesn't see its stdin close, or netd's thread/runtime
  doesn't end (tasks holding the carrier `Arc`, `transport.flush(EXIT_FLUSH)`, a blocking task).
  Tried: `carrier::Client::close()` (shut tord's stdin explicitly) at netd's end and in the
  background tord keeper: **no change**, so the old netd probably never reaches its end, or tord
  isn't reading stdin. Reverted. **Found (2026-12-29):** netd and tord are threads of the
  `:net` helper process (pid of `com.aricummings.enclave:net`; count threads with
  `for t in /proc/$P/task/*; do cat $t/comm; done`); netd waited forever for its reply writer,
  which ends only when every `tx` clone is gone (UDP sockets, requests in flight). Capped at 1 s:
  after that, built-in ↔ meek switches connected in ~12 s, including the first after a fresh
  start (re-tested: 4 switches, each ~12 s). One earlier run's first switch, right after
  installing over the old APK, waited 152 s (not reproduced). netd threads stay 2 (in use +
  the standby spare). netd/tord
  log to logcat tag `enclave` (W), but only on errors. Next: log from tord in-process (its eprintln doesn't reach
  logcat: route `RustStdoutStderr` or log via the vault), timestamp when netd's main_with
  returns and when tord's `gone()` fires. Cold start with meek: once failed after 300 s
  ("Couldn't connect from this network"), once connected; built-in connected in ~50 s.

## 2026-12-27 (Claude Code, early UTC): bridge switch fixed, brand icons, deps part 3, 0.2.9
- **Built-in ↔ meek switch while running** (Android/iOS, tord in-process) fixed in 0643002:
  the old tord let go of our claim at once, but its arti kept arti's own flock on
  `state/state/state.lock` until that runtime's tasks were gone; a client with bridges needs
  it exclusively and failed in ms ("another instance of Arti has the lock") → "Tor didn't
  start". tord now waits (≤30 s) for that lock after its claim. **Host repro rig**: build
  lyrebird's clients as a c-shared lib for the host (`ci/tor/lyrebird.sh archive` with
  `GOOS=linux`, mode c-shared), then a throwaway example that dlopens it, calls
  `managed::set_in_process`, registers `enclave-tord` and runs `launch::start` twice on one
  state dir (`cargo rustc --example … -- --cap-lints allow`, the workspace forbids unsafe).
  On AriPC the built-in obfs4 bridges didn't bootstrap at all from cold in 300 s (meek did,
  40–50 s): worth a look if the Live networks obfs4 step goes red.
- PR #42 (brand icons) merged into `next` (b01d5b8); it closes when `next` reaches main.
- PR #47 closed; its non-crypto part is **PR #48** (`deps/part3` → next). Two real breaks found
  by its CI and fixed there: rustls 0.23.48+ names 0x11ED itself, so our group's
  `NamedGroup::Unknown(0x11ED)` never matched the peer's (every Enclave TLS handshake failed,
  alert 40: TLS interop + all federation e2e) → `NamedGroup::from` (0003cd0); libc 0.2.192
  breaks sysinfo 0.38 on iOS → libc held at 0.2.191, rustix at 1.1.6 (0a421ae). Merge #48
  **after** 0.2.9 is tagged, once its CI is green. Then the crypto majors, alone, last.
- **0.2.9** bumped on next (44f4c21: brand icons, fingerprint → Enclave PIN, bridge switch,
  bridge status line, Screen lock wording). Release: when next's CI run for 44f4c21 (or a later
  one) is green, fast-forward main to next, tag `v0.2.9` on main, watch release.yml, then check
  the GitHub release's assets, Play, TestFlight, GHCR images, AUR.
- **v0.2.9 tagged** 2026-12-27 09:10 UTC on 8e3ca0f (main fast-forwarded; next's CI run
  52066484794 green but CryptoVerif (INRIA down) and the dry run's publish job (cosign download
  403)). Release run **52086148126 stopped at its gate** ("CI passed on this commit": a CI run
  on 8e3ca0f must conclude success). I cancelled main's CI on 8e3ca0f (52086147065) to free
  runners — wrong, the gate needs it — and CryptoVerif can't pass while INRIA is down. Next:
  once INRIA answers (`curl -I https://bblanche.gitlabpages.inria.fr/CryptoVerif/cryptoverif2.13.tar.gz`),
  `gh run rerun 52086147065`, then when green `gh run rerun 52086148126`; then check the
  GitHub release's assets, Play, TestFlight, GHCR images, AUR. Nothing was published yet.
  **Ari's decision (2026-12-27 01:13 PST):** wait up to a day for INRIA. If it is still down
  after **2026-12-28 01:14 PST**, make only the `cryptoverif` job `continue-on-error: true`
  (ProVerif, Tamarin stay blocking), commit on next → main, let CI pass, move tag `v0.2.9` to
  that commit (nothing published, so safe), release, verify, then **restore blocking at once**.
  PR #42 shows merged.
- **#48 merged** into next (883c759) after an iOS smoke-test flake was re-run green. Its iOS
  failure had been the **nym/** lock (libc 0.2.189 there; sysinfo 0.38.4's Apple code doesn't
  build on 0.2.190+, so nym/ keeps tokio 1.54).
- **RUSTSEC-2026-0724** (zbus 5, published 2026-12-27, fix only in zbus 6.9) failed cargo-deny
  everywhere: ignored with its reason in deny.toml and nym/deny.toml (next ed00dc0, main
  a4e24be), our zbus 6 at 6.9. Drop the ignore when accesskit_unix/oo7/ashpd move to zbus 6.
- **v0.2.9 RELEASED** (2026-12-28 ~05:30 UTC, run 52219605469): GitHub release with 34 assets
  (APK sha256 6047d7bc… matches SHA256SUMS), Play upload ok, TestFlight 0.2.9 build 20999
  (processed; also added to External testers and submitted for Beta App Review), signed service
  images ok (the stack's updater takes them within the hour; the front fix 6ac53c5 lands then).
  APK: https://github.com/0xnullsect0r/enclave-messenger/releases/download/v0.2.9/Enclave-0.2.9-android.apk
  Done after: the stack's onion/push-onion override dropped (backup
  `/root/enclave-backups/compose.override.yml-pre-drop-onion-*`); both run the release image,
  Running and reachable at the same addresses. The review service keeps its override.
  **PR #49 merged** into next (6b9e6f7): crypto majors (libcrux 0.0.13, sha2 0.11, dalek 5/3 …);
  its CI green but CryptoVerif (INRIA down) and hax (experimental: libcrux-ml-kem 0.0.13
  doesn't build under hax 0.4.2 or 0.5.1, `zeroize` on hax's BitVec model; report upstream or
  exclude libcrux from the extraction). The mixnet e2e flake passed on re-run.
  Left of #47: redb 5 (migration test), zbus 6/ashpd 0.14, jni 0.22, windows 0.101, wasmi 2,
  sonora 0.3, xcap 0.10, ml-kem 0.3.8 (cpufeatures build script), enclave-tokens' sha2/blake2.
- (was) **v0.2.9 tagged on ff89f70** (2026-12-28 03:49 UTC, its CI 52197544711 green); Release run
  52219605469 building. CryptoVerif blocking again (main 9dfc287, merged into next). After the
  run: check assets, Play, TestFlight, GHCR; post the APK URL.
- **0.2.9 released without waiting on CryptoVerif** (Ari, 2026-12-28): main ff89f70 = 2a90950 +
  `continue-on-error` on the cryptoverif job (for 0.2.9 only). When its CI (52197544711) is
  green: tag v0.2.9 there (force; nothing published), watch release.yml, then **remove the
  continue-on-error** on main and merge main into next.
- **"Junk accounts" purge: nothing deleted.** Backup `/root/enclave-backups/pre-purge-*` (server
  + kt snapshot of 00:01 UTC; copy AriPC `~/enclave-purge`). The server holds 24 manifests,
  3 usernames (aricummings, nullsector, robin7731), 2 tombstones; the ~500 is the KT log (447
  values), append-only by design. enclave-admin has no account removal (only the owner's
  tombstone deletes an account). Read-only counter: /tmp/redbcount (throwaway).
- TestFlight: Andrew also has 0.1.4 (10499, approved Oct) and 0.1.7 (10799, rejected) assigned
  individually from an earlier session; that's what he sees until 20899 passes review.
- **TestFlight (2026-12-28 00:25 UTC)**: newest build 0.2.8 (20899), processed. New external
  group "External testers" (9ac228c2…) with that build and andrew@hauchmahler.com; build
  submitted for Beta App Review (WAITING_FOR_REVIEW); invitation sent via the API. Beta
  description and privacy URL set. ASC API works with the team key in
  `~/.appstoreconnect/private_keys/AuthKey_R9477ZYG6X.p8` (issuer in Pass "App Store Connect
  API key - INIS Online CI"); the web login needs Apple 2FA.
- **2026-12-28 00:15 UTC, production front fixed**: it refused every TLS handshake (alert 49
  access_denied) because a cert with 25 days left (< RENEW_DAYS 30) was only loaded after a
  successful renewal, and renewals failed (NPM sent port 80 to 10.83.6.28; Ari fixed it to .32).
  The renewal then succeeded (new cert notAfter 2027-03-27). Code fix 6ac53c5 (served while
  renewing). Plain curl fails by design (only SecP384r1MLKEM1024): test with
  `curl --curves SecP384r1MLKEM1024 https://enclave.nullsect0r.dev/healthz`.
- **No release has enclave-update.bin** (front logs 404): update-channel.yml stops until two
  maintainers sign `enclave-targets` offline (`enclave-admin release sign`, Ari's keys). Until
  then neither the desktop updater nor the new Android self-updater can install anything.
- **Android self-update** (911392e on next, fce2862 on main): GitHub/fdroid APK only, download
  via tord SOCKS, enclave_update check + same-signer check, PackageInstaller confirmation.
  Not yet run on a device.
- **0.2.9 release commit is now main 2a90950** (adds the updater, the front fix, notes, on top of
  f791439; the tag goes there, not to f791439).
- (older) **0.2.9 release commit was main f791439** (v0.2.9 = 8e3ca0f + the zbus deny ignore a4e24be
  + field-offset 0.3.8, since 0.3.6/0.3.7 were yanked 2026-12-27 and fail cargo-deny). Its CI
  run is 52179227613 (a4e24be's 52114438106 had been green except CryptoVerif; the macOS job
  flakes on `a_closed_input_is_told_without_reading_it`, re-run it). **Move the tag**
  (`git tag -f -a v0.2.9 f791439`, `git push -f origin v0.2.9`: nothing was published) once a
  CI run on the tagged commit concludes success: either INRIA is back (re-run that run's
  failed jobs), or after 2026-12-28 01:14 PST the CryptoVerif job goes non-blocking (Ari's
  decision, below) on main, CI runs, and the tag goes to that commit. Then the release run.
- **Crypto majors: PR #49** (deps/crypto-2 on next: post-quantum crates, then digest 0.11 and
  dalek). CI 52133747863 all green but CryptoVerif (INRIA) and hax (experimental: libcrux-ml-kem
  0.0.13 no longer extracts). Merge after 0.2.9 ships.
- CI's formal jobs fail at install while INRIA's pages are down (504/timeouts, 2026-12-27):
  c3c2a74 adds `ci/formal/fetch.sh` (retries, opam's content-addressed cache: has ProVerif
  2.05, not CryptoVerif 2.13) and caches the tarballs. CryptoVerif stays red until INRIA is back
  (infra, not code; don't hold the release on it).

## 2026-12-25 (Claude Code, early UTC): 0.2.8 cut, emulator test of PIN, fingerprint and bridges
- **0.2.8** (8b65bb1 on main): the onion watchdog (stuck service back within about a minute),
  the midnight-UTC request key, desktop shortcuts and Up-to-edit, no setup offered over an
  account, Android Gradle retries. Tag `v0.2.8` at 8b65bb1 once main's CI (51721470548) is
  green. `next` has 1b41298 on top (bridge status line, Screen lock wording) for 0.2.9.
- Two working copies were in play (AriPC and the aetheris host, when Aetheris moved the
  session): consolidated on `next`; check `git log origin/next` against both before working.
- **Emulator test** (AVD `enclave-pin`, port 5570; emulator-5600/5610 are other agents'):
  - Enclave PIN: cold start to the dial pad 4.5 s; PIN to the home screen 3 s.
  - Fingerprint (enrolled with `adb emu finger touch 1`; the AVD's screen lock is PIN 1357):
    turning it on asks for the finger; Lock now brings the prompt at once; finger to unlocked
    about 2 s (sensor 54.24 → vault 56.29). The dial pad stays the fallback.
  - **Open (Ari to decide):** the fingerprint prompt's "Use PIN" is the *phone's* PIN
    (`authenticate()` allows DEVICE_CREDENTIAL; the key in `Keys.java` takes it too), and it
    opens Enclave without the Enclave PIN. Documented as deliberate (docs/14-storage.md §5:
    whoever knows the screen lock can enrol a finger anyway). Tighter option: biometric-only
    prompt, "Use Enclave PIN" falling back to the dial pad, key invalidated on new enrolment.
  - Bridges: cold start with the built-in (obfs4) bridges: first sync 33 s (9 s without);
    with meek: Tor up 60 s. meek from the host: ready 27 s (CDN77 front answers some 502s).
  - **Open:** switching bridges while Enclave runs (Android, in-process netd/tord): meek →
    built-in connected; built-in → meek ended "Tor didn't start. Restart Enclave, or set a
    bridge below" (restart fixes it). enclave-tord's own lines don't reach logcat, so the cause
    isn't known yet (suspects: the old tord thread still holding its state claim or port).
  - Small (fixed 2026-12-27, a862c39): "Remove PIN" reached the right edge on a 1080 px phone
    (own row on phones now); Settings opened where last scrolled (now at the top from home).

## 2026-12-24 (Claude Code, day): 0.2.7 released
- **v0.2.7 is out** (2026-12-24 17:41 UTC): GitHub release with 34 assets (desktop for Linux,
  macOS, Windows; APKs and .aab; .ipa; Flatpak; SBOMs; checksums, signatures, provenance),
  Google Play, TestFlight (upload succeeded), signed service images on GHCR, the AUR. Release
  run 51622915098. The tag is at 3d4b220 (branch `release/0.2.7`) = bb084d1 plus release-script
  fixes only, no app code: it was moved off bb084d1, unpublished, after the iOS job failed
  three times there (run 51516524397, whose Play upload was the same build).
- **Why iOS failed**: the release job boots a simulator for its check and left it running; the
  device build after it then crawled and stalled (a Rust crate the store check compiles in 25 s,
  lyrebird's Go build) until the runner was lost or the job's limit hit. Disk was not it (32 GB
  free). Now: `xcrun simctl shutdown all` before the device build, the simulator's build output
  deleted, the job's limit 240 min, and the TestFlight upload bounded to 30 min
  (`ASC_UPLOAD_SECS`, a warning past that). Device build 34 min with the fix.
- **After the release**: the stack's updater takes 0.2.7's images, but keep the `onion` and
  `push-onion` override on `enclave-server:onion-8b35114` (0.2.7 lacks the watchdog fix
  3df6b41; drop them with 0.2.8). Relays B/C can go back to the release image (IMG in
  `/opt/enclave-relay/setup.sh` on traccar and pelican). Close PR #40 (all of it is on main).
  main has had no complete CI run since 12de5a6 (runs were cancelled to free runners for the
  release): let the next one finish.

## 2026-12-24 (Claude Code, early UTC): onion image from next on the stack, 0.2.7 gate
- **Onions were down ~7% of the time**: 209 (onion) and 161 (push-onion) watchdog restarts in
  the 7 days to 12-24, mostly back-to-back loops (stuck 4 min, up 1 min, stuck again) on dead
  introduction points restored from state: the case 3df6b41 fixes. Not a shared network fault
  (the two stall at different times); the container CPU is idle (the LXC load average is the
  host's). Deployed `enclave-server:onion-8b35114` (built from `next`, ops/docker/Dockerfile
  `--target server`) to onion and push-onion at 03:36 UTC; same addresses. Rollback: the
  override backup `compose.override.yml-pre-onion-8b35114-20261224T033605Z` (image
  `arti49-d6566ed` still loaded). Drop both `image:` lines once a release has 3df6b41.
- **Reaching the stack from AriPC**: AriPC is now on 192.168.0.x with no route to 10.83.6.x;
  `ssh -J aric@100.104.112.17 root@10.83.6.32` works (temporary key added and removed as before).
- main's 0.2.7 run (49180831084) failed only on infrastructure (Windows runner lost, Maven 429);
  failed jobs rerun 12-24. Tag `v0.2.7` at bb084d1 when green, then fast-forward main to `next`.

## 2026-12-14 (Claude Code, early UTC): stuck onions, the midnight key, next's CI
- **push-onion kept falling over** (4 watchdog restarts in 24 h, the last two a minute apart):
  arti restored the same dead introduction points from `--state` after every restart (its
  `iptpub.json` listed none), was Running ~55 s, then Bootstrapping for good. Fixed live at
  02:25 UTC by moving the saved introduction points aside (identity key kept, same address;
  backup `/root/enclave-backups/push-onion-ipts-20261214T022538Z`); it picked new ones and
  stayed up. In code (3df6b41, on `next`): the watchdog drops them before it exits, and STUCK
  is 3 min (passing Bootstrappings on the stack cleared in 1–17 s, once 147 s).
- **Midnight UTC**: the review bot logged "cryptographic failure" 00:00:19–00:00:52 and
  restarted its Tor for nothing: the server didn't yet hold the day's request key. The fix
  (server opens requests sealed to tomorrow's key, 478d419 from PR #40) is on `next`.
- `next`'s CI: the witness never started on fresh stacks after the compose change (no live
  list before a first push); both witness and relay now take the newest of the live list and
  the setup copy (c0c532b). Federation e2e green again. README's compose copy regenerated.
- main's 0.2.7 run: the Android dry run failed on Maven Central's 429 (rerun when the run
  ends); `apps/android/build.sh` now retries Gradle on download failures only (b668737).

## 2026-12-13 (Claude Code, evening): 0.2.7 prepared, locked phones receive, arti 0.49 merged
- **0.2.7** bumped (bfbc497, metainfo notes). Tag `v0.2.7` at the head of main once its CI is green
  (runs queue for hours; earlier failures were the i18n catalogs, fixed in 3fd73cd, and the onion
  watchdog killing a first publish, fixed in 04c5c19). After the release: point relays B/C and
  the stack's onion/push-onion/review back at the release image (drop the `image:` lines in
  compose.override.yml; B/C: IMG in `/opt/enclave-relay/setup.sh`).
- **arti 0.49 merged** (7a09302). Stack onions on it since 18:41 UTC; watchdog 4 min after the
  first publish, 15 min before it.
- **Idle lock = screen only** (0b8f0a1, Ari's decision): a profile behind its Enclave PIN stays
  open and keeps receiving; closes on Lock now, restart, or `close-after` (1 h / 24 h default /
  1 week). PIN unlock while screen-locked is instant. Calls ring and are answered over the lock
  (fb8c6fb; verified on the emulators). Speaker button in calls (2fb0b35; Android verified to
  ActiveSpeakerRoute, iOS compile-checked only).
- Phone UX: composer (poll/sticker in the attach sheet), attach and restore sheets without path
  fields, buttons wrap instead of running off screen, group name opens members.
- Play: List 1 (ari@arigreenecummings.com) removed from the Internal track so the opt-in link
  shows the closed test (memory note play-console-account).

## 2026-12-13 (Claude Code, afternoon, self-paced loop): UX on phones, arti 0.49 trial
- **arti 0.46 → 0.49** on branch `deps/arti-0.49` (908ab16; both workspaces, tor-guardmgr
  re-vendored with our patch, the tor-dirmgr copy dropped). Live networks green; full CI was
  running. **On trial on the stack:** onion and push-onion run `enclave-server:arti49-908ab16`
  (compose.override.yml; backup `compose.override.yml-pre-arti49-*`). On 0.46 they fell into
  Bootstrapping every 30–90 min (watchdog restarts at 10 min); watch the counts, then merge the
  branch if 0.49 holds.
- **Messages couldn't be selected by tapping their text** (StyledText eats presses), on every
  platform: reactions/Reply/Edit/Delete were effectively unreachable on phones. Fixed (70ecf9c);
  Reply/Edit focus the composer.
- Phone layout (060d58d): request card, conversation header (name opens the sheet; "Check
  security code" moved into it), message actions on their own row. **Layout check:**
  `SLINT_EMIT_DEBUG_INFO=1 cargo build -p enclave-app --bin enclave-shots --features layout-check`
  then `ENCLAVE_SHOT_OVERFLOW=1 enclave-shots DIR` lists elements past a phone's edges.
- A name/descriptor that doesn't verify fetches the newest list once (dac5699); the token pool is
  kept ready in the background (b0a97d2; Accept took 14 s).
- Emulator rig on AriPC: AVDs `enclave-pin` (**port 5570**: 5560 is another agent's "aetheris"
  emulator, don't touch it) account PinTimer PIN 246810, and `enclave-pin2` (5562) account Robin
  (@robin7731). `~/enclave-emu-aripc/{build-x86.sh,ui.py,pin.sh,unlock-time.sh}`; ui.py and pin.sh
  refuse to tap unless Enclave is in front.
- For Ari: with an Enclave PIN, locking (5 min idle) closes the profile, so nothing is received
  until it is unlocked (a message waited ~8 min in the test). Deliberate; a product call.

## 2026-12-13 (Claude Code): fast PIN unlock, review bot end to end, witness B
- **Main was red** since 1dc7e5a (owned_ttf_parser 0.25.3 made a field ab_glyph 0.2.32 used
  private): 0389c82 takes ab_glyph 0.2.33 (both lockfiles, vet exemptions).
- **Enclave PIN unlock** (30a4b98): it ran Argon2id twice (lock.bin's emergency check, then the
  store) at the desktop's 1 GiB on phones too: 7.3 s / 6.7 s on the emulator. Now the store is tried
  first (the emergency PIN only checked when that fails; it still erases), and phones use
  `MOBILE_DEFAULT` (256 MiB, as 02-cryptography §9 always said; `PIN_PARAMS` in engine.rs). An
  old phone profile is rewrapped once at its next unlock (`retune_pin`; measured: first unlock
  4.5 s incl. a 0.7 s rewrap, then under the vault's slow-command threshold). Test
  `the_emergency_pin_erases_a_closed_profile`.
- **Files over Tor** (3b05463, 8ea8b03): every blob upload and download went one chunk at a time.
  `Rpc::blob_put_many` / `blob_get_many` (24 in flight, retries; a re-sent chunk found already
  stored counts as done) replace the loops at every caller (attachments with RT-17 decoys in the
  same batch, link package, history, stickers, stories, profile…). The review link went 302 s → 60–75 s.
- **Review bot, live** (https://review.enclave.aricummings.com): verified end to end with
  `enclave-review probe` + the page (code 10 s; page answers "under way" at 50 s: PAGE_WAIT was
  90 s = NPM's 504; linked ~65 s; Sam answered the new device 84 s later). Fixed on the way:
  - The account ran out of write tokens for Sam (each link hands half to the reviewer's device):
    Sam now tops it up (`Client::give_tokens`, `MIN_TOKENS` 40, sized by device count).
  - **Witness quorum could never be met:** the list needs 1 witness cosignature from an operator
    other than the server's, and the only witness was nullsect0r's own. Every KT proof failed:
    contacts held new devices' greetings forever (Unlogged) and phones logged "not the descriptor
    the server's log commits to". Ari chose a stopgap: **witness B** on traccar (10.83.6.29:7447,
    operator/family `nullsect0r-witness-b`, `/opt/enclave-witness`, container `enclave-witness`,
    image `enclave-server:relay-f11cc98`, list from the relay's 10-min cron; key backed up to
    AriPC `~/enclave-relay-keys-backup/witness-b-keys.tgz`). In `registrar-spec.toml`
    (`witness = [.../witness-b.bin]`) and the server's `[kt] witnesses`. List **85** has 2
    witnesses. Backups `/root/enclave-backups/pre-witness-b-20261213T091618Z`. Replace with a real
    second operator's witness when one joins (don't lower the clients' floor of 1: Ari's call).
  - Held greetings whose manifest isn't logged yet are looked at again after 30 s, not 600 s.
  - **Core bug, every user:** a message is sealed to the first 5 of the sender's sessions with
    an account (`MAX_DEVICES`, by device id). A greeting from a newly linked device moved the
    contact to the newest manifest, so the removal notice that came after applied nothing and
    sessions with removed devices stayed: past 5, a random device missed every message (the
    review test failed 3 of 4 runs). A greeting that updates a contact's manifest now drops
    sessions with devices it no longer lists.
  - Diagnostics: `Client::kt_check` (why a log proof fails; the probe prints it),
    `Client::held_greetings`; the bot logs Sam's event kinds and answers.
- **The stack's main onion** hadn't published properly since 0.2.6 went live (descriptor uploads
  all timed out; never "Running"). Same stale-arti-state fix as push-onion: fresh state keeping
  `ks_hs_id` (address unchanged); Running in 5 s. Backup `/root/enclave-backups/onion-data-20261213T065130Z.tgz`.
  A fresh Tor client's *first* onion connect still sometimes misses the 30 s budget (the app retries).
  It also sat in `Bootstrapping` for an hour (08:44–09:43) and again from 10:16 while the
  container stayed "healthy" (the healthcheck only checks the address file written once): the
  review bot couldn't reach the server, and nor could anyone. `enclave-onion` now exits (75) after
  4 min unreachable (`STUCK`; 10 at first) for compose to restart it (a restart is Running in seconds).
  **onion and push-onion run `enclave-server:review-<commit>` via compose.override.yml** until
  0.2.7 ships; then drop those `image:` lines.
- Review service image: `enclave-server:review-<commit>` built on AriPC and `docker load`ed
  (compose.override.yml `image:`); drop the line once 0.2.7 ships.
- **AriPC can build the Android APK now** (NDK 28.2, cargo-ndk, x86_64 target):
  `~/enclave-emu-aripc/build-x86.sh [ROOT] [OUT]`, `ui.py`/`pin.sh`/`unlock-time.sh` for AVD
  `enclave-pin` (emulator-5560, account "PinTimer", PIN 246810). The laptop dropped off again.
- Left: tag 0.2.7 (everything above that's client-side, plus 12-12's) when Play allows; the probe
  only, not a real phone, checked the review flow.

## 2026-12-12 (Claude Code, early, UTC): private-route calls work: relays B and C
- **Why calls still failed:** the private route needs relays in *two* families other than the
  home server's (caller's relay: neither home's family; callee's: not its home's, not the caller
  relay's). The only relay was the stack's own (family nullsect0r). Ari's decision: the builder
  picks the operator. Done: **two more relays, own keys, own hosts, families `nullsect0r-relay-b`
  and `nullsect0r-relay-c`** (operator still "nullsect0r": they are Ari's; independent in machine
  and keys only. Replace or add real second operators when someone joins; the registrar spec is
  where they go).
  - B: LXC traccar 10.83.6.29, public 23.161.184.9:**51821**; C: LXC pelican 10.83.6.6, public
    23.161.184.9:**51822**. Each: `/opt/enclave-relay/{relay.toml,keys,data,foundation}`,
    container `enclave-relay` (`--network host`, read-only, cap-drop ALL, restart unless-stopped,
    no healthcheck: distroless has no shell for `--health-cmd`; recreate with
    `/opt/enclave-relay/setup.sh b 51821` / `c 51822`). Image `enclave-server:relay-f11cc98` (built on
    AriPC: the release image with this branch's enclave-relay); **switch to the release image once
    0.2.7 ships** (edit IMG in setup.sh, re-run). Keys backed up to AriPC
    `~/enclave-relay-keys-backup/` (0600).
  - They peer over the LAN: every relay of the site shares 23.161.184.9 and pfSense's reflection
    rewrites sources, so `[relay] local_routes` (f11cc98, `PUBLIC=LOCAL`) maps each peer's public
    address to its LAN one.
  - Signed list: `/root/enclave-stack/config/registrar-spec.toml` lists `relay-b.bin` and
    `relay-c.bin` (in `foundation/`, copied once; the registrar keeps a listed relay's entry when its
    2-day descriptor goes stale). List **79** has 3 relays. B and C fetch the list every 10 min
    (`/etc/cron.d/enclave-relay`) from the registrar, now published on the LAN only
    (`10.83.6.32:7451`, compose.override.yml; GET `/registrar/v1/list`, the same signed bytes the
    front serves). Backup of .env/override/specs: `/root/enclave-backups/pre-relays-bc-20261212T034156Z`.
  - pfSense: WAN UDP 51821 → 10.83.6.29, 51822 → 10.83.6.6 + pass rules (backup
    `/root/config-pre-enclave-relays-bc-20261212T034040.xml`; script `/root/add-enclave-relays-bc.php`;
    `filter_configure_sync()` errors from a php CLI, run `/etc/rc.filter_configure_sync`).
- **Verified live:** Phone A (AriPC emulator, 0.2.6) called Alice (laptop emulator, 0.2.5, outside
  network) on the **private route**: rang, answered, same check words, ran 1 min. tcpdump: relay B
  saw only Alice's public IP, relay C only Phone A (via reflection), B↔C carried the media (~40
  pkt/s each way). Screenshots and recordings in AriPC `~/enclave-call-evidence/`
  (`private-route-call-side-by-side.mp4`). Not re-run today: Call directly (the laptop dropped off).
- Clients take the new list at their next daily refresh (once per UTC day, after Tor is up; a
  refresh set aside by taps waits ~100 rounds). Until then they still say "Couldn't find a private
  route". Emulator trick: `adb root`, write `20798 20798` (yesterday) to
  `files/profile/daily.txt`, restart the app.
- **Bug found and fixed (4837f18, unreleased):** call signalling never counted toward the token
  refill, so a pair that mostly calls runs out of write tokens (Phone B: "no write tokens left for
  this contact" on Answer; deadlocked: A never refills because its counter stays low). Phone A/B
  on AriPC are in that state now; use a fresh pair (Phone A ↔ Alice are contacts now).
- Other findings, not fixed: a text from Phone A to B (20:09 local) never left "sent" in 30 min;
  A's window wouldn't switch conversations until the app restarted; both phones log "server
  descriptor: not the descriptor the server's log commits to" at the daily refresh; the first
  StartCall after Tor came up took 115 s, so the offer outlived the ring and showed as missed.
- Left: tag 0.2.7 (local routes, the token fix, 5da1c87's hang-up fix) when Play's alpha review
  allows a new build; then move B and C to the release image. (Done 2026-12-13: relay A and the witness read the server's live list, ops/compose and the stack's override.) The stack's relay A read the stale
  `foundation/server-list.bin` (seq 1, expires about 2027-01-20) for peers; it isn't needed for
  the private route between nullsect0r homes, but point it at the live list before then.

## 2026-12-11 (Claude Code, morning): calls work, v0.2.6, Play closed test in review
- **Calls never connected on the live service**, for two reasons, both fixed:
  1. The family rule (route.rs, RT-18) needs a relay outside both home families, and Ari's stack
     is the only family. Ari asked for a fallback (no second operator exists): 2c587f9, a call
     both sides make *directly* falls back on any listed relay (`route::direct_fallback`; both
     legs share one relay, which already forwards between its own sessions). The private route
     stays strict. Tests `direct_calls_fall_back_on_one_family_private_route_never`,
     `both_legs_on_one_relay_when_only_one_family_runs_relays`; docs/11-calls.md §3.2.
  2. **pfSense had no port forward for the relay** (RELAY_PUBLIC_ADDR 23.161.184.9:51820/udp):
     added WAN rdr UDP 51820 → 10.83.6.32 + pass rule "Enclave call relay" (config backup
     `/root/config-pre-enclave-relay-20261211T095532.xml` on pfsense).
  Verified on AriPC's emulators with 0.2.6: Call directly → Answer directly connects (voice and
  a video call with screen share).
- **v0.2.6 released** (tag on 618802c; CI green after a835545 licences, 618802c flaky Windows
  tord test; the Nym-mixnet e2e job flaked once and passed on re-run; the release's image
  signing hit a Rekor 500 and passed on re-run). The stack runs it (updater). The review
  service now uses `ghcr.io/0xnullsect0r/enclave-server:latest` (override backup
  `/root/enclave-backups/pre-review-latest-20261211T151143Z`).
- Unreleased on main (5da1c87): hanging up ends the call on screen at once (EndCall waited for
  the End message over Tor: 147 s seen; now sent on the next tick), and a direct call no longer
  says "Private route: two relays…". Ship in 0.2.7.
- **Play Console** (ari@arigreenecummings.com, developer "nullsector"; memory note
  play-console-account): "Closed testing - Alpha" = 0.2.6 (20699), all countries, testers
  "List 1"; declarations done (App access, full-screen intent, location, foreground services
  with videos on Ari's Drive: 1-call / 2-screenshare / 3-stayconnected, link-shared). **All 23
  pending changes sent for review 2026-12-11** (incl. store listing, data safety, content rating
  saved by earlier sessions but never submitted). `PLAY_TRACK=internal,alpha` is set, so the next
  tag goes to both tracks. Left: put the tester system's emails into a Play email list once
  testers sign up (List 1 has only Ari), then 12 testers × 14 days → apply for production.
- Emulator rig on AriPC (KVM; no NDK): AVDs enclave-a (5554, "Phone A") and enclave-b (5556,
  "Phone B"), contacts of each other. Slint drops short taps (use `input swipe x y x y 120`);
  `input text` + keyevent 66 types and sends (the field hides behind the keyboard);
  `adb emu screenrecord screenshot` writes the file after returning (wait for it).
- Finding, not looked into: with the app in the background at Standard privacy ("stay
  connected"), a message took ~14 min to arrive (one sync round 378 s).

## 2026-12-11 (Claude Code, early morning): meek, guard fix, review bot hardening, 0.2.6
- **meek** (0fbf220): built-in meek bridge through lyrebird; Settings offers Built-in,
  Snowflake, meek; the "couldn't connect through your bridge" notice steps built-in →
  Snowflake → meek. Without bridges, 40 s of arti finding no way to Tor is "blocked" (not
  150 s). `ci/tor/blocked-net.sh` = a school-firewall netns (relays dropped, 80/443 only);
  Live networks runs it. AriPC: obfs4 7 s, Snowflake 28 s, meek 33 s to first page.
- **Flaky obfs4 step solved** (d5bcc15): vendored tor-guardmgr 0.46.0 with one fix (a bridge's
  guard was dropped when its descriptor added the ed25519 id). CI branch pushes now queue per
  branch instead of a run per commit (a new push no longer cancels; earlier ones did).
- **enclave-review** (24e703d, 8876868): links over Tor take ~5–6 min; no 3-min cutoff, page says
  "under way" after 90 s; `enclave-review probe` checks a live page end to end; restarts itself
  (exit 75) when wedged. Stack runs `enclave-server:review-8876868` (built on AriPC, loaded).
- 3f74883: a listed own device with no keys (a link abandoned half way) no longer makes every
  later link / new contact fail (found on the App Review account); the page trims the password.
- **0.2.6** bumped (version commit after 3f74883); tag `v0.2.6` once CI is green. After the
  release, drop the review service's `image:` line in `/root/enclave-stack/compose.override.yml`
  so it follows `latest` with the updater.

## 2026-12-10 (Claude Code, late night): Enclave PIN, App Review page live
- **Enclave PIN** (1c33db3 + follow-up; Ari decided PR #40's question: yes, like Signal's).
  The store passphrase is now a 4- or 6-digit PIN on a dial pad (`DialPad`, `PinSetup` in
  `controls.slint`; Backspace through the Rust global `PinText.without-last`), biometrics first.
  lock.bin v3 holds the PIN length and persisted wrong tries (5 free, then 30 s doubling to 1 h).
  Biometric unlock keeps the PIN as keystore secret `enclave-pin-unlock` (never with file keys);
  on Android its Keystore key is auth-bound (30 s after a strong biometric or the screen lock).
  Verified on emulator-5554 (Bob): set a 6-digit PIN, cold start → locked on the pad, wrong PIN,
  backspace, right PIN (~7 s Argon2id), Unlock with fingerprint (system prompt), Lock now →
  prompt by itself → fingerprint opens. A newly enrolled fingerprint does **not** invalidate the
  key (Android: only for keys without a validity window/screen-lock fallback); docs say so.
  Emulator-5554 now has screen lock PIN 1111 and fingerprints 1 and 2 enrolled; Bob's Enclave
  PIN is 246810. Phones re-check biometric availability every 10 ticks. Docs: 14-storage.md §5.
  Not done: macOS/iOS Keychain access control for the PIN secret (the vault gates it after
  LocalAuthentication), Windows Hello for *turning on* (no window handle in SetBiometric).
- **App Review page live:** https://review.enclave.aricummings.com (NPM proxy host 66, Let's
  Encrypt cert 95, forced HTTPS + HSTS; wildcard DNS already covered it). Password: Proton Pass
  Personal → "Enclave App Review page" (24 chars; never printed). On the stack: service `review`
  in `/root/enclave-stack/compose.override.yml`, image `enclave-server:review-1c33db3` built on
  AriPC and `docker load`ed (the updater doesn't touch it); once a release's image has
  enclave-review, drop the `image:` line. `COMPOSE_PROFILES=push,registrar,review`; page bound
  to 10.83.6.32:8099; `./review-password` (0600, 65532). Backup of .env/override:
  `/root/enclave-backups/pre-review-20261211T021935Z`. `compose up -d review` also recreated
  `server` and `onion` (brief restart). Live checks: wrong password 403, bad code refused, the
  bot reaches the server over the onion. Review notes to paste: `docs/app-review-notes.md`.
  AriPC's temporary root key on the LXC was removed after copying the password.

## 2026-12-10 (Claude Code, night): App Review bot, deps part 2, obfs4 CI log
- Pushed the speed/UX commits that were local only (0b0244d faster start + startup timings in
  the vault log, aafc203 cargo update part 1, 855b909 Gradle 429 retries, db90efa, 5286dc7)
  after a clean workspace clippy and vault/platform/media tests.
- **Local test trap:** `enclave-vault` `keystore::tests::profiles_move_into_the_platform_keystore`
  talks to the desktop's Secret Service. With AriPC's screen locked the keyring prompt can't be
  answered and the test hangs forever (one ran 80 min). Run with
  `-- --skip profiles_move_into_the_platform_keystore` unless Ari is at the desk.
- **App Review bot** `crates/enclave-review` (bf50164), docs/19-ops.md §6: a demo account
  ("App Review", primary) and Sam on the operator's server; a password page where a reviewer
  pastes the link code from "I already have Enclave" (Copy code); the bot links the device
  (`right_choice`), Sam answers (30/h per person, accepts anyone). ≤5 devices: oldest reviewer's
  removed on overflow, each after 14 days. Reaches the server over Tor at the list's onion
  (`--server ID`). In the server image (enclave-tord is now copied in too), compose profile
  `review` (off), page on 127.0.0.1:8099. Test `a_reviewer_links_and_sam_answers`.
  **Not deployed.** Needs from Ari: a public HTTPS name for the page (proxy), the password, then
  `REVIEW_SERVER_ID` + `./review-password` on the stack, `COMPOSE_PROFILES=…,review`, and the
  App Store / Play review notes (address, password, steps).
- **Deps part 2** on branch `deps/part2` (a0989b9): base64 0.23, png 0.18, pollster 1, rcgen
  0.14, resvg 0.49, rfd 0.18, toml 1.1, x11rb 0.14, libloading 0.9 (Linux clippy/tests/deny/vet
  green locally; merge once CI's Windows/macOS/Android jobs pass). Left of #39, each alone:
  crypto crates (dalek 5/3, sha2/sha3/hmac/pbkdf2/blake2, fips205, libcrux-*), redb 5 (profile DB
  format: needs a migration test), zbus 6/ashpd 0.14, jni 0.22, windows 0.101, arti bump
  (tor-rtcompat), wasmi 2 (build script vs deny.toml).
- **Live networks obfs4 step:** the failures are "No usable guards … 7/7 as unsuitable to
  purpose" = arti never gets the bridges' descriptors (`dir_info_missing`), though it
  bootstraps through them. 3/3 local runs connect. 4425b1c adds feature `arti-log`
  (`ENCLAVE_TOR_LOG`, CI only) and prints arti's guard/bridgedesc log when the step fails: read
  the next failing run's log to find the cause.

## 2026-12-10 (Claude Code, evening): site, closed test, push-onion, home Tor notices
- **Website** `site/` (fe4d971): landing, `/app`, `/download` (GitHub's latest release by
  platform), `/privacy` (= PRIVACY.md, a test keeps them in step), `/delete-account`; CI job
  `site`. **Ari's plan supersedes its shape** (aricummings.com `docs/unification.md`): it is
  ported by another builder into aricummings.com `apps/projects-web` as the `enclave` tenant
  (enclave.aricummings.com, shared design, accent #1AA3AE, signup form at `/test`). This repo
  owns the copy and page set; don't style, deploy or Dockerize `site/`; send copy changes via
  Jarvis, later edit `apps/projects-web/src/tenants/enclave/`; **remove `site/` once the port
  ships** (and the `site` CI job).
- **Closed test** `docs/closed-test.md`: closed track `alpha`, testers from the shared tester
  system (pasted into Play's email list), optional Google Group fallback. Not done (Ari's
  accounts): create the closed track in Play Console, promote 0.2.5, then
  `gh variable set PLAY_TRACK --body internal,alpha` (`ci/release/play.sh` now takes a list).
- **push-onion fixed** on Ari's stack: stale arti state in `push-onion-data` (one period's keys,
  no descriptor signing key); a fresh state published in 40 s. Kept only `ks_hs_id` (same
  address 7wap3…), reachable in 20 s, healthy. Backups `/root/enclave-backups/push-onion-*`.
  enclave-onion now logs each state change with arti's reason (6b21f7a).
- **Home Tor notices** (61e145c): Tor down with a bridge set → "Tor couldn't connect through
  your bridge" + the other built-in kind in one tap; failed with none → "Tor didn't start" +
  Use a bridge. This closes open item 3 in the UI. Also ported 7cac82b (meeting-code spinner,
  linking spinner), and 93a94e0 by hand onto main's loop (d48be62): a command over 0.7 s puts
  its own words on the bar (`enclave-vault/src/labels.rs`, exhaustive over `Cmd`: a new command
  needs a label), taps meanwhile listed as "Next: …" (`Out::Queued`, from
  `Commands::waiting_labels`), Linux leftovers holding the profile ended at window start
  (`enclave_platform::process::end_leftovers`). Only 3bf1a66 (profile in use / the Enclave PIN
  question for Ari) is left from PR #40.
- Live networks' "built-in obfs4 bridges" step fails on most runs today (6 of 8, before and
  after these changes): Tor bootstraps but no exit circuit. Flaky bridges or a real problem;
  not looked into yet. The CI queue was hours deep on 2026-12-10 evening.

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

### Emulator findings (2026-12-10) and what was fixed
- Taps were slow because the tick's `sync` holds the engine 9 s per round under Standard
  privacy (shaped stream, one request every few seconds) and 50–70 s at times; its one-way sends
  weren't let go for a command. Now every request on its way is let go during the round
  (`Line::door`); re-sent with the same replay id. Verified: a bridge tap is handled ~0.1 s after
  it lands, mid-sync.
- Changing bridges while Tor was still bootstrapping left "Another copy of Enclave is using Tor"
  for up to 5 min: netd waited for Tor before reading its input, so it never saw the vault stop
  it. netd now watches its input while it waits (`enclave_platform::process::hung_up`).
- "Offline" stayed on an idle account after it reconnected (cleared only by events); fixed.
- The vault logs slow commands (`Cmd::kind`), slow ticks with a per-part breakdown, and how long
  a network restart took: `adb logcat | grep enclave-vault:`.
- Open: when Tor fails *with* bridges set (Snowflake timing out), the state is "Tor didn't start"
  (5), not "blocked" (2), so the home screen's "Use a bridge" notice doesn't show (Settings does).

### Rig notes (laptop `nullsector`, 100.90.62.61)
- AriPC's key is in aric@laptop's authorized_keys (comment "AriPC (enclave emulator tests…)"):
  `ssh aric@100.90.62.61`. The laptop's login shell is zsh: put scripts in files, run with bash.
- Start emulators with `ANDROID_SDK_ROOT=$HOME/Android/Sdk` set (else it picks /opt and dies):
  `emulator -avd enclave-a -port 5556 -no-window -no-audio -no-boot-anim -no-snapshot-save`.
- Repo copy for builds is on the laptop's Drive 2 (`udisksctl mount -b /dev/nvme0n1p1`); pull
  there, then `~/enclave-emu-test/build-x86.sh` (~2–10 min incremental).
- Helper scripts in `~/enclave-emu-test`: `find.sh DEV REGEX STEPS up|down` (scroll the sheet to
  a node), `torwait.sh`, `midboot3.sh` (bridge switch mid-bootstrap, with the vault's log).
- Gotchas: the accessibility tree lists only what is on screen; a button at the sheet's bottom
  edge taps the backdrop and closes the sheet (scroll it to mid-sheet first); the window shows a
  bridge's check mark before the vault handles it, so time taps from the log, not the check.
- The laptop's network changes (phone tether, then a slow guest Wi-Fi where Tor takes ~4.5 min).
- Ari's Pixel 11 Pro XL (0.2.4, real account) was on the laptop's USB once; only install
  release-signed builds on it (a dev signature means uninstalling, which wipes it).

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
1. **Release 0.2.7**: tag `v0.2.7` at main once its CI is green (bb084d1 fixed the Phone code
   job: `setAudioRoute` deprecation under `javac -Werror`). Then merge `next` into main (see
   below), point relays B/C and the stack's onion/push-onion/review back at the release image.
2. **Branch `next`** (pushed, waiting for main's CI so it doesn't cancel the release run):
   compose relay/witness read the live server list; security code grid at large text; Gallery
   "All"; Settings jump buttons; check a backup on a phone; Escape closes a sheet and Add
   someone focuses its link field on desktop; and the rest of PR #40: the server opens requests
   sealed to tomorrow's key (midnight UTC failures), reopening never offers setup over an
   account (has_profile/open_failed, "Erase this device and start over" on a profile that
   won't open), per-processor APK check (`ci/android/apk-check.py`, passes on 0.2.6's APKs).
   After merging, close PR #40 (its passphrase rename is superseded by the Enclave PIN; the
   light theme stays out).
3. App Store review: paste `docs/app-review-notes.md` into App Store Connect and Play Console
   (Ari's accounts).
4. Dependencies: Dependabot #44 (cargo, 33 updates) is mostly semver-major crypto
   (curve25519-dalek 5, ed25519-dalek 3, sha2/hmac/blake2 0.11+, libcrux 0.0.13), zbus 6,
   windows 0.101, redb 5: fails everywhere; take it in parts, crypto last and with the
   formal/ctgrind jobs watching.
5. Not testable here: Windows Hello when turning biometrics on; macOS/iOS Keychain access
   control for the PIN secret; iOS speaker toggle on a device; push (FCM) delivery speed on a
   real phone (background delivery without push is ~2 min by design).
6. Older: Weblate translations for new strings; Tor-less mode.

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
