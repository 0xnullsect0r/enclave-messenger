# Closed test on Google Play

Modelled on Lapboard's (its `docs/spec/play.md`, `/app` page and install banner), so both apps
run their tests the same way. Package `com.aricummings.enclave`; listing texts and App content
answers are in `packaging/play/README.md`.

## Why

A personal Google Play developer account needs a **closed test with at least 12 testers opted in
for 14 days in a row** before it can apply for production. The internal track (where CI has sent
every bundle since 0.1.x) doesn't count. Plan: internal (Ari) → closed "Alpha" (≥ 12 testers,
14 days) → apply for production.

## How a tester gets in

Testers sign up through the **shared tester system** on aricummings.com (its
`docs/unification.md`, "Closed-test tester system"; the same one Lapboard uses), not a
mechanism of Enclave's own:

1. The form at `https://enclave.aricummings.com/test`: email, name, platform (Android, iOS),
   and the Google account (Android) or Apple ID (iOS). Double opt-in by email.
2. Ari approves in admin.aricummings.com → Testers (project `enclave`); the invite mail carries
   the per-platform steps: Android, the Play opt-in link
   `https://play.google.com/apps/testing/com.aricummings.enclave` and then the listing; iOS,
   TestFlight; or a signed 24 h link to the APK.
3. The approved Google accounts go into Play Console's closed-test **email list** (admin:
   "Copy emails / Export CSV"; Play's API can't manage the list, so this stays a paste), then
   "Mark invited".

The `/app` page puts the form first. The Google Group `enclave-testers` (anyone can join; it
*is* a tester list Play accepts) stays as a fallback, as on Lapboard's `/app`, if Ari wants
one; create it only if so. The APK on the downloads page stays as the no-Play route.

The site was first built in this repository (`site/`) and is being ported into aricummings.com's
`apps/projects-web` as the `enclave` tenant (shared design, accent `#1AA3AE`). Enclave's copy is
owned here; after the port, changes go to `apps/projects-web/src/tenants/enclave/` and `site/`
is removed from this repository.

## One-time setup (Ari's accounts; not scriptable)

1. *(Optional fallback)* **Google Group** `enclave-testers`: anyone can join; viewing and
   posting managers only. Same settings as `lapboard-testers`.
2. **Play Console → Enclave → Test and release → Testing → Closed testing**: use the default
   track "Closed testing - Alpha" (API name `alpha`).
   - Countries/regions: all.
   - Testers: an email list, "Enclave testers", filled from the tester system's export (plus
     the Google Group if there is one). Feedback channel: the GitHub issues URL.
   - Create a release from the library: promote 0.2.5 (version code 20599) from Internal
     testing. Send for review.
3. **App content**, now that there is a website (once it is live on its origin):
   - Privacy policy: `https://enclave.aricummings.com/privacy`
   - Data safety → Delete account URL: `https://enclave.aricummings.com/delete-account`; the
     "delete some data" question can stay **No** (or point at `…/delete-account#data`).
   - Store listing → Website: `https://enclave.aricummings.com`.
4. **CI**: `gh variable set PLAY_TRACK --body internal,alpha` (repository variable; the
   `release-android` environment's `PLAY_SERVICE_ACCOUNT_JSON` already uploads). From the next
   tag every bundle goes to both tracks in one edit (`ci/release/play.sh`). Don't set it before
   the closed track exists, or the release's `play` job fails at the track update.
5. Recruit 12+ testers (the `/test` link); the tester system counts the 12 × 14 days, and Play
   Console → Closed testing → Testers confirms it. After 14 days with ≥ 12 opted in: Publishing overview → Apply for production.

## Versions

`versionCode` = X·1 000 000 + Y·10 000 + Z·100 + 99 for a release (`rc.N` gives N), from
`cargo xtask version --android-code` (0.2.5 → 20599), so a release candidate never uses up the
release's code. Play refuses a code it has seen, so a re-run of a tag's `play` job ends with
"already has this version code" as a warning, not an error. To ship a fix, tag the next patch.
