# Closed test on Google Play

Modelled on Lapboard's (its `docs/spec/play.md`, `/app` page and install banner), so both apps
run their tests the same way. Package `com.aricummings.enclave`; listing texts and App content
answers are in `packaging/play/README.md`.

## Why

A personal Google Play developer account needs a **closed test with at least 12 testers opted in
for 14 days in a row** before it can apply for production. The internal track (where CI has sent
every bundle since 0.1.x) doesn't count. Plan: internal (Ari) → closed "Alpha" (≥ 12 testers,
14 days) → apply for production.

## How a tester gets in (the `/app` page)

1. Join the Google Group **enclave-testers** (`https://groups.google.com/g/enclave-testers`) with
   the Google account on their phone. The group is only the tester list: nobody posts in it.
2. Opt in at `https://play.google.com/apps/testing/com.aricummings.enclave` ("Become a tester").
   Google can take a few minutes after the group join.
3. Install from the listing, `https://play.google.com/store/apps/details?id=com.aricummings.enclave`.
   Updates come through Play from then on.

The APK on the downloads page stays as the no-Play route. The site's `/app`, `/download` and the
dismissible "Get the Android app" banner on the landing page (hidden on iPhones, closed for good
with `localStorage["enclave.installBanner.dismissed"]`) are in `site/`; the three URLs are in
`site/src/lib/site.ts`.

## One-time setup (Ari's accounts; not scriptable)

1. **Google Group**: groups.google.com → Create group, name `enclave-testers`, email
   `enclave-testers@googlegroups.com`. Who can search: anyone on the web; who can join: **anyone
   can join**; who can view conversations / post: group managers only (nobody needs to talk in
   it). Same settings as `lapboard-testers`.
2. **Play Console → Enclave → Test and release → Testing → Closed testing**: use the default
   track "Closed testing - Alpha" (API name `alpha`).
   - Countries/regions: all.
   - Testers: Google Groups → `enclave-testers@googlegroups.com`. Feedback channel: the GitHub
     issues URL.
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
5. Recruit 12+ testers (the `/app` link), and keep count in Play Console → Closed testing →
   Testers. After 14 days with ≥ 12 opted in: Publishing overview → Apply for production.

## Versions

`versionCode` = X·1 000 000 + Y·10 000 + Z·100 + 99 for a release (`rc.N` gives N), from
`cargo xtask version --android-code` (0.2.5 → 20599), so a release candidate never uses up the
release's code. Play refuses a code it has seen, so a re-run of a tag's `play` job ends with
"already has this version code" as a warning, not an error. To ship a fix, tag the next patch.
