// Everything the site links to or states about Enclave, in one place. Claims here come from the
// repository (README.md, PRIVACY.md, packaging/play/README.md); keep them true when those change.

export const site = {
  name: "Enclave",
  url: "https://enclave.aricummings.com",
  maker: "Ari Cummings",
  makerUrl: "https://aricummings.com",
  description:
    "Enclave is a free, open-source messenger that hides who you talk to, not only what you say: post-quantum encryption, Tor, no phone number and no email.",
  repo: "https://github.com/0xnullsect0r/enclave-messenger",
  releases: "https://github.com/0xnullsect0r/enclave-messenger/releases/latest",
  issues: "https://github.com/0xnullsect0r/enclave-messenger/issues",
  security: "https://github.com/0xnullsect0r/enclave-messenger/blob/main/SECURITY.md",
  operators: "https://github.com/0xnullsect0r/enclave-messenger#run-a-server",
  packageName: "com.aricummings.enclave",
};

/**
 * Google Play's closed test (see /app and docs/closed-test.md). Anyone can join: the testers
 * group is the track's tester list, so joining it is what lets Play offer the app.
 */
export const play = {
  testersGroup: "https://groups.google.com/g/enclave-testers",
  optIn: `https://play.google.com/apps/testing/${site.packageName}`,
  listing: `https://play.google.com/store/apps/details?id=${site.packageName}`,
};

/** TestFlight's public link once there is one; until then invitations are by request. */
export const testflight: string | null = null;
