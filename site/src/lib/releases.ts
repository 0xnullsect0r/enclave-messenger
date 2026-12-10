// The download page's data: GitHub's latest release, sorted into platforms. `group` is pure
// (tests/releases.test.ts); `latest` fetches on the server and keeps the answer for ten minutes.

export type Asset = { name: string; browser_download_url: string; size: number };
export type Release = { tag_name: string; html_url: string; published_at: string; assets: Asset[] };
export type Download = { label: string; note?: string; url: string; size: number; name: string };
export type Platform = { id: string; name: string; needs: string; files: Download[] };

const REPO = "0xnullsect0r/enclave-messenger";

type Rule = { re: RegExp; label: string; note?: string };
const RULES: { id: string; name: string; needs: string; rules: Rule[] }[] = [
  {
    id: "android",
    name: "Android",
    needs: "Android 9 or later",
    rules: [
      { re: /^Enclave-[\d.]+-android\.apk$/, label: "APK", note: "for any phone" },
      { re: /^Enclave-[\d.]+-android-arm64-v8a\.apk$/, label: "APK, arm64", note: "smaller; most phones" },
      { re: /^Enclave-[\d.]+-android-x86_64\.apk$/, label: "APK, x86_64", note: "emulators and Chromebooks" },
    ],
  },
  {
    id: "windows",
    name: "Windows",
    needs: "Windows 10 or later. The installers aren't signed yet: choose “More info”, then “Run anyway”",
    rules: [
      { re: /^Enclave-[\d.]+-x86_64-setup\.exe$/, label: "Installer", note: "for you, no administrator needed" },
      { re: /^Enclave-[\d.]+-x86_64\.msi$/, label: "MSI", note: "for every user of the PC" },
      { re: /^Enclave-[\d.]+-aarch64-setup\.exe$/, label: "Installer, ARM", note: "Windows on ARM" },
    ],
  },
  {
    id: "macos",
    name: "macOS",
    needs: "macOS 12 or later, Apple silicon and Intel. Signed and notarized",
    rules: [{ re: /^Enclave-[\d.]+-macos\.dmg$/, label: "Disk image" }],
  },
  {
    id: "linux",
    name: "Linux",
    needs: "glibc 2.34 or newer (Debian 12, Ubuntu 22.04, Fedora 35 and later). Also on the AUR: enclave-messenger-bin",
    rules: [
      { re: /^enclave-messenger_[\d.]+_amd64\.deb$/, label: ".deb", note: "Debian, Ubuntu" },
      { re: /^enclave-messenger-[\d.]+-1\.x86_64\.rpm$/, label: ".rpm", note: "Fedora, RHEL, openSUSE" },
      { re: /^Enclave-[\d.]+-x86_64\.flatpak$/, label: "Flatpak" },
      { re: /^Enclave-[\d.]+-x86_64\.AppImage$/, label: "AppImage" },
      { re: /^enclave-messenger_[\d.]+_arm64\.deb$/, label: ".deb, ARM" },
      { re: /^enclave-messenger-[\d.]+-1\.aarch64\.rpm$/, label: ".rpm, ARM" },
    ],
  },
];

/** The release's files, by platform, in the order above. Files no rule names are left out. */
export function group(assets: Asset[]): Platform[] {
  return RULES.map((p) => ({
    id: p.id,
    name: p.name,
    needs: p.needs,
    files: p.rules.flatMap((r) => {
      const a = assets.find((x) => r.re.test(x.name));
      return a ? [{ label: r.label, note: r.note, url: a.browser_download_url, size: a.size, name: a.name }] : [];
    }),
  }));
}

export function megabytes(bytes: number): string {
  return `${Math.max(1, Math.round(bytes / 1_000_000))} MB`;
}

// Kept in memory, not in Next's fetch cache: the container's filesystem is read-only.
const TTL_MS = 10 * 60 * 1000;
let cached: { at: number; release: Release } | null = null;

/** The latest release, or null when GitHub can't be reached (the page then links to it). */
export async function latest(): Promise<Release | null> {
  if (cached && Date.now() - cached.at < TTL_MS) return cached.release;
  try {
    const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
      headers: { accept: "application/vnd.github+json", "user-agent": "enclave-web" },
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return cached?.release ?? null;
    cached = { at: Date.now(), release: (await res.json()) as Release };
    return cached.release;
  } catch {
    return cached?.release ?? null;
  }
}
