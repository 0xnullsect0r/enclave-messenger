import { test } from "node:test";
import assert from "node:assert/strict";
import { group, megabytes, type Asset } from "../src/lib/releases.ts";

// v0.2.5's asset names, as GitHub lists them.
const NAMES = [
  "enclave-0.2.5-aarch64-pc-windows-msvc.zip", "Enclave-0.2.5-aarch64-setup.exe", "enclave-0.2.5-aarch64-unknown-linux-gnu.tar.gz",
  "Enclave-0.2.5-aarch64.AppImage", "Enclave-0.2.5-aarch64.flatpak", "Enclave-0.2.5-aarch64.msi", "Enclave-0.2.5-aarch64.msix",
  "Enclave-0.2.5-android-arm64-v8a.apk", "Enclave-0.2.5-android-x86_64.apk", "Enclave-0.2.5-android.apk", "Enclave-0.2.5-ios.ipa",
  "Enclave-0.2.5-macos.app.zip", "Enclave-0.2.5-macos.dmg", "enclave-0.2.5-sbom.tar.gz", "Enclave-0.2.5-x86_64-setup.exe",
  "Enclave-0.2.5-x86_64.AppImage", "Enclave-0.2.5-x86_64.flatpak", "Enclave-0.2.5-x86_64.msi", "Enclave-0.2.5.aab",
  "enclave-messenger-0.2.5-1.aarch64.rpm", "enclave-messenger-0.2.5-1.x86_64.rpm", "enclave-messenger_0.2.5_amd64.deb",
  "enclave-messenger_0.2.5_arm64.deb", "SHA256SUMS",
];
const assets: Asset[] = NAMES.map((name) => ({ name, browser_download_url: `https://example.invalid/${name}`, size: 52_400_000 }));

test("every platform gets its files, in order", () => {
  const g = Object.fromEntries(group(assets).map((p) => [p.id, p.files.map((f) => f.name)]));
  assert.deepEqual(g.android, ["Enclave-0.2.5-android.apk", "Enclave-0.2.5-android-arm64-v8a.apk", "Enclave-0.2.5-android-x86_64.apk"]);
  assert.deepEqual(g.windows, ["Enclave-0.2.5-x86_64-setup.exe", "Enclave-0.2.5-x86_64.msi", "Enclave-0.2.5-aarch64-setup.exe"]);
  assert.deepEqual(g.macos, ["Enclave-0.2.5-macos.dmg"]);
  assert.equal(g.linux.length, 6);
});

test("the Play bundle, the iOS build and the checksums are never offered as downloads", () => {
  const all = group(assets).flatMap((p) => p.files.map((f) => f.name));
  for (const n of ["Enclave-0.2.5.aab", "Enclave-0.2.5-ios.ipa", "SHA256SUMS"]) assert.ok(!all.includes(n), n);
});

test("a release missing files leaves those out", () => {
  const g = group(assets.filter((a) => !a.name.endsWith(".dmg")));
  assert.deepEqual(g.find((p) => p.id === "macos")!.files, []);
});

test("sizes read in megabytes", () => {
  assert.equal(megabytes(52_400_000), "52 MB");
  assert.equal(megabytes(10), "1 MB");
});
