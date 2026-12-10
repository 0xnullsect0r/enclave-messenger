import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { play, site } from "../src/lib/site.ts";

test("the closed test's three links point at Enclave's package", () => {
  assert.equal(site.packageName, "com.aricummings.enclave");
  assert.ok(play.optIn.endsWith("/apps/testing/com.aricummings.enclave"));
  assert.ok(play.listing.endsWith("details?id=com.aricummings.enclave"));
  assert.match(play.testersGroup, /^https:\/\/groups\.google\.com\/g\/[a-z0-9-]+$/);
});

test("the /app page walks through group, opt-in and listing in that order", () => {
  const src = readFileSync(new URL("../src/app/app/page.tsx", import.meta.url), "utf8");
  const order = ["play.testersGroup", "play.optIn", "play.listing"].map((k) => src.indexOf(k));
  assert.ok(order.every((i) => i > 0) && order[0] < order[1] && order[1] < order[2]);
});

test("the site never uses Saffron for anything but focus", () => {
  // design: Saffron means "confirmed by you"; on the site it is only the focus ring.
  for (const f of ["components/Landing.tsx", "app/app/page.tsx", "app/download/page.tsx", "components/PublicFrame.tsx"]) {
    const src = readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8");
    assert.ok(!/\b(bg|text|border|ring)-seal\b/.test(src), f);
  }
});
