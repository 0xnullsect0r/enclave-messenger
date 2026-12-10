import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

// The privacy page is PRIVACY.md as a page: same date, same sections. Skipped where the site is
// built outside the Enclave repository.
const md = new URL("../../PRIVACY.md", import.meta.url);
const page = readFileSync(new URL("../src/app/privacy/page.tsx", import.meta.url), "utf8");

test("the privacy page matches PRIVACY.md", { skip: !existsSync(md) && "PRIVACY.md isn't next to the site" }, () => {
  const text = readFileSync(md, "utf8");
  const date = text.match(/^Last updated: (.+)$/m)![1];
  assert.ok(page.includes(`UPDATED = "${date}"`), `the page's date isn't ${date}`);
  for (const h of text.matchAll(/^## (.+)$/gm)) {
    const heading = h[1].replace(/'/g, "&apos;");
    assert.ok(page.includes(`${heading}</h2>`), `missing section: ${h[1]}`);
  }
});
