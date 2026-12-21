import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import test from "node:test";
import * as website from "../website/core/engine.mjs";
import * as extension from "../extension/core/engine.mjs";

test("both packages ship the same engine and reference bytes", async () => {
  for (const name of ["engine.mjs", "parsing.mjs", "findings.mjs", "dist/references.mjs"]) {
    const [a, b] = await Promise.all(["website", "extension"].map(target =>
      readFile(new URL("../" + target + "/core/" + name, import.meta.url))));
    assert(a.equals(b), name);
  }
});
test("offline outputs distinguish warnings, uncertainty and validation", () => {
  const cases = [
    ["https://example.org/", "inconclusive", true, false, "example.org"],
    ["https://google.com.example.org/login", "suspicious", true, true, "example.org"],
    ["https://a\u115f.example.org/", "inconclusive", false, false, null],
    ["https://example.org:0/", null, false, false, null],
  ];
  for (const [raw, verdict, complete, warning, domain] of cases) {
    const a = website.assess(raw);
    assert.deepEqual(a, extension.assess(raw));
    assert.deepEqual([a.verdict, a.analysis_complete, a.warning, a.destination.registrable_domain],
      [verdict, complete, warning, domain]);
  }
});
test("manual-only extension and no static assessment submission", async () => {
  const manifest = JSON.parse(await readFile(new URL("../extension/manifest.json", import.meta.url)));
  assert.deepEqual(manifest.permissions, ["contextMenus", "activeTab", "scripting"]);
  for (const key of ["host_permissions", "optional_host_permissions", "content_scripts", "externally_connectable"])
    assert(!Object.hasOwn(manifest, key));
  const page = await readFile(new URL("../website/index.html", import.meta.url), "utf8");
  assert.match(page, /connect-src 'none'.*form-action 'none'/);
  assert.doesNotMatch(page, /(?:src|href)="\//);
});
