// `playwright install` deletes every browser in the shared cache that no installed
// Playwright claims, including browsers other projects still use. Outside throwaway
// CI machines, each install command must turn that cleanup off on the same line.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";

const root = resolve(import.meta.dirname, "../..");
const install = /\bplaywright(?:@\S+)?\s+install(?![\w-])/;
const guarded = /\bPLAYWRIGHT_SKIP_BROWSER_GC=1\s[^;&|`]*\bplaywright(?:@\S+)?\s+install(?![\w-])/;

test("Playwright browser installs keep other projects' browsers", () => {
  const skipped = [":!.github/workflows", ":!scripts/ci/playwright-install.test.mjs"];
  const files = execFileSync(
    "git",
    ["grep", "-lIz", "--untracked", "playwright", "--", ...skipped],
    { cwd: root, encoding: "utf8" },
  )
    .split("\0")
    .filter(Boolean);
  const installs = files.flatMap((file) =>
    readFileSync(resolve(root, file), "utf8")
      .split("\n")
      .filter((line) => install.test(line))
      .map((line) => `${file}: ${line.trim()}`),
  );

  assert.ok(
    installs.some((line) => line.startsWith("Makefile:")),
    "expected make setup to install a browser",
  );
  assert.deepEqual(
    installs.filter((line) => !guarded.test(line)),
    [],
  );
});
