import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const root = resolve(import.meta.dirname, "../..");
const publicTarget = ["temporary", "public", "storage"].join("-");

function repoFiles(...globs) {
  return execFileSync("git", ["ls-files", "-coz", "--exclude-standard", "--", ...globs], {
    cwd: root,
    encoding: "utf8",
  })
    .split("\0")
    .filter(Boolean);
}

const configs = repoFiles(":(glob,icase)**/.lighthouserc*", ":(glob,icase)**/lighthouserc*");
assert.ok(configs.length, "expected at least one Lighthouse CI config");

for (const file of configs) {
  test(`${file} keeps Lighthouse reports local`, async () => {
    const path = resolve(root, file);
    const config = /\.[cm]?js$/i.test(file)
      ? (await import(pathToFileURL(path).href)).default
      : JSON.parse(readFileSync(path, "utf8"));
    if (config.ci.upload === undefined) return;
    assert.equal(config.ci.upload.target, "filesystem");
    assert.equal(config.ci.upload.outputDir, ".lighthouseci");
  });
}

test("package scripts and workflows leave public upload opt-in", () => {
  for (const file of repoFiles(":(glob)**/package.json")) {
    const { scripts = {} } = JSON.parse(readFileSync(resolve(root, file), "utf8"));
    for (const [name, command] of Object.entries(scripts)) {
      assert.ok(!command.includes(publicTarget), `${file} script ${name} sets a public target`);
    }
  }
  for (const file of repoFiles(".github/workflows/*.yml", ".github/workflows/*.yaml")) {
    const workflow = readFileSync(resolve(root, file), "utf8");
    assert.ok(!workflow.includes(publicTarget), `${file} sets a public target`);
  }
});
