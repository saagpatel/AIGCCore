import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { checkResults, checkUnitResults, selectTests } from "./test-affected";

import {
  FAST_COMMANDS,
  FULL_COMMAND,
  parseVerifyCommands,
  repositoryRoot,
  resolveReleaseApp,
} from "./local-build.mjs";
import { parseAvailableKibibytes } from "./local-doctor.mjs";
import { manifestIdentitySha256, ROLLBACK_SEQUENCE } from "./local-rollback.mjs";

test("fast command plan keeps UI coverage without duplicated lint", () => {
  assert.deepEqual(FAST_COMMANDS, [
    [process.execPath, `${repositoryRoot}/node_modules/eslint/bin/eslint.js`, "."],
    [
      process.execPath,
      `${repositoryRoot}/node_modules/stylelint/bin/stylelint.mjs`,
      "src/**/*.{css,scss}",
      "--allow-empty-input",
    ],
    [process.execPath, `${repositoryRoot}/node_modules/typescript/bin/tsc`, "--noEmit"],
    [
      process.execPath,
      `${repositoryRoot}/node_modules/vitest/vitest.mjs`,
      "run",
      "--config",
      "vitest.config.ts",
    ],
    [
      process.execPath,
      "--test",
      "scripts/local-build.test.mjs",
      "scripts/build-desktop.test.mjs",
      "scripts/tauri-window-config.test.mjs",
    ],
  ]);
});

test("full command delegates to the canonical portable verifier", () => {
  assert.deepEqual(FULL_COMMAND, [`${repositoryRoot}/.codex/scripts/run_verify_commands.sh`]);
});

test("release artifact resolver selects exactly one app from the current target", (context) => {
  const target = mkdtempSync(resolve(tmpdir(), "aigccore-release-target-"));
  context.after(() => rmSync(target, { recursive: true, force: true }));
  const bundleRoot = resolve(target, "release/bundle/macos");
  mkdirSync(resolve(bundleRoot, "AIGC Core.app"), { recursive: true });
  const unrelatedPreview = resolve(target, "stale-preview.app");
  mkdirSync(unrelatedPreview);
  const previousPreview = process.env.AIGCCORE_PREVIEW_APP;
  process.env.AIGCCORE_PREVIEW_APP = unrelatedPreview;
  context.after(() => {
    if (previousPreview === undefined) delete process.env.AIGCCORE_PREVIEW_APP;
    else process.env.AIGCCORE_PREVIEW_APP = previousPreview;
  });
  assert.equal(resolveReleaseApp(target), resolve(bundleRoot, "AIGC Core.app"));
});

test("release artifact resolver rejects a missing app", (context) => {
  const target = mkdtempSync(resolve(tmpdir(), "aigccore-release-target-"));
  context.after(() => rmSync(target, { recursive: true, force: true }));
  assert.equal(resolveReleaseApp(target), undefined);
});

test("release artifact resolver rejects ambiguous apps", (context) => {
  const target = mkdtempSync(resolve(tmpdir(), "aigccore-release-target-"));
  context.after(() => rmSync(target, { recursive: true, force: true }));
  const bundleRoot = resolve(target, "release/bundle/macos");
  mkdirSync(resolve(bundleRoot, "One.app"), { recursive: true });
  mkdirSync(resolve(bundleRoot, "Two.app"), { recursive: true });
  assert.equal(resolveReleaseApp(target), undefined);
});

test("verify command parser keeps ordered executable commands", () => {
  assert.deepEqual(parseVerifyCommands("# source\n\npnpm lint\r\ncargo test --workspace\n"), [
    "pnpm lint",
    "cargo test --workspace",
  ]);
});

test("disk parser reads the available-kibibyte column", () => {
  assert.equal(
    parseAvailableKibibytes(
      "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/test 100 40 60 40% /\n",
    ),
    60,
  );
});

test("rollback sequence returns to the prior generation", () => {
  assert.deepEqual(ROLLBACK_SEQUENCE, ["prior", "current", "prior"]);
});

test("rollback identity ignores activation pointer basename", () => {
  const manifest = { app_name: "active-01.app", entries_sha256: "abc", revision: "prior" };
  assert.equal(
    manifestIdentitySha256(manifest),
    manifestIdentitySha256({ ...manifest, app_name: "active-03.app" }),
  );
});

test("rollback identity changes when artifact content changes", () => {
  const manifest = { app_name: "active-01.app", entries_sha256: "abc", revision: "prior" };
  assert.notEqual(
    manifestIdentitySha256(manifest),
    manifestIdentitySha256({ ...manifest, entries_sha256: "def" }),
  );
});

test("rollback identity changes when source revision changes", () => {
  const manifest = { app_name: "active-01.app", entries_sha256: "abc", revision: "prior" };
  assert.notEqual(
    manifestIdentitySha256(manifest),
    manifestIdentitySha256({ ...manifest, revision: "current" }),
  );
});

test("affected paths union shared specs across static and dynamic imports", () => {
  assert.deepEqual(
    selectTests([
      "src/ui/authorityIntegrityContract.ts",
      "src/ui/authorityIntegrity.ts",
      "src/ui/packs/EvidenceAuthorityNotice.tsx",
      "src/main.tsx",
    ]),
    [
      "src/ui/authorityIntegrity.spec.ts",
      "tests/unit/security/authorityIntegrityFuzzing.spec.ts",
      "src/ui/App.spec.tsx",
      "src/main.spec.tsx",
    ],
  );
});

test("affected paths include on-disk inputs and deduplicate explicit targets", () => {
  assert.deepEqual(
    selectTests([
      "scripts/ci/require-tests-and-docs.mjs",
      "scripts/ci/playwright-install.test.mjs",
      "tests/unit/evidenceOsRunInputSchema.spec.ts",
      ".lighthouserc.json",
      "scripts/lighthouse/ready-pattern.test.mjs",
      "core/tests/vault_storage.rs",
    ]),
    [
      "scripts/ci/require-tests-and-docs.test.mjs",
      "scripts/ci/playwright-install.test.mjs",
      "tests/unit/evidenceOsRunInputSchema.spec.ts",
      "scripts/lighthouse/ready-pattern.test.mjs",
      "scripts/lighthouse/upload-policy.test.mjs",
      "core/tests/vault_storage.rs",
    ],
  );
});

test("affected selection rejects empty, missing and partially unmapped changes", () => {
  assert.throws(() => selectTests([]), /at least one/);
  assert.throws(() => selectTests(["src/ui/packs/types.ts"]), /ui:typecheck/);
  assert.throws(() => selectTests(["core/tests/missing_example.rs"]), /Missing/);
  for (const path of ["../src/main.tsx", "--help", "core/src/lib.rs", "package.json"]) {
    assert.throws(() => selectTests(["src/main.tsx", path]), /Unsupported/);
  }
});

test("affected results reject empty files, skips and focused runs even on exit zero", () => {
  const passed = "ok 1 - runs\n";
  for (const line of [
    "ok 2 - omitted # SKIP",
    "ok 2 - unfinished # TODO",
    "# 'only' and 'runOnly' require the --test-only command-line option.",
    "ok 1 - scripts/local-build.test.mjs",
    "not ok 2 - unfinished # TODO\n# pass 1\n# todo 1",
    "# todo 1",
    "# skipped 1",
    "# pass 0",
    "  1..0",
  ]) {
    assert.throws(
      () => checkResults(passed + line, false, "scripts/local-build.test.mjs"),
      /nonempty/,
    );
  }
  const rust = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;";
  checkResults(rust, true);
  assert.throws(() => checkResults(rust.replace("0 ignored", "1 ignored"), true), /complete/);
});

test("each selected spec must report its own passing cases", () => {
  const paths = ["src/main.spec.tsx", "src/ui/App.spec.tsx"];
  const spec = (path, states = ["passed"]) => ({
    moduleId: resolve(repositoryRoot, path),
    state: () => "passed",
    children: { allTests: () => states.map((state) => ({ result: () => ({ state }) })) },
  });
  const verify = (...testModules) => checkUnitResults(paths, { testModules, unhandledErrors: [] });
  verify(spec(paths[1]), spec(paths[0]));
  assert.throws(() => verify(spec(paths[0])), /Missing spec/);
  for (const bad of [spec(paths[0]), spec(paths[1], []), spec(paths[1], ["passed", "skipped"])]) {
    assert.throws(() => verify(spec(paths[0]), bad), /incomplete spec/);
  }
});

const supportsForbid = process.allowedNodeEnvironmentFlags.has("--test-forbid-only");
const focusOption = supportsForbid ? "--test-forbid-only" : "";

test("focused checks refuse inherited filters before running window validation", () => {
  for (const filter of ["--test-name-pattern=usable", String.raw`"--te\st-name-pattern=usable"`]) {
    const env = {
      ...process.env,
      NODE_OPTIONS: [focusOption, filter].filter(Boolean).join(" "),
    };
    delete env.NODE_TEST_CONTEXT;
    const result = spawnSync(
      process.execPath,
      ["scripts/test-affected", "scripts/tauri-window-config.test.mjs"],
      {
        cwd: repositoryRoot,
        env,
        encoding: "utf8",
      },
    );
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /Remove test flags from NODE_OPTIONS/);
    assert.equal(result.stdout, "");
  }
});

test("focused checks reject nested and late focus with or without inherited protection", (context) => {
  const dir = mkdtempSync(resolve(tmpdir(), "affected-focus-"));
  context.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(resolve(dir, "scripts"));
  copyFileSync(
    resolve(repositoryRoot, "scripts/test-affected"),
    resolve(dir, "scripts/test-affected"),
  );
  const file = "scripts/tauri-window-config.test.mjs";
  for (const fixture of [
    `import { describe, it } from "node:test";
describe("suite", () => { it.only("focused", () => {}); it("other", () => {}); });`,
    `import test from "node:test";
test("parent", async (t) => { await t.test("last", () => {}); t.runOnly(true); });`,
  ]) {
    writeFileSync(resolve(dir, file), fixture);
    for (const options of new Set(["", focusOption])) {
      const env = { ...process.env, NODE_OPTIONS: options };
      delete env.NODE_TEST_CONTEXT;
      const result = spawnSync(process.execPath, ["scripts/test-affected", file], {
        cwd: dir,
        env,
        encoding: "utf8",
      });
      if (supportsForbid) {
        assert.equal(result.status, 1, result.stderr);
        assert.match(result.stdout, /forbidOnly|forbid-only/);
      } else {
        assert.equal(result.status, 2, result.stderr);
        assert.equal(result.stdout, "");
        assert.match(result.stderr, /Use Node 26 with --test-forbid-only/);
      }
    }
  }
});

test("a passing file record is not evidence of registered Node tests", () => {
  const selected = "scripts/ci/require-tests-and-docs.test.mjs";
  const tap = (name) => `TAP version 13\nok 1 - ${name}\n1..1\n# tests 1\n# pass 1\n# fail 0\n`;
  for (const name of [selected, selected.replaceAll("/", "\\\\"), selected.replaceAll("/", "\\")]) {
    assert.throws(() => checkResults(tap(name), false, selected), /nonempty/);
  }
  checkResults(tap("accepts a change with tests"), false, selected);
});

test("a new browser install in a build script selects the repository policy", async (context) => {
  const dir = mkdtempSync(resolve(tmpdir(), "affected-policy-"));
  context.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(resolve(dir, "scripts/ci"), { recursive: true });
  const selector = resolve(dir, "scripts/selector.mjs");
  copyFileSync(resolve(repositoryRoot, "scripts/test-affected"), selector);
  const { selectTests: choose } = await import(pathToFileURL(selector).href);
  const build = "scripts/local-build.mjs";
  const local = "scripts/local-build.test.mjs";
  const policy = "scripts/ci/playwright-install.test.mjs";
  for (const file of [build, local, policy]) writeFileSync(resolve(dir, file), "");
  assert.deepEqual(choose([build]), [local]);
  writeFileSync(resolve(dir, build), ["playwright", "install", "chromium"].join(" "));
  assert.deepEqual(choose([build]), [local, policy]);
});
