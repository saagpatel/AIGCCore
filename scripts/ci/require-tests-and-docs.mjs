import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const runGit = (...args) => execFileSync("git", args, { encoding: "utf8" });

const hasRef = (ref) => {
  try {
    execFileSync("git", ["rev-parse", "--verify", ref], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};

const defaultBaseRef = () => {
  try {
    return runGit("symbolic-ref", "refs/remotes/origin/HEAD").trim().replace("refs/remotes/", "");
  } catch {
    if (hasRef("origin/main")) return "origin/main";
    if (hasRef("origin/master")) return "origin/master";
    throw new Error("Unable to resolve base ref: neither origin/main nor origin/master exists.");
  }
};

const isProdCode = (file) =>
  /^(src|app|server|api)\//.test(file) && !/\.(test|spec)\.[cm]?[jt]sx?$/.test(file);
const isTest = (file) => /^tests\//.test(file) || /\.(test|spec)\.[cm]?[jt]sx?$/.test(file);
// Rust test source is a .rs file in a tests/ directory. Snapshots, images, JSON and other
// fixtures never count, and neither do TS tests: this repo's Rust is tested only from Rust.
// Benches, examples and fuzz targets neither need tests nor give credit. build.rs, generated
// .rs files and comment-only or formatting-only edits count as production changes.
const isRust = (file) => file.endsWith(".rs") && !/(^|\/)(benches|examples|fuzz)\//.test(file);
const isRustTestFile = (file) => isRust(file) && /(^|\/)tests\//.test(file);
const isRustProd = (file) => isRust(file) && !isRustTestFile(file);
const isDoc = (file) => /^docs\//.test(file) || /^openapi\//.test(file) || file === "README.md";
const isApiSurface = (file) =>
  /^(src|app|server|api)\/.*(route|controller|handler|webhook|api|command)/.test(file);
const isArchChange = (file) =>
  /^src\/(auth|db|infra|queue|events|architecture)\//.test(file) || /^infra\//.test(file);
const isAdr = (file) => /^docs\/adr\/\d{4}-.*\.md$/.test(file);

// True when a cfg predicate holds only under test: `test`, or `all(...)` with such a member.
// `any(...)`, `not(...)` and `feature = "..."` do not. A predicate with a comment in it gets no
// credit: its words could be the comment's.
function requiresTest(predicate) {
  if (/\/[/*]/.test(predicate)) return false;
  const t = predicate.match(/[A-Za-z_]\w*|"(?:\\.|[^"\\])*"|[(),=]/g) ?? [];
  let i = 0;
  const parse = () => {
    const name = t[i++];
    if (t[i] === "=") return ((i += 2), false);
    if (t[i] !== "(") return name === "test";
    i++;
    const args = [];
    while (i < t.length && t[i] !== ")") {
      args.push(parse());
      if (t[i] === ",") i++;
    }
    i++;
    return name === "all" && args.some(Boolean);
  };
  return parse();
}

// What a test marker must stand on to count: a module, function or impl block, after any other
// attributes and qualifiers. A marked field, match arm, statement or import gives no credit.
const testItem =
  /(?:\s|#\[[^\]]*\]|\/\/[^\n]*\n|pub(?:\([^)]*\))?\s|(?:async|const|unsafe)\s|extern\s+"[^"]*"\s)*(?:mod|fn|impl)\b/y;

function* rustTestRanges(source) {
  // Skip Rust comments and literals when looking for attributes and item delimiters.
  const tokens =
    /\/\*|\/\/[^\n]*|\b(?:br|cr|r)(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|[^\n])|[^'\\\n])'|#\[\s*(?:test|cfg\s*\(([^\]]*)\))\s*\]|[{}()[\];]/gs;
  const blockMarkers = /\/\*|\*\//g;
  let start;
  let depth = 0;
  let match;
  while ((match = tokens.exec(source))) {
    const [token] = match;
    if (token === "/*") {
      blockMarkers.lastIndex = tokens.lastIndex;
      let nesting = 1;
      let marker;
      while (nesting > 0 && (marker = blockMarkers.exec(source))) {
        nesting += marker[0] === "/*" ? 1 : -1;
      }
      tokens.lastIndex = nesting === 0 ? blockMarkers.lastIndex : source.length;
    } else if (token.startsWith("#[")) {
      // Group 2 is the cfg predicate; a plain #[test] has none.
      testItem.lastIndex = tokens.lastIndex;
      const marksTest = match[2] === undefined || requiresTest(match[2]);
      if (marksTest && testItem.test(source)) start ??= match.index;
    } else if (start !== undefined) {
      if ("{([".includes(token)) depth++;
      if ("})]".includes(token)) depth--;
      if (depth === 0 && (token === "}" || token === ";")) {
        yield [start, tokens.lastIndex];
        start = undefined;
      }
    }
  }
}

const patchBetween = (git, before, after) =>
  git(
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--unified=0",
    "--inter-hunk-context=0",
    before,
    after,
  );

// A blank line or a line that is only a comment tests nothing.
const saysNothing = (line) => /^\s*(\/\/.*)?$/.test(line);

// True when a line that says something was added or changed inside one of the test ranges. In a
// file under tests/ the whole file is such a range.
function hasTestUpdate(git, before, after, added, wholeFile) {
  const source = git("cat-file", "blob", after);
  const tests = wholeFile ? [[0, source.length]] : [...rustTestRanges(source)];
  const lines = source.split("\n");
  if (added) return tests.length > 0 && !lines.every(saysNothing);
  if (tests.length === 0) return false;

  const patch = patchBetween(git, before, after);
  const lineStarts = [0, ...Array.from(source.matchAll(/\n/g), ({ index }) => index + 1)];
  const hunks = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/gm;
  for (const [, line, count = "1"] of patch.matchAll(hunks)) {
    // A zero-length HEAD range only removes lines.
    if (count === "0") continue;
    for (let at = Number(line) - 1; at < Number(line) - 1 + Number(count); at++) {
      const start = lineStarts[at];
      const end = lineStarts[at + 1] ?? source.length;
      if (saysNothing(lines[at])) continue;
      if (tests.some(([testStart, testEnd]) => start < testEnd && end > testStart)) return true;
    }
  }
  return false;
}

// True when the edit does no more than take out lines that name a module, as in `mod old;` or
// `pub use old::Thing;`. Any other removed line may be a check that somebody relies on.
function onlyDropsModuleLines(git, before, after) {
  const patch = patchBetween(git, before, after);
  const changed = patch
    .slice(patch.search(/^@@ /m))
    .split("\n")
    .filter((line) => /^[-+]/.test(line));
  const names = /^\s*(pub(\([^)]*\))?\s+)?(mod\s+\w+|use\s[^;]*);\s*$/;
  return (
    changed.length > 0 &&
    changed.every(
      (line) => line[0] === "-" && (saysNothing(line.slice(1)) || names.test(line.slice(1))),
    )
  );
}

function rustChangesNeedTests(git, range) {
  // Raw records include both blob IDs and, for a rename or copy, both paths. Looking for copies
  // of unchanged files too keeps a duplicated test from passing as a new one.
  const find = ["--find-renames", "--find-copies-harder"];
  const records = git("diff", "--raw", "--no-abbrev", "-z", ...find, range).split("\0");
  let rustChanged = false;
  let testsChanged = false;
  // A module that goes together with its tests leaves nothing to test.
  let modulesGone = false;
  let testsGone = false;
  let onlyRemoved = true;
  for (let i = 0; i < records.length - 1; ) {
    const [, , before, after, status] = records[i++].split(" ");
    const from = records[i++];
    const file = /^[RC]/.test(status) ? records[i++] : from;
    // Either side of a move can be production, while a copy leaves its source as it was. Only the
    // destination can give test credit.
    const isProd = isRustProd(file) || (status.startsWith("R") && isRustProd(from));
    rustChanged ||= isProd;
    if (status === "D") {
      modulesGone ||= isProd;
      testsGone ||=
        isRustTestFile(file) ||
        (isProd && !rustTestRanges(git("cat-file", "blob", before)).next().done);
    } else if (isProd) {
      onlyRemoved &&= status === "M" && onlyDropsModuleLines(git, before, after);
    }
    if (testsChanged || !/^[AMRC]/.test(status) || before === after) continue;
    testsChanged =
      isRust(file) && hasTestUpdate(git, before, after, status === "A", isRustTestFile(file));
  }
  return rustChanged && !testsChanged && !(modulesGone && testsGone && onlyRemoved);
}

export function policyFailures(baseRef, git = runGit) {
  const range = `${baseRef}...HEAD`;
  // Keep the existing path-only policy for JS/TS, docs, and ADRs.
  const diff = git("diff", "--name-only", range)
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

  const failures = [];
  const missingJsTests = diff.some(isProdCode) && !diff.some(isTest);
  const missingRustTests = rustChangesNeedTests(git, range);
  if (missingJsTests || missingRustTests)
    failures.push("Policy failure: production code changed without test updates.");
  if (diff.some(isApiSurface) && !diff.some(isDoc))
    failures.push("Policy failure: API/command changes without docs/OpenAPI updates.");
  if (diff.some(isArchChange) && !diff.some(isAdr))
    failures.push("Policy failure: architecture-impacting change without ADR.");
  return failures;
}

// After a push to main, origin/main is the pushed commit itself, and comparing the two compares
// nothing. The commit that was there before the push is in the event.
export function baseRefFor(env, exists = hasRef) {
  if (env.GITHUB_BASE_REF) return `origin/${env.GITHUB_BASE_REF}`;
  if (env.GITHUB_EVENT_NAME !== "push") return defaultBaseRef();
  const { before } = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
  return exists(`${before}^{commit}`) ? before : "HEAD^";
}

if (import.meta.main) {
  const baseRef = baseRefFor(process.env);
  const failures = policyFailures(baseRef);
  for (const failure of failures) console.error(failure);
  if (failures.length > 0) process.exit(1);
  if (runGit("diff", "--name-only", `${baseRef}...HEAD`).trim() === "")
    console.log(`Nothing differs from ${baseRef}, so there was nothing to check.`);
  else console.log(`Policy checks passed against ${baseRef}.`);
}
