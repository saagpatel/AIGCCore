import { execFileSync } from "node:child_process";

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
const isDoc = (file) => /^docs\//.test(file) || /^openapi\//.test(file) || file === "README.md";
const isApiSurface = (file) =>
  /^(src|app|server|api)\/.*(route|controller|handler|webhook|api|command)/.test(file);
const isArchChange = (file) =>
  /^src\/(auth|db|infra|queue|events|architecture)\//.test(file) || /^infra\//.test(file);
const isAdr = (file) => /^docs\/adr\/\d{4}-.*\.md$/.test(file);

function* rustTestRanges(source) {
  // Skip Rust comments and literals when looking for attributes and item delimiters.
  const tokens =
    /\/\*|\/\/[^\n]*|\b(?:br|cr|r)(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|[^\n])|[^'\\\n])'|#\[\s*(?:cfg\s*\(\s*test\s*\)|test)\s*\]|[{}()[\];]/gs;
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
      start ??= match.index;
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

function hasInlineRustUpdate(git, before, after, added) {
  const source = git("cat-file", "blob", after);
  const tests = [...rustTestRanges(source)];
  if (tests.length === 0 || added) return tests.length > 0;

  const patch = git(
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--unified=0",
    "--inter-hunk-context=0",
    before,
    after,
  );
  const lineStarts = [0, ...Array.from(source.matchAll(/\n/g), ({ index }) => index + 1)];
  const hunks = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/gm;
  for (const [, line, count = "1"] of patch.matchAll(hunks)) {
    // A zero-length HEAD range only removes lines.
    if (count === "0") continue;
    const startLine = Number(line) - 1;
    const start = lineStarts[startLine];
    const end = lineStarts[startLine + Number(count)] ?? source.length;
    if (tests.some(([testStart, testEnd]) => start < testEnd && end > testStart)) return true;
  }
  return false;
}

function rustChangesNeedTests(git, range) {
  // Raw records include both blob IDs and the destination path for a rename.
  const records = git("diff", "--raw", "--no-abbrev", "-z", "--find-renames", range).split("\0");
  let rustChanged = false;
  let testsChanged = false;
  for (let i = 0; i < records.length - 1; ) {
    const [, , before, after, status] = records[i++].split(" ");
    let file = records[i++];
    if (/^[RC]/.test(status)) file = records[i++];
    const isRust = file.endsWith(".rs");
    rustChanged ||= isRust;
    if (testsChanged || !/^[AMR]/.test(status) || before === after) continue;
    testsChanged =
      isTest(file) ||
      (isRust &&
        (/(^|\/)tests\//.test(file) || hasInlineRustUpdate(git, before, after, status === "A")));
  }
  return rustChanged && !testsChanged;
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

if (import.meta.main) {
  const baseRef = process.env.GITHUB_BASE_REF
    ? `origin/${process.env.GITHUB_BASE_REF}`
    : defaultBaseRef();
  const failures = policyFailures(baseRef);
  for (const failure of failures) console.error(failure);
  if (failures.length > 0) process.exit(1);
  console.log("Policy checks passed.");
}
