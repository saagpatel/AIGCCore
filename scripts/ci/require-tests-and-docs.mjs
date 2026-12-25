import { Buffer } from "node:buffer";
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

const blank = (text) => text.replace(/[^\n]/g, " ");

// The source with its comments blanked out. Lines and places stay where they were, unless each text
// is to be spelled in hex, so that no word and no white space in it can be taken for code.
function withoutComments(source, spellTexts = false) {
  const tokens =
    /\/\*|\/\/[^\n]*|\b(?:br|cr|r)(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|[^\n])|[^'\\\n])'/gs;
  const blockMarkers = /\/\*|\*\//g;
  let code = "";
  let at = 0;
  let match;
  while ((match = tokens.exec(source))) {
    if (!match[0].startsWith("/")) {
      if (spellTexts) {
        code += `${source.slice(at, match.index)}"${Buffer.from(match[0]).toString("hex")}"`;
        at = tokens.lastIndex;
      }
      continue;
    }
    let end = tokens.lastIndex;
    if (match[0] === "/*") {
      // Rust comments can stand inside each other.
      blockMarkers.lastIndex = end;
      let nesting = 1;
      let marker;
      while (nesting > 0 && (marker = blockMarkers.exec(source)))
        nesting += marker[0] === "/*" ? 1 : -1;
      end = nesting === 0 ? blockMarkers.lastIndex : source.length;
    }
    code += source.slice(at, match.index) + blank(source.slice(match.index, end));
    at = end;
    tokens.lastIndex = end;
  }
  return code + source.slice(at);
}

/** The code alone, without comments and white space. */
const bare = (code) => withoutComments(code).replace(/\s+/g, "");

/** For each hunk the first line, counted from 0, and the number of lines, before and after. */
function hunksOf(patch) {
  const heads = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/gm;
  return [...patch.matchAll(heads)].map(([, from, gone = "1", to, came = "1"]) => ({
    removed: [Number(from) - 1, Number(gone)],
    added: [Number(to) - 1, Number(came)],
  }));
}

// A blank line, a comment or other indentation tests nothing, so none counts as a test update. In
// a file under tests/ a removed test counts: a revert takes the test out together with the fix.
function hasTestUpdate(git, before, after, added, wholeFile) {
  const source = git("cat-file", "blob", after);
  if (added) return wholeFile ? bare(source) !== "" : !rustTestRanges(source).next().done;
  const old = git("cat-file", "blob", before);
  if (wholeFile) return bare(source) !== bare(old);

  const tests = [...rustTestRanges(source)];
  const testCode = (text) =>
    [...rustTestRanges(text)].map(([from, to]) => bare(text.slice(from, to))).join("\n");
  if (tests.length === 0 || testCode(source) === testCode(old)) return false;
  const lines = withoutComments(source).split("\n");
  const oldLines = withoutComments(old).split("\n");
  const lineStarts = [0, ...Array.from(source.matchAll(/\n/g), ({ index }) => index + 1)];
  // A hunk that only removes lines says nothing about an inline test.
  return hunksOf(patchBetween(git, before, after)).some(({ removed, added: [first, count] }) => {
    const inTests = Array.from({ length: count }, (_, n) => first + n).filter((at) =>
      tests.some(([from, to]) => lineStarts[at] < to && (lineStarts[at + 1] ?? Infinity) > from),
    );
    const squeeze = (some) => some.join("").replace(/\s+/g, "");
    const now = squeeze(inTests.map((at) => lines[at] ?? ""));
    const then = removed[1] > 0 ? squeeze(oldLines.slice(removed[0], removed[0] + removed[1])) : "";
    return now !== "" && now !== then;
  });
}

// The path a Rust file has as a module: core/src/old.rs and core/src/old/mod.rs are core/src/old.
const moduleOf = (file) => file.replace(/(\/mod)?\.rs$/, "");

/**
 * The modules that `file` no longer names, by path, when the edit does no more than take out
 * `mod old;` and `use old::{A, B};` with the attributes in front of them. Otherwise undefined: any
 * other removed line may be a check that somebody relies on, and so may an attribute that is now
 * missing in front of a line that stayed.
 */
function droppedModules(git, before, after, file) {
  const item = /(?:#\s*\[[^\]]*\]\s*)*(?:\bpub(?:\([^)]*\))?\s+)?\b(?:mod\s+(\w+)|use\s[^;]*)\s*;/g;
  const [old, now] = [before, after].map((blob) => {
    const code = withoutComments(git("cat-file", "blob", blob), true);
    const names = [...code.matchAll(item)].map(([text, name]) => ({ text: bare(text), name }));
    return { names, rest: bare(code.replace(item, "")) };
  });
  if (old.rest !== now.rest) return undefined;
  // What is still there has to be the same lines in the same order.
  let at = 0;
  const dropped = old.names.filter(({ text }) => !(now.names[at]?.text === text && ++at));
  if (at < now.names.length) return undefined;
  const parent = file.replace(/\/(lib|main|mod)\.rs$|\.rs$/, "");
  return dropped.filter(({ name }) => name).map(({ name }) => `${parent}/${name}`);
}

/** True when each removed module held its own tests or a removed test file has its name in it. */
function testsWentToo(git, modules, testFiles) {
  const paths = modules.map(({ file }) => moduleOf(file));
  const named = (path) => {
    const name = path.split("/").at(-1);
    return testFiles.some((test) =>
      new RegExp(`(^|[/_])${name}([/_]|$)`).test(moduleOf(test).replace(/^.*?(^|\/)tests\//, "")),
    );
  };
  return modules.every(
    ({ file, before }) =>
      !rustTestRanges(git("cat-file", "blob", before)).next().done ||
      // A part of a removed module is covered by the tests of the whole.
      paths.some((path) => (path === moduleOf(file) || file.startsWith(`${path}/`)) && named(path)),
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
  const modulesGone = [];
  const testsGone = [];
  const dropped = [];
  let onlyRemoved = true;
  for (let i = 0; i < records.length - 1;) {
    const [, , before, after, status] = records[i++].split(" ");
    const from = records[i++];
    const file = /^[RC]/.test(status) ? records[i++] : from;
    // Either side of a move can be production, while a copy leaves its source as it was. Only the
    // destination can give test credit.
    const isProd = isRustProd(file) || (status.startsWith("R") && isRustProd(from));
    rustChanged ||= isProd;
    if (status === "D") {
      if (isProd) modulesGone.push({ file, before });
      else if (isRustTestFile(file)) testsGone.push(file);
    } else if (isProd) {
      const names = status === "M" ? droppedModules(git, before, after, file) : undefined;
      if (names) dropped.push(...names);
      else onlyRemoved = false;
    }
    if (testsChanged || !/^[AMRC]/.test(status) || before === after) continue;
    testsChanged =
      isRust(file) && hasTestUpdate(git, before, after, status === "A", isRustTestFile(file));
  }
  if (!rustChanged || testsChanged) return false;
  // A module that is only no longer named, with its file still there, is not removed.
  const gone = modulesGone.map(({ file }) => moduleOf(file));
  const removal = gone.length > 0 && onlyRemoved && dropped.every((path) => gone.includes(path));
  return !(removal && testsWentToo(git, modulesGone, testsGone));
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
