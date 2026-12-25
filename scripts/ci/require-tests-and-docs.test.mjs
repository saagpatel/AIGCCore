import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { baseRefFor, policyFailures } from "./require-tests-and-docs.mjs";

const base = "origin/main";
const range = `${base}...HEAD`;
const missingTests = ["Policy failure: production code changed without test updates."];
const auditPath = "core/src/audit/log.rs";
const before = "1".repeat(40);
const after = "2".repeat(40);
const missing = "0".repeat(40);
const audit = {
  paths: [auditPath],
  raw: `:100644 100644 ${before} ${after} M\0${auditPath}\0`,
};
const inlineTests = `fn production() -> i32 { 2 }

#[cfg(test)]
mod tests {
    #[test]
    fn checks_production() {
        assert_eq!(super::production(), 2);
    }
}

fn another_production_function() {}
`;

const oneLine = { source: "assert!(a());\n", patch: "@@ -1 +1 @@\n-old();\n+assert!(a());\n" };

function check({ paths, raw, source = oneLine.source, old = "", patch = oneLine.patch }) {
  return policyFailures(base, (...args) => {
    if (args.includes("--name-only")) {
      assert.deepEqual(args, ["diff", "--name-only", range]);
      return paths.join("\n");
    }
    if (args.includes("--raw")) {
      const find = ["--find-renames", "--find-copies-harder"];
      assert.deepEqual(args, ["diff", "--raw", "--no-abbrev", "-z", ...find, range]);
      return raw;
    }
    if (args[0] === "cat-file") {
      assert.ok(args[1] === "blob" && [before, after].includes(args[2]), args.join(" "));
      return args[2] === before ? old : source;
    }
    assert.deepEqual(args, [
      "diff",
      "--no-ext-diff",
      "--no-textconv",
      "--no-color",
      "--unified=0",
      "--inter-hunk-context=0",
      before,
      after,
    ]);
    return patch;
  });
}

test("a Rust production edit before existing inline tests requires a test update", () => {
  assert.deepEqual(check({ ...audit, source: inlineTests, patch: "@@ -1 +1 @@\n" }), missingTests);
});

test("a Rust production edit after an inline test module also requires a test update", () => {
  assert.deepEqual(
    check({ ...audit, source: inlineTests, patch: "@@ -11 +11 @@\n" }),
    missingTests,
  );
});

test("a Rust production edit with a changed inline assertion passes", () => {
  assert.deepEqual(
    check({ ...audit, source: inlineTests, patch: "@@ -1 +1 @@\n@@ -7 +7 @@\n" }),
    [],
  );
});

test("a deletion-only hunk in an inline test does not qualify", () => {
  assert.deepEqual(
    check({ ...audit, source: inlineTests, patch: "@@ -1 +1 @@\n@@ -8 +7,0 @@\n" }),
    missingTests,
  );
});

test("an edit inside an inline test function without an enclosing test module passes", () => {
  const source = `#[test]
fn checks_production() {
    let fixture = r#"unbalanced }: {"#;
    assert!(fixture.contains('}'));
}
`;
  assert.deepEqual(check({ ...audit, source, patch: "@@ -4 +4 @@\n" }), []);
});

test("an attribute inside a raw string or nested comment does not qualify", () => {
  const source = `const TEXT: &str = r#"
#[test]
fn fixture() {}
"#;
/* Outer /* inner */
#[test]
fn example() {}
*/
`;
  assert.deepEqual(check({ ...audit, source, patch: "@@ -1,8 +1,8 @@\n" }), missingTests);
});

test("a deleted integration test cannot satisfy a Rust production edit", () => {
  const deletedTest = "core/tests/audit.rs";
  assert.deepEqual(
    check({
      paths: [...audit.paths, deletedTest],
      raw: `${audit.raw}:100644 000000 ${before} ${missing} D\0${deletedTest}\0`,
    }),
    missingTests,
  );
});

test("an unchanged test rename under the top-level tests directory does not qualify", () => {
  assert.deepEqual(
    check({
      paths: [...audit.paths, "tests/renamed.rs"],
      raw: `${audit.raw}:100644 100644 ${before} ${before} R100\0tests/old.rs\0tests/renamed.rs\0`,
    }),
    missingTests,
  );
});

test("a Rust integration test renamed with edits qualifies", () => {
  assert.deepEqual(
    check({
      paths: [...audit.paths, "core/tests/new.rs"],
      raw: `${audit.raw}:100644 100644 ${before} ${after} R090\0core/tests/old.rs\0core/tests/new.rs\0`,
    }),
    [],
  );
});

test("the existing JS and TS path rules still apply", () => {
  const production = "src/example.ts";
  const deletedTest = "src/example.test.ts";
  const productionRaw = `:100644 100644 ${before} ${after} M\0${production}\0`;
  assert.deepEqual(check({ paths: [production], raw: productionRaw }), missingTests);
  assert.deepEqual(
    check({
      paths: [production, deletedTest],
      raw: `${productionRaw}:100644 000000 ${before} ${missing} D\0${deletedTest}\0`,
    }),
    [],
  );
});

const mod = (path, status = "M", b = before, a = after) =>
  `:100644 100644 ${b} ${a} ${status}\0${path}\0`;
const del = (path) => `:100644 000000 ${before} ${missing} D\0${path}\0`;
const move = (from, to, status = "R100", a = before) =>
  `:100644 100644 ${before} ${a} ${status}\0${from}\0${to}\0`;
const run = (...records) => check({ paths: [], raw: records.join("") });
const withAudit = (...records) => run(mod(auditPath), ...records);

test("a changed snapshot, image or JSON file does not satisfy the Rust rule", () => {
  for (const path of ["tests/ui/home.png", "tests/data.json", "core/tests/fixtures/a.json"]) {
    assert.deepEqual(withAudit(mod(path)), missingTests, path);
  }
});

test("a changed Rust test file under any tests directory satisfies the Rust rule", () => {
  for (const path of ["tests/top.rs", "core/tests/audit.rs", "src-tauri/tests/build.rs"]) {
    assert.deepEqual(withAudit(mod(path)), [], path);
  }
});

test("deleting or moving a Rust test file without edits demands nothing", () => {
  assert.deepEqual(run(del("core/tests/old.rs")), []);
  assert.deepEqual(run(move("core/tests/old.rs", "core/tests/new.rs")), []);
});

test("a moved Rust test file does not satisfy a real production change", () => {
  assert.deepEqual(withAudit(move("core/tests/old.rs", "core/tests/new.rs")), missingTests);
});

test("production Rust moved to a non-Rust path still counts as a production change", () => {
  const moved = move("core/src/audit/log.rs", "docs/log.txt");
  assert.deepEqual(run(moved), missingTests);
  assert.deepEqual(run(moved, mod("core/tests/audit.rs")), []);
  assert.deepEqual(run(move("core/src/a.rs", "core/src/b.rs", "C100")), missingTests);
});

const cfgSource = (attr) =>
  `fn production() {}\n${attr}\nmod tests {\n    fn t() { assert!(true); }\n}\n`;
const inline = (attr, newline = "\n") =>
  check({
    ...audit,
    source: cfgSource(attr).replaceAll("\n", newline),
    patch: "@@ -4 +4 @@\n",
  });

test("cfg predicates that require test count as test code, nested ones too", () => {
  for (const attr of [
    "#[cfg(test)]",
    '#[cfg(all(test, feature = "hooks"))]',
    '#[cfg(all(feature = "a", all(unix, test)))]',
    "#[ cfg ( all ( test , unix ) ) ]",
  ]) {
    assert.deepEqual(inline(attr), [], attr);
  }
});

test("cfg predicates that do not require test, and cfg_attr, do not count", () => {
  for (const attr of [
    "#[cfg(any(test, unix))]",
    "#[cfg(not(test))]",
    '#[cfg(all(feature = "test", unix))]',
    "#[cfg(all(not(test), unix))]",
    "#[cfg(all())]",
    "#[cfg_attr(test, derive(Debug))]",
    "#[cfg(unix)]",
  ]) {
    assert.deepEqual(inline(attr), missingTests, attr);
  }
});

test("a Rust file with CRLF line endings is scanned the same way", () => {
  assert.deepEqual(inline("#[cfg(test)]", "\r\n"), []);
  assert.deepEqual(inline("#[cfg(not(test))]", "\r\n"), missingTests);
});

test("benches, examples and fuzz targets neither need tests nor give credit", () => {
  for (const path of ["core/benches/b.rs", "core/examples/e.rs", "fuzz/fuzz_targets/t.rs"]) {
    assert.deepEqual(run(mod(path)), [], path);
    assert.deepEqual(withAudit(mod(path)), missingTests, path);
  }
});

test("build.rs and a file with an unusual name count as production", () => {
  assert.deepEqual(run(mod("src-tauri/build.rs")), missingTests);
  assert.deepEqual(run(mod("core/src/we ird\nname.rs")), missingTests);
  assert.deepEqual(withAudit(mod("core/tests/we ird\nname.rs")), []);
});

test("a git failure fails the check instead of passing it", () => {
  assert.throws(
    () =>
      policyFailures(base, () => {
        throw new Error("git failed");
      }),
    /git failed/,
  );
});

test("a test marker on a field, arm, statement or import gives no credit", () => {
  const source = `use std::fs;
#[cfg(test)]
use std::cell::Cell;
struct Store {
    #[cfg(test)]
    hook: fn(u8) -> u8,
    path: String,
}
fn production(x: u8) -> i32 {
    #[cfg(test)]
    let y = 1;
    match x {
        #[cfg(test)]
        9 => 1,
        _ => 2,
    }
}
`;
  for (let line = 1; line <= 17; line++)
    assert.deepEqual(check({ ...audit, source, patch: `@@ -${line} +${line} @@\n` }), missingTests);
});

test("a marked module, function or impl gives credit up to its own end", () => {
  const source = `#[cfg(test)]
#[allow(dead_code)] // helper
pub(crate) impl Store {
    fn hook(&self) -> [u8; 2] { [1, 2] }
}
fn production() {}
#[test]
pub async unsafe fn checks() { assert!(true); }
fn more() {}
#[cfg(test)]
mod tests;
`;
  const credit = [1, 2, 3, 4, 5, 7, 8, 10, 11];
  for (let line = 1; line <= 11; line++)
    assert.deepEqual(
      check({ ...audit, source, patch: `@@ -${line} +${line} @@\n` }),
      credit.includes(line) ? [] : missingTests,
      `line ${line}`,
    );
});

test("nothing in benches, examples or fuzz gives test credit", () => {
  const source = "#[test]\nfn checks() {}\n";
  for (const file of ["core/benches/a.rs", "core/examples/demo/tests/a.rs", "fuzz/tests/a.rs"])
    assert.deepEqual(
      check({
        paths: [...audit.paths, file],
        raw: `${audit.raw}:000000 100644 ${missing} ${after} A\0${file}\0`,
        source,
        patch: "",
      }),
      missingTests,
    );
});

test("real git: an unchanged copy of a test gives no credit, an edited copy does", () => {
  const dir = mkdtempSync(join(tmpdir(), "rule-"));
  const git = (...args) =>
    execFileSync(
      "git",
      ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args],
      {
        encoding: "utf8",
      },
    );
  const write = (file, text) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), text);
  };
  const testFile = Array.from(
    { length: 20 },
    (_, n) => `#[test]\nfn t${n}() { assert_eq!(${n}, ${n}); }\n`,
  ).join("");
  try {
    git("init", "-q", "-b", "main");
    write("core/src/lib.rs", "pub fn a() -> i32 { 1 }\n");
    write("core/tests/one.rs", testFile);
    git("add", ".");
    git("commit", "-q", "-m", "base");
    git("switch", "-q", "-c", "change");
    write("core/src/lib.rs", "pub fn a() -> i32 { 2 }\n");
    write("core/tests/two.rs", testFile);
    git("add", ".");
    git("commit", "-q", "-m", "copy");
    assert.deepEqual(policyFailures("main", git), missingTests);
    write("core/tests/two.rs", testFile.replace("assert_eq!(3, 3)", "assert_eq!(3, 4 - 1)"));
    git("commit", "-q", "-a", "-m", "edit the copy");
    assert.deepEqual(policyFailures("main", git), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a comment inside a cfg predicate does not make it a test marker", () => {
  for (const predicate of [
    "all(unix /* test */)",
    "all(unix, /* a /* test */ */ windows)",
    "all(unix, // test\n windows)",
  ]) {
    const source = `#[cfg(${predicate})]\nfn production() -> i32 {\n    2\n}\n`;
    assert.deepEqual(check({ ...audit, source, patch: "@@ -3,2 +3,2 @@\n" }), missingTests);
  }
});

/** What the rule says about going from the files in `from` to those in `to`, in a real repository. */
function between(from, to) {
  const dir = mkdtempSync(join(tmpdir(), "rule-"));
  const git = (...args) =>
    execFileSync(
      "git",
      ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", ...args],
      { encoding: "utf8" },
    );
  const commit = (files) => {
    for (const [file, text] of Object.entries({ "note.txt": "x\n", ...files })) {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      writeFileSync(join(dir, file), text);
    }
    git("add", ".");
    git("commit", "-q", "--allow-empty", "-m", "state");
  };
  try {
    git("init", "-q", "-b", "main");
    commit(from);
    git("switch", "-q", "-c", "change");
    git("rm", "-q", "-r", ".");
    commit(to);
    return policyFailures("main", git);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const LIB = "core/src/lib.rs";
const TESTS = "core/tests/one.rs";
const oneTest = "#[test]\nfn one() { assert_eq!(one(), 1); }\n";

test("comments and blank lines in every form are no test update", () => {
  const from = { [LIB]: "fn a() -> i32 { 1 }\n", [TESTS]: oneTest };
  const fixed = "fn a() -> i32 { 2 }\n";
  for (const added of [
    "\n\n",
    "// a note\n",
    "/* a note */\n",
    "/* a note\n   #[test]\n   fn two() {}\n*/\n",
    "/* outer /* inner */\n still a note */\n",
  ]) {
    assert.deepEqual(
      between(from, { [LIB]: fixed, [TESTS]: oneTest + added }),
      missingTests,
      added,
    );
    const file = { [LIB]: fixed, [TESTS]: oneTest, "core/tests/new.rs": added };
    assert.deepEqual(between(from, file), missingTests, `a new file with ${added}`);
    const inside = (body, extra) => `${body}#[cfg(test)]\nmod tests {\n${extra}${oneTest}}\n`;
    assert.deepEqual(
      between({ [LIB]: inside(from[LIB], "") }, { [LIB]: inside(fixed, added) }),
      missingTests,
      `an inline module with ${added}`,
    );
  }
  // A comment behind the code and other indentation leave the code as it was.
  for (const same of [
    oneTest.replace("1); }", "1); } // hi"),
    oneTest.replace("1); }", "1); /* hi */ }"),
    oneTest.replace("fn one() {", "    fn one()\n    {\n        "),
  ]) {
    assert.notEqual(same, oneTest);
    assert.deepEqual(between(from, { [LIB]: fixed, [TESTS]: same }), missingTests, same);
    const inside = (body, tests) => `${body}#[cfg(test)]\nmod tests {\n${tests}}\n`;
    assert.deepEqual(
      between({ [LIB]: inside(from[LIB], oneTest) }, { [LIB]: inside(fixed, same) }),
      missingTests,
      `inside: ${same}`,
    );
    const other = same.replace("one(), 1", "one(), 2");
    assert.deepEqual(
      between({ [LIB]: inside(from[LIB], oneTest) }, { [LIB]: inside(fixed, other) }),
      [],
      `inside, changed: ${other}`,
    );
  }
  const text = `${oneTest}#[test]\nfn two() { assert_eq!(two(), "/* no comment"); }\n`;
  assert.deepEqual(between(from, { [LIB]: fixed, [TESTS]: text }), []);
});

test("a revert and a removed function take their tests out with them", () => {
  const lib = "fn a() -> i32 { 1 }\n";
  const more = `${oneTest}#[test]\nfn two() { assert_eq!(b(), 2); }\n`;
  assert.deepEqual(
    between({ [LIB]: "fn a() -> i32 { 2 }\n", [TESTS]: more }, { [LIB]: lib, [TESTS]: oneTest }),
    [],
  );
  assert.deepEqual(
    between(
      { [LIB]: `${lib}fn b() -> i32 { 2 }\n`, [TESTS]: more },
      { [LIB]: lib, [TESTS]: oneTest },
    ),
    [],
  );
  // Taking out no more than a comment is no such thing.
  assert.deepEqual(
    between(
      { [LIB]: "fn a() -> i32 { 2 }\n", [TESTS]: `${oneTest}/* a\n note */\n` },
      { [LIB]: lib, [TESTS]: oneTest },
    ),
    missingTests,
  );
});

test("a module may go together with its test and the lines that named it", () => {
  const rest = "fn a() -> i32 { 1 }\nfn b(ok: bool) {\n    if !ok { return; }\n    work();\n}\n";
  const old = { "core/src/old.rs": "pub struct A;\npub struct B;\n" };
  const itsTest = { "core/tests/old_edges.rs": oneTest };
  for (const naming of [
    "",
    "mod old;\n",
    '#[cfg(feature = "old")]\npub mod old;\npub(crate) use old::{A, B};\n',
    "mod old; // the old way\npub use old::{\n    A,\n    B,\n};\n\n",
  ]) {
    const from = { [LIB]: naming + rest, ...old, ...itsTest };
    assert.deepEqual(between(from, { [LIB]: rest }), [], naming);
    assert.deepEqual(between(from, { [LIB]: rest, ...itsTest }), missingTests, "its test stayed");
    const weaker = rest.replace("    if !ok { return; }\n", "");
    assert.deepEqual(between(from, { [LIB]: weaker }), missingTests, "a check went as well");
    assert.deepEqual(between(from, { [LIB]: `fn c() {}\n${rest}` }), missingTests, "code came");
  }
  const from = {
    [LIB]: `mod guard;\nmod old;\n${rest}`,
    ...old,
    "core/src/guard.rs": "fn g() {}\n",
  };
  const guardStays = { [LIB]: rest, "core/src/guard.rs": "fn g() {}\n" };
  assert.deepEqual(
    between({ ...from, ...itsTest }, guardStays),
    missingTests,
    "guard only unnamed",
  );
  assert.deepEqual(
    between({ [LIB]: rest, ...old, "core/tests/other.rs": oneTest }, { [LIB]: rest }),
    missingTests,
    "the test of something else",
  );
  // An attribute belongs to the line below it. The one of guard must not go with old.
  const debug = "#[cfg(debug_assertions)]\n";
  const guard = { "core/src/guard.rs": "fn g() {}\n" };
  const two = (first, second) => ({
    [LIB]: `${first}mod old;\n${second}mod guard;\n${rest}`,
    ...guard,
  });
  const left = (attribute) => ({ [LIB]: `${attribute}mod guard;\n${rest}`, ...guard });
  assert.deepEqual(between({ ...two("", debug), ...old, ...itsTest }, left("")), missingTests);
  assert.deepEqual(between({ ...two("", debug), ...old, ...itsTest }, left(debug)), []);
  // Git shows this one as `mod old;` and the attribute below it.
  assert.deepEqual(between({ ...two(debug, debug), ...old, ...itsTest }, left(debug)), []);
  assert.deepEqual(between({ ...two(debug, ""), ...old, ...itsTest }, left(debug)), missingTests);
  // Another module of the same name, somewhere else, is not the one that was named here.
  const elsewhere = { "core/src/x/old.rs": "fn x() {}\n", "core/src/x.rs": "mod old;\n" };
  assert.deepEqual(
    between(
      { [LIB]: `mod x;\nmod old;\n${rest}`, ...old, ...elsewhere, ...itsTest },
      { [LIB]: `mod x;\n${rest}`, ...old, "core/src/x.rs": "mod old;\n" },
    ),
    missingTests,
  );
  // What a text says is no line that names a module, and its white space counts.
  const says = (text) => `${rest}fn ask() -> &'static str {\n    "${text}"\n}\n`;
  for (const [then, now] of [
    ["Please use old;", "Please "],
    ["mod old;", ""],
    ["a b", "ab"],
  ]) {
    assert.deepEqual(
      between({ [LIB]: `mod old;\n${says(then)}`, ...old, ...itsTest }, { [LIB]: says(now) }),
      missingTests,
      then,
    );
  }
  const same = says("Please use old;");
  assert.deepEqual(
    between({ [LIB]: `mod old;\n${same}`, ...old, ...itsTest }, { [LIB]: same }),
    [],
  );
  // An attribute alone is not a line that names a module.
  assert.deepEqual(
    between({ [LIB]: `#[cfg(unix)]\n${rest}`, ...old, ...itsTest }, { [LIB]: rest }),
    missingTests,
  );
  // A folder goes with the test of the whole, and a file with the tests inside it.
  const folder = { "core/src/old/mod.rs": "mod part;\n", "core/src/old/part.rs": "fn p() {}\n" };
  assert.deepEqual(between({ [LIB]: rest, ...folder, ...itsTest }, { [LIB]: rest }), []);
  assert.deepEqual(
    between({ [LIB]: rest, "core/src/own.rs": `fn p() {}\n${oneTest}` }, { [LIB]: rest }),
    [],
  );
});

test("a push is compared with the commit before it", () => {
  const dir = mkdtempSync(join(tmpdir(), "rule-"));
  try {
    const event = join(dir, "event.json");
    writeFileSync(event, JSON.stringify({ before }));
    const push = { GITHUB_EVENT_NAME: "push", GITHUB_EVENT_PATH: event };
    assert.equal(
      baseRefFor(push, (ref) => ref === `${before}^{commit}`),
      before,
    );
    assert.equal(
      baseRefFor(push, () => false),
      "HEAD^",
    );
    assert.equal(baseRefFor({ ...push, GITHUB_BASE_REF: "main" }), "origin/main");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
