import assert from "node:assert/strict";
import test from "node:test";

import { policyFailures } from "./require-tests-and-docs.mjs";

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

function check({ paths, raw, source = "", patch = "" }) {
  return policyFailures(base, (...args) => {
    if (args.includes("--name-only")) {
      assert.deepEqual(args, ["diff", "--name-only", range]);
      return paths.join("\n");
    }
    if (args.includes("--raw")) {
      assert.deepEqual(args, ["diff", "--raw", "--no-abbrev", "-z", "--find-renames", range]);
      return raw;
    }
    if (args[0] === "cat-file") {
      assert.deepEqual(args, ["cat-file", "blob", after]);
      return source;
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

test("a test-only struct field does not turn the code after it into test code", () => {
  const source = `struct Store {
    path: String,
    #[cfg(test)]
    hook: u8,
}

fn production() -> i32 { 2 }
`;
  assert.deepEqual(check({ ...audit, source, patch: "@@ -7 +7 @@\n" }), missingTests);
  assert.deepEqual(check({ ...audit, source, patch: "@@ -4 +4 @@\n" }), []);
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
