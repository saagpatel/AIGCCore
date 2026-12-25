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
  assert.deepEqual(check({ ...audit, source: inlineTests, patch: "@@ -11 +11 @@\n" }), missingTests);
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
