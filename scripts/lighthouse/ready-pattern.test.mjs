// Lighthouse CI waits for `startServerReadyPattern` in the preview server's
// output before collecting. LHCI compiles the pattern as `new RegExp(pattern, "i")`.
// Under CI (or FORCE_COLOR) Vite wraps "Local" and the port in ANSI codes, so
// a pattern that spans those codes (such as "Local:") never matches and LHCI
// waits out its whole timeout.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { URL } from "node:url";

const config = JSON.parse(
  readFileSync(new URL("../../.lighthouserc.json", import.meta.url), "utf8"),
);
const pattern = config.ci.collect.startServerReadyPattern;

const ESC = "\u001b";
const coloredBanner =
  `\n  ${ESC}[32m➜${ESC}[39m  ${ESC}[1mLocal${ESC}[22m:   ` +
  `${ESC}[36mhttp://127.0.0.1:${ESC}[1m4102${ESC}[22m/${ESC}[39m\n`;
const plainBanner = "\n  ➜  Local:   http://127.0.0.1:4102/\n";

test("ready pattern matches the colorized Vite preview banner", () => {
  assert.match(coloredBanner, new RegExp(pattern, "i"));
});

test("ready pattern matches the plain Vite preview banner", () => {
  assert.match(plainBanner, new RegExp(pattern, "i"));
});

test("ready pattern does not match output printed before the server listens", () => {
  assert.doesNotMatch("> vite preview --host 127.0.0.1 --port 4102\n", new RegExp(pattern, "i"));
});
