// @vitest-environment node
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { authorityIntegrityInvokeRequest } from "../../../src/ui/authorityIntegrityContract";

// Use a reversible integer mapping so fast-check can shrink and inject special
// strings without constructing a reverse lookup for over a million characters.
// Include lone UTF-16 surrogates, which the built-in binary unit excludes.
const codePoint = fc.integer({ min: 0, max: 0x10ffff }).map(
  (point) => String.fromCodePoint(point),
  (value) => {
    if (typeof value !== "string" || [...value].length !== 1) {
      throw new Error("Expected one code point");
    }
    return value.codePointAt(0)!;
  },
);

describe("authority integrity request fuzzing", () => {
  function checkTransport(endpoint: string) {
    const request = authorityIntegrityInvokeRequest(endpoint);
    const received = JSON.parse(JSON.stringify(request)) as typeof request;

    expect(received).toEqual(request);
    expect(received.body.input.endpoint).toBe(endpoint);
    expect(Object.keys(received.body.input)).toEqual(["endpoint"]);
  }

  it("survives the JSON transport byte-for-byte for arbitrary endpoint strings", () => {
    fc.assert(fc.property(fc.string({ unit: codePoint }), checkTransport));
  });

  it("preserves lone surrogates, control characters and supplementary code points", () => {
    for (const endpoint of ["\ud800", "\udfff", "\0\n", "\u{10ffff}"]) {
      expect(fc.string({ unit: codePoint }).canShrinkWithoutContext(endpoint)).toBe(true);
      checkTransport(endpoint);
    }
  });

  it("builds an independent request per call so one probe cannot alter another", () => {
    fc.assert(
      fc.property(fc.string(), fc.string(), (first, second) => {
        const a = authorityIntegrityInvokeRequest(first);
        const b = authorityIntegrityInvokeRequest(second);

        a.body.input.endpoint = "mutated";

        expect(b.body.input.endpoint).toBe(second);
        expect(authorityIntegrityInvokeRequest(first).body.input.endpoint).toBe(first);
        expect(a.body).not.toBe(b.body);
      }),
    );
  });
});
