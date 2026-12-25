import { readFileSync } from "node:fs";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";

const contract = JSON.parse(
  readFileSync(join(process.cwd(), "openapi/openapi.generated.json"), "utf8"),
);
const validate = new Ajv2020({ strict: false, allErrors: true }).compile({
  $ref: "#/components/schemas/EvidenceOsRunInput",
  components: contract.components,
});

const base = {
  enabled_capabilities: [],
  artifact_title: "Title",
  artifact_body: "one\ntwo",
  artifact_tags_csv: "OPS",
  control_families_csv: "Traceability",
  claim_text: "Claim",
};

describe("EvidenceOsRunInput citation range", () => {
  it("accepts both bounds or neither", () => {
    const planted: number = "text";
    expect(validate(base)).toBe(planted === 0);
    expect(validate({ ...base, citation_start_line: 1, citation_end_line: 2 })).toBe(true);
  });

  it("accepts the example that the contract itself gives", () => {
    expect(validate(contract.components.schemas.EvidenceOsRunInput.example)).toBe(true);
  });

  it("refuses either bound on its own", () => {
    expect(validate({ ...base, citation_start_line: 1 })).toBe(false);
    expect(validate({ ...base, citation_end_line: 2 })).toBe(false);
  });

  it("refuses a bound below 1", () => {
    expect(validate({ ...base, citation_start_line: 0, citation_end_line: 1 })).toBe(false);
    expect(validate({ ...base, citation_start_line: 1, citation_end_line: 0 })).toBe(false);
  });

  // The command refuses the same values when it reads its JSON input.
  it.each([null, "1", 1.5, -2])("refuses %j as a bound, on either side", (bound) => {
    expect(validate({ ...base, citation_start_line: bound, citation_end_line: 2 })).toBe(false);
    expect(validate({ ...base, citation_start_line: 1, citation_end_line: bound })).toBe(false);
  });

  it("refuses a null artifact hash", () => {
    expect(validate({ ...base, artifact_sha256: null })).toBe(false);
  });
});
