// @vitest-environment node
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const workspace = readFileSync(path.join(repoRoot, "pnpm-workspace.yaml"), "utf8");

// An advisory id outside a comment is a waiver, whichever audit key or quoting holds it.
const settings = workspace.replace(/#.*$/gm, "");
const waivedAdvisories = [...new Set(settings.match(/GHSA(?:-[a-z0-9]{4}){3}/gi) ?? [])];

// A waiver lets `pnpm audit --audit-level high` pass in CI despite an advisory, so each one
// needs its own note, `# GHSA-...` followed by indented comment lines, that names an owner
// and an expiry, and it must stop passing once the expiry has gone by. With no waivers,
// there is nothing to check.
describe("dependency audit waivers", () => {
  it("gives every waived advisory a note with an owner and a future expiry", () => {
    for (const advisory of waivedAdvisories) {
      const note =
        new RegExp(`^# ${advisory}\\b.*\\n(?:#  .*\\n)*`, "m").exec(workspace)?.[0] ?? "";
      expect(note, `${advisory} needs a note starting "# ${advisory}"`).not.toBe("");
      expect(note, `${advisory} needs an owner`).toMatch(/Owner: repo maintainer/);
      expect(note, `${advisory} needs an end condition`).toMatch(/Remove when .* publishes a fix/);

      const expiry = /Expires: (\d{4}-\d{2}-\d{2})/.exec(note)?.[1];
      expect(
        new Date(`${expiry}T00:00:00Z`).getTime(),
        `${advisory} needs a future \`Expires: YYYY-MM-DD\``,
      ).toBeGreaterThan(Date.now());
    }
  });
});
