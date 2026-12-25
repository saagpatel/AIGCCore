import React from "react";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  BinderPanel,
  MAX_BINDER_CLAIMS,
  MAX_BINDER_FILE_BYTES,
  MAX_BINDER_FILES,
  MAX_CITATIONS_PER_CLAIM,
  MAX_CLAIM_CHARS,
  splitLines,
} from "./BinderPanel";

const invokeMock = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const authority = {
  schema_version: "EVIDENCE_AUTHORITY_V1",
  case_id: "r_test",
  requested_execution_class: "CONTROLLED",
  observed_execution_class: "CONTROLLED",
  evidence_origin: "LOCAL_ARTIFACT_EXPORT",
  production_equivalent: false,
  generated_at_utc: "2026-07-20T12:00:00Z",
  valid_until_utc: "2026-07-21T12:00:00Z",
  source: {
    producer: "aigccore-tauri:generate_evidence_binder",
    source_revision: "test",
    executable: "/tmp/aigccore",
    executable_sha256: "a".repeat(64),
    arguments_sha256: "b".repeat(64),
    environment_sha256: "c".repeat(64),
    audit_log_sha256: "d".repeat(64),
  },
  allowed_effects: ["LOCAL_EVIDENCE_BUNDLE_WRITE"],
  observed_effects: ["LOCAL_EVIDENCE_BUNDLE_WRITE"],
  credential_availability: "NOT_REQUESTED",
  tools: [],
  state_scope: {
    cache_scope: "CASE_LOCAL",
    prior_approval_reused: false,
    credential_state_reused: false,
    mutable_cache_reused: false,
  },
  downstream_claims: { may_satisfy: [], must_not_satisfy: ["LIVE_EXECUTION"] },
  limitations: ["Local artifact export only."],
};

function bytesFile(name: string, bytes: Uint8Array): File {
  const file = new File([bytes as BlobPart], name, { type: "text/plain" });
  // jsdom's File has no arrayBuffer(); the panel reads files through it.
  Object.defineProperty(file, "arrayBuffer", {
    value: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  });
  return file;
}

function textFile(name: string, text: string): File {
  return bytesFile(name, new TextEncoder().encode(text));
}

const noLock = () => () => {};

async function addFiles(files: File[]) {
  const input = screen.getByLabelText("Files") as HTMLInputElement;
  fireEvent.change(input, { target: { files } });
}

describe("splitLines", () => {
  it("counts lines the way the export does", () => {
    expect(splitLines("a\nb\n")).toEqual(["a", "b"]);
    expect(splitLines("a\r\nb\rc")).toEqual(["a", "b", "c"]);
    expect(splitLines("a\n\n")).toEqual(["a", ""]);
    expect(splitLines("")).toEqual([]);
  });
});

describe("BinderPanel", () => {
  beforeEach(() => {
    invokeMock.mockReset();
    invokeMock.mockResolvedValue({
      status: "COMPLETED",
      bundle_path: "/tmp/binder.zip",
      bundle_sha256: "abc",
      missing_control_ids: ["CTRL-AC-001"],
      evidence_authority: authority,
    });
  });
  afterEach(cleanup);

  it("starts empty and says what is needed before anything can be exported", () => {
    render(
      <BinderPanel capabilityNames={["Traceability"]} unavailable={null} beginExport={noLock} />,
    );
    expect(screen.getByText(/No files yet/)).toBeTruthy();
    expect(screen.getByText("Add a file to choose lines from it.")).toBeTruthy();
    const button = screen.getByRole("button", { name: "Generate binder bundle" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("Add at least one text or Markdown file.")).toBeTruthy();
  });

  it("refuses files that are not text or Markdown, extra files and repeats", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([textFile("paper.pdf", "x")]);
    expect((await screen.findByRole("alert")).textContent).toContain("Only text and Markdown");
    expect(screen.queryByRole("list", { name: "Files that will be exported" })).toBeNull();

    await addFiles([textFile("empty.md", "")]);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("no lines"));

    await addFiles([textFile("a.md", "one")]);
    await screen.findByText(/1 lines/);
    await addFiles([textFile("a.md", "two")]);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("already loaded"));

    const many = Array.from({ length: MAX_BINDER_FILES }, (_, i) => textFile(`m${i}.txt`, "x"));
    await addFiles(many);
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain(`At most ${MAX_BINDER_FILES}`),
    );
    // The rejected batch added nothing: only a.md is loaded.
    expect(screen.getAllByRole("button", { name: /^Remove .*\.(txt|md)$/ })).toHaveLength(1);
  });

  it("selects lines by mouse and keyboard and attaches them to a claim", async () => {
    render(
      <BinderPanel capabilityNames={["Traceability"]} unavailable={null} beginExport={noLock} />,
    );
    await addFiles([textFile("essay.md", "alpha\nbeta\ngamma\ndelta\n")]);
    await screen.findByRole("list", { name: "Files that will be exported" });
    const lines = within(screen.getByRole("list", { name: "Lines of essay.md" })).getAllByRole(
      "button",
    );
    expect(lines).toHaveLength(4);

    // Mouse: click, then shift-click.
    fireEvent.click(lines[1]);
    fireEvent.click(lines[3], { shiftKey: true });
    expect(lines.map((l) => l.getAttribute("aria-pressed"))).toEqual([
      "false",
      "true",
      "true",
      "true",
    ]);
    expect(screen.getByRole("button", { name: "Attach lines 2 to 4" })).toBeTruthy();

    // Keyboard: Enter selects one line, Shift+ArrowDown extends it.
    lines[0].focus();
    fireEvent.keyDown(lines[0], { key: "Enter" });
    expect(screen.getByRole("button", { name: "Attach line 1" })).toBeTruthy();
    fireEvent.keyDown(lines[0], { key: "ArrowDown", shiftKey: true });
    expect(document.activeElement).toBe(lines[1]);
    expect(screen.getByRole("button", { name: "Attach lines 1 to 2" })).toBeTruthy();
    // Moving without Shift moves focus but keeps the selection.
    fireEvent.keyDown(lines[1], { key: "ArrowDown" });
    expect(document.activeElement).toBe(lines[2]);
    expect(lines[2].getAttribute("aria-pressed")).toBe("false");

    fireEvent.change(screen.getByLabelText("Claim 1"), { target: { value: "A claim" } });
    expect(screen.getByText(/No supporting lines yet/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Attach lines 1 to 2" }));
    const cited = screen.getByRole("list", { name: "Lines cited by claim 1" });
    expect(within(cited).getByText(/essay\.md, lines 1 to 2/)).toBeTruthy();
    expect(screen.queryByText(/No supporting lines yet/)).toBeNull();

    // Attaching the same lines again does not repeat the citation.
    fireEvent.click(screen.getByRole("button", { name: "Attach lines 1 to 2" }));
    expect(within(cited).getAllByRole("listitem")).toHaveLength(1);
  });

  it("sends supported and unsupported claims to the export and shows the result", async () => {
    render(
      <BinderPanel
        capabilityNames={["Access Control", "Traceability"]}
        unavailable={null}
        beginExport={noLock}
      />,
    );
    await addFiles([textFile("a.md", "one\ntwo"), textFile("b.txt", "x")]);
    await screen.findByText(/2 of 12/);
    const lines = within(screen.getByRole("list", { name: "Lines of a.md" })).getAllByRole(
      "button",
    );
    fireEvent.click(lines[1]);
    fireEvent.change(screen.getByLabelText("Claim 1"), { target: { value: "Backed" } });
    fireEvent.click(screen.getByRole("button", { name: "Attach line 2" }));
    fireEvent.click(screen.getByRole("button", { name: "Add a claim" }));
    fireEvent.change(screen.getByLabelText("Claim 2"), { target: { value: "Not backed" } });
    expect(
      screen.getByText("1 claim has supporting lines. 1 will be listed as unsupported."),
    ).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Generate binder bundle" }));
    await screen.findByText("Bundle path: /tmp/binder.zip");
    expect(invokeMock).toHaveBeenCalledWith("generate_evidence_binder", {
      input: {
        enabled_capabilities: ["Access Control", "Traceability"],
        artifact_tags_csv: "BINDER",
        control_families_csv: "Traceability",
        sources: [
          { file_name: "a.md", text: "one\ntwo" },
          { file_name: "b.txt", text: "x" },
        ],
        claims: [
          { text: "Backed", citations: [{ file_name: "a.md", start_line: 2, end_line: 2 }] },
          { text: "Not backed", citations: [] },
        ],
      },
    });
    expect(screen.getByText("Missing controls: CTRL-AC-001")).toBeTruthy();
  });

  it("drops citations of a removed file and reports a rejected export", async () => {
    invokeMock.mockRejectedValueOnce(new Error("range past the last line"));
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([textFile("a.md", "one"), textFile("b.md", "two")]);
    await screen.findByText(/2 of 12/);
    fireEvent.click(
      within(screen.getByRole("list", { name: "Lines of a.md" })).getAllByRole("button")[0],
    );
    fireEvent.change(screen.getByLabelText("Claim 1"), { target: { value: "Claim" } });
    fireEvent.click(screen.getByRole("button", { name: "Attach line 1" }));
    expect(screen.getByRole("list", { name: "Lines cited by claim 1" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Remove a.md" }));
    expect(screen.queryByRole("list", { name: "Lines cited by claim 1" })).toBeNull();
    expect(screen.getByText(/No supporting lines yet/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Generate binder bundle" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("range past the last line");
    expect(screen.queryByText(/Bundle path:/)).toBeNull();
  });

  it("stays disabled while the page reports exports as unavailable", async () => {
    render(
      <BinderPanel
        capabilityNames={[]}
        unavailable="Exports are unavailable while loading."
        beginExport={noLock}
      />,
    );
    await addFiles([textFile("a.md", "one")]);
    await screen.findByText(/1 of 12/);
    fireEvent.change(screen.getByLabelText("Claim 1"), { target: { value: "Claim" } });
    const button = screen.getByRole("button", { name: "Generate binder bundle" });
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/waiting on the status note/)).toBeTruthy();
    fireEvent.click(button);
    expect(invokeMock).not.toHaveBeenCalled();
  });
  it("never carries a line selection over to another file", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([
      textFile("a.md", "a1\na2"),
      textFile("b.md", "b1\nb2\nb3"),
      textFile("c.md", "c1"),
    ]);
    await screen.findByText(/3 of 12/);
    fireEvent.change(screen.getByLabelText("File"), { target: { value: "b.md" } });
    const lines = within(screen.getByRole("list", { name: "Lines of b.md" })).getAllByRole(
      "button",
    );
    fireEvent.click(lines[1]);
    fireEvent.click(lines[2], { shiftKey: true });
    expect(screen.getByRole("button", { name: "Attach lines 2 to 3" })).toBeTruthy();

    // Removing the file that was being viewed drops its selection; the next file shows none.
    fireEvent.click(screen.getByRole("button", { name: "Remove b.md" }));
    expect(screen.getByRole("button", { name: "Select lines to attach" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /^Attach (line|lines)/ })).toBeNull();

    // Adding a file while another is viewed keeps the viewer on its file, with its selection.
    fireEvent.click(
      within(screen.getByRole("list", { name: "Lines of a.md" })).getAllByRole("button")[0],
    );
    await addFiles([textFile("d.md", "d1")]);
    await screen.findByText(/3 of 12/);
    expect(screen.getByRole("button", { name: "Attach line 1" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("File"), { target: { value: "d.md" } });
    expect(screen.getByRole("button", { name: "Select lines to attach" })).toBeTruthy();
  });

  it("refuses a file that is not valid UTF-8 instead of changing it", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([bytesFile("latin1.txt", new Uint8Array([0x63, 0x61, 0x66, 0xe9]))]);
    expect((await screen.findByRole("alert")).textContent).toContain("could not be read as UTF-8");
    expect(screen.queryByRole("list", { name: "Files that will be exported" })).toBeNull();

    // A byte order mark is kept, so the exported text hashes like the file on disk.
    await addFiles([bytesFile("bom.md", new Uint8Array([0xef, 0xbb, 0xbf, 0x68, 0x69]))]);
    await screen.findByText(/1 lines, 5 bytes/);
  });

  it("starts a selection from the focused line when Shift and an arrow come first", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([textFile("a.md", "1\n2\n3\n4")]);
    await screen.findByRole("list", { name: "Lines of a.md" });
    const lines = within(screen.getByRole("list", { name: "Lines of a.md" })).getAllByRole(
      "button",
    );
    lines[0].focus();
    fireEvent.keyDown(lines[0], { key: "ArrowDown", shiftKey: true });
    fireEvent.keyDown(lines[1], { key: "ArrowDown", shiftKey: true });
    expect(screen.getByRole("button", { name: "Attach lines 1 to 3" })).toBeTruthy();
    // End and Home move to the ends; Shift grows the selection to them.
    fireEvent.keyDown(lines[2], { key: "End", shiftKey: true });
    expect(screen.getByRole("button", { name: "Attach lines 1 to 4" })).toBeTruthy();
  });

  it("does not start a second export while the page holds the lock", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={() => null} />);
    await addFiles([textFile("a.md", "one")]);
    await screen.findByText(/1 of 12/);
    fireEvent.change(screen.getByLabelText("Claim 1"), { target: { value: "Claim" } });
    fireEvent.click(screen.getByRole("button", { name: "Generate binder bundle" }));
    expect(invokeMock).not.toHaveBeenCalled();
  });
  it("enforces the size, claim and citation limits before the export is asked", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    // One file over the per-file limit is refused.
    await addFiles([bytesFile("big.txt", new Uint8Array(MAX_BINDER_FILE_BYTES + 1).fill(97))]);
    expect((await screen.findByRole("alert")).textContent).toContain("is larger than");
    // Files that are each fine but add up to too much stop the batch.
    await addFiles(
      Array.from({ length: 5 }, (_, i) =>
        bytesFile(`part${i}.txt`, new Uint8Array(900_000).fill(97)),
      ),
    );
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("add up to more"));
    expect(screen.queryByRole("list", { name: "Files that will be exported" })).toBeNull();

    // Claim text is capped, and the number of claims is capped.
    expect(screen.getByLabelText("Claim 1").getAttribute("maxlength")).toBe(
      String(MAX_CLAIM_CHARS),
    );
    const add = screen.getByRole("button", { name: "Add a claim" }) as HTMLButtonElement;
    for (let i = 1; i < MAX_BINDER_CLAIMS; i += 1) fireEvent.click(add);
    expect(add.disabled).toBe(true);
  });

  it("stops at the citation limit for one claim", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    const text = Array.from(
      { length: MAX_CITATIONS_PER_CLAIM + 2 },
      (_, i) => `line ${i + 1}`,
    ).join("\n");
    await addFiles([textFile("a.md", text)]);
    const lines = await screen.findAllByRole("button", { name: /^\d+ line \d+$/ });
    for (let i = 0; i < MAX_CITATIONS_PER_CLAIM; i += 1) {
      fireEvent.click(lines[i]);
      fireEvent.click(screen.getByRole("button", { name: `Attach line ${i + 1}` }));
    }
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.click(lines[MAX_CITATIONS_PER_CLAIM]);
    fireEvent.click(
      screen.getByRole("button", { name: `Attach line ${MAX_CITATIONS_PER_CLAIM + 1}` }),
    );
    expect(screen.getByRole("alert").textContent).toContain(`at most ${MAX_CITATIONS_PER_CLAIM}`);
    const cited = screen.getByRole("list", { name: "Lines cited by claim 1" });
    expect(within(cited).getAllByRole("listitem")).toHaveLength(MAX_CITATIONS_PER_CLAIM);
  });

  it("returns focus to the section heading after something is removed", async () => {
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([textFile("a.md", "one")]);
    await screen.findByText(/1 of 12/);
    fireEvent.click(screen.getByRole("button", { name: "Remove a.md" }));
    await waitFor(() => expect(document.activeElement?.id).toBe("binder-heading"));
    fireEvent.click(screen.getByRole("button", { name: "Remove claim 1" }));
    await waitFor(() => expect(document.activeElement?.id).toBe("binder-heading"));
  });

  it("locks the inputs while an export runs so the result cannot go stale", async () => {
    let finish: (value: unknown) => void = () => {};
    invokeMock.mockImplementationOnce(() => new Promise((resolve) => (finish = resolve)));
    render(<BinderPanel capabilityNames={[]} unavailable={null} beginExport={noLock} />);
    await addFiles([textFile("a.md", "one")]);
    await screen.findByText(/1 of 12/);
    fireEvent.change(screen.getByLabelText("Claim 1"), { target: { value: "Claim" } });
    fireEvent.click(screen.getByRole("button", { name: "Generate binder bundle" }));
    await screen.findByRole("button", { name: "Generating binder…" });
    expect(screen.getByLabelText("Claim 1").matches(":disabled")).toBe(true);
    expect(screen.getByLabelText("Files").matches(":disabled")).toBe(true);
    finish({
      status: "COMPLETED",
      bundle_path: "/tmp/b.zip",
      bundle_sha256: "abc",
      missing_control_ids: [],
      evidence_authority: authority,
    });
    await screen.findByText("Bundle path: /tmp/b.zip");
    expect(screen.getByLabelText("Claim 1").matches(":disabled")).toBe(false);
  });
});
