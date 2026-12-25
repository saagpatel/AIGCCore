import React, { memo, useCallback, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { StatusBadge } from "./StatusBadge";
import { EvidenceAuthorityNotice } from "./packs/EvidenceAuthorityNotice";
import type { EvidenceAuthorityManifest, EvidenceExportStatus } from "./packs/types";

export const MAX_BINDER_FILES = 12;
export const MAX_BINDER_FILE_BYTES = 1_000_000;
export const MAX_BINDER_TOTAL_BYTES = 4_000_000;
export const MAX_BINDER_CLAIMS = 200;
export const MAX_CITATIONS_PER_CLAIM = 20;
export const MAX_CLAIM_CHARS = 4_000;
const TEXT_FILE = /.\.(txt|md|markdown)$/i;

type LoadedFile = { file_name: string; text: string; lines: string[]; bytes: number };
type Citation = { file_name: string; start_line: number; end_line: number };
type Claim = { key: number; text: string; citations: Citation[] };
type LineRange = { start: number; end: number };
type Selection = LineRange & { file_name: string };

type BinderResult = {
  status: EvidenceExportStatus;
  bundle_path: string;
  bundle_sha256: string;
  missing_control_ids: string[];
  evidence_authority: EvidenceAuthorityManifest;
};

/** Split text into the lines the export counts: line endings normalized, and a final line break does not start a new line. */
export function splitLines(text: string): string[] {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function describeRange(range: LineRange): string {
  return range.start === range.end ? `line ${range.start}` : `lines ${range.start} to ${range.end}`;
}

type Props = {
  /** Capability names from the control library. All are sent, so the request states what it covers. */
  capabilityNames: string[];
  /** Why exporting is unavailable right now, or null. */
  unavailable: string | null;
  /** Takes the page-wide export lock. Returns a release function, or null if another export holds it. */
  beginExport: () => (() => void) | null;
};

type LineListProps = {
  file: LoadedFile;
  selection: LineRange | null;
  focusLine: number;
  lineRefs: React.MutableRefObject<Map<number, HTMLButtonElement>>;
  onPick: (line: number, extend: boolean) => void;
  onKeyDown: (event: React.KeyboardEvent<HTMLButtonElement>, line: number) => void;
};

/** The lines of one file. Memoized so typing in a claim does not redraw every line. */
const LineList = memo(function LineList({
  file,
  selection,
  focusLine,
  lineRefs,
  onPick,
  onKeyDown,
}: LineListProps) {
  const selected = (line: number) =>
    selection !== null && line >= selection.start && line <= selection.end;
  return (
    <ol
      className="binder-lines"
      aria-label={`Lines of ${file.file_name}`}
      aria-describedby="binder-line-help"
    >
      {file.lines.map((text, index) => {
        const line = index + 1;
        return (
          <li key={line}>
            <button
              type="button"
              className="binder-line"
              data-selected={selected(line) || undefined}
              aria-pressed={selected(line)}
              tabIndex={line === Math.min(focusLine, file.lines.length) ? 0 : -1}
              ref={(node) => {
                if (node) lineRefs.current.set(line, node);
                else lineRefs.current.delete(line);
              }}
              onClick={(event) => onPick(line, event.shiftKey)}
              onKeyDown={(event) => onKeyDown(event, line)}
            >
              <span className="binder-line-no">{line}</span>
              <span className="binder-line-text">{text || "\u00a0"}</span>
            </button>
          </li>
        );
      })}
    </ol>
  );
});

export function BinderPanel({ capabilityNames, unavailable, beginExport }: Props) {
  const [files, setFiles] = useState<LoadedFile[]>([]);
  const [fileError, setFileError] = useState<string | null>(null);
  const [claims, setClaims] = useState<Claim[]>([{ key: 1, text: "", citations: [] }]);
  const nextClaimKey = useRef(2);
  const [viewerName, setViewerName] = useState<string | null>(null);
  const [selectionState, setSelectionState] = useState<Selection | null>(null);
  const [anchorLine, setAnchorLine] = useState<number | null>(null);
  const [focusLine, setFocusLine] = useState(1);
  const [targetClaim, setTargetClaim] = useState<number>(1);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<BinderResult | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [claimNote, setClaimNote] = useState<string | null>(null);
  const lineRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const headingRef = useRef<HTMLHeadingElement>(null);

  const viewer = files.find((file) => file.file_name === viewerName) ?? files[0] ?? null;
  // A selection belongs to the file it was made in. If the viewer shows another file, it does not apply.
  const selection = useMemo<LineRange | null>(
    () =>
      selectionState && viewer && selectionState.file_name === viewer.file_name
        ? { start: selectionState.start, end: selectionState.end }
        : null,
    [selectionState, viewer],
  );
  const filledClaims = claims.filter((claim) => claim.text.trim().length > 0);
  const supportedCount = filledClaims.filter((claim) => claim.citations.length > 0).length;
  const unsupportedCount = filledClaims.length - supportedCount;

  // After a Remove button disappears, keyboard focus would be lost. Return it to the section heading.
  const focusHeading = () => queueMicrotask(() => headingRef.current?.focus());

  const addFiles = async (picked: FileList | null) => {
    if (!picked) return;
    setFileError(null);
    const added: LoadedFile[] = [];
    let total = files.reduce((sum, file) => sum + file.bytes, 0);
    try {
      for (const file of Array.from(picked)) {
        if (!TEXT_FILE.test(file.name)) {
          setFileError(
            `${file.name} is not a .txt, .md or .markdown file. Only text and Markdown are accepted.`,
          );
          return;
        }
        if (file.size > MAX_BINDER_FILE_BYTES) {
          setFileError(
            `${file.name} is larger than ${MAX_BINDER_FILE_BYTES.toLocaleString()} bytes.`,
          );
          return;
        }
        if (files.length + added.length >= MAX_BINDER_FILES) {
          setFileError(`At most ${MAX_BINDER_FILES} files can be loaded.`);
          return;
        }
        if ([...files, ...added].some((existing) => existing.file_name === file.name)) {
          setFileError(`A file named ${file.name} is already loaded.`);
          return;
        }
        // Read the exact bytes. A file that is not valid UTF-8 is refused rather than
        // silently changed, and a leading byte order mark is kept so the hash matches the file.
        let text: string;
        try {
          text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
            await file.arrayBuffer(),
          );
        } catch {
          setFileError(`${file.name} could not be read as UTF-8 text.`);
          return;
        }
        const lines = splitLines(text);
        if (lines.length === 0) {
          setFileError(`${file.name} has no lines to cite.`);
          return;
        }
        if (text.includes("\0")) {
          setFileError(`${file.name} is not plain text.`);
          return;
        }
        const bytes = new TextEncoder().encode(text).length;
        total += bytes;
        if (total > MAX_BINDER_TOTAL_BYTES) {
          setFileError(
            `The files add up to more than ${MAX_BINDER_TOTAL_BYTES.toLocaleString()} bytes.`,
          );
          return;
        }
        added.push({ file_name: file.name, text, lines, bytes });
      }
    } catch (error) {
      setFileError(`A file could not be read: ${String(error)}`);
      return;
    }
    setFiles((current) => [...current, ...added]);
    setResult(null);
    // Only the first file ever loaded takes the viewer; later files never move it.
    if (files.length === 0 && added[0]) setViewerName(added[0].file_name);
  };

  const removeFile = (name: string) => {
    setFiles((current) => current.filter((file) => file.file_name !== name));
    setClaims((current) =>
      current.map((claim) => ({
        ...claim,
        citations: claim.citations.filter((citation) => citation.file_name !== name),
      })),
    );
    if (viewer?.file_name === name) {
      setViewerName(null);
      setSelectionState(null);
      setAnchorLine(null);
      setFocusLine(1);
    }
    setResult(null);
    focusHeading();
  };

  const chooseViewer = (name: string) => {
    setViewerName(name);
    setSelectionState(null);
    setAnchorLine(null);
    setFocusLine(1);
  };

  const pickLine = useCallback(
    (line: number, extend: boolean, from?: number) => {
      if (!viewer) return;
      setFocusLine(line);
      const anchor = extend ? (anchorLine ?? from ?? null) : null;
      if (anchor !== null) {
        setAnchorLine(anchor);
        setSelectionState({
          file_name: viewer.file_name,
          start: Math.min(anchor, line),
          end: Math.max(anchor, line),
        });
      } else {
        setAnchorLine(line);
        setSelectionState({ file_name: viewer.file_name, start: line, end: line });
      }
    },
    [anchorLine, viewer],
  );

  const onPick = useCallback(
    (line: number, extend: boolean) => {
      // Some browsers do not focus a clicked button; arrow keys need the line focused.
      lineRefs.current.get(line)?.focus();
      pickLine(line, extend);
    },
    [pickLine],
  );

  const onLineKeyDown = useCallback(
    (event: React.KeyboardEvent<HTMLButtonElement>, line: number) => {
      if (!viewer) return;
      const last = viewer.lines.length;
      // Move focus to `target`; with Shift the selection grows from where it began.
      const move = (target: number) => {
        const clamped = Math.max(1, Math.min(last, target));
        lineRefs.current.get(clamped)?.focus();
        if (event.shiftKey) pickLine(clamped, true, line);
        else setFocusLine(clamped);
      };
      switch (event.key) {
        case "ArrowDown":
          event.preventDefault();
          move(line + 1);
          break;
        case "ArrowUp":
          event.preventDefault();
          move(line - 1);
          break;
        case "Home":
          event.preventDefault();
          move(1);
          break;
        case "End":
          event.preventDefault();
          move(last);
          break;
        case "Enter":
        case " ":
          event.preventDefault();
          pickLine(line, event.shiftKey, line);
          break;
        default:
          break;
      }
    },
    [pickLine, viewer],
  );

  const updateClaim = (key: number, text: string) => {
    setClaims((current) =>
      current.map((claim) => (claim.key === key ? { ...claim, text } : claim)),
    );
    setResult(null);
  };

  const addClaim = () => {
    if (claims.length >= MAX_BINDER_CLAIMS) return;
    const key = nextClaimKey.current++;
    setClaims((current) => [...current, { key, text: "", citations: [] }]);
    setTargetClaim(key);
    setResult(null);
  };

  const removeClaim = (key: number) => {
    setClaims((current) => {
      const remaining = current.filter((claim) => claim.key !== key);
      return remaining.length > 0
        ? remaining
        : [{ key: nextClaimKey.current++, text: "", citations: [] }];
    });
    setResult(null);
    focusHeading();
  };

  const activeClaimKey = claims.some((claim) => claim.key === targetClaim)
    ? targetClaim
    : (claims[0]?.key ?? 0);

  const attach = () => {
    if (!viewer || !selection) return;
    const target = claims.find((claim) => claim.key === activeClaimKey);
    if (target && target.citations.length >= MAX_CITATIONS_PER_CLAIM) {
      setClaimNote(`A claim can cite at most ${MAX_CITATIONS_PER_CLAIM} ranges.`);
      return;
    }
    setClaimNote(null);
    const citation: Citation = {
      file_name: viewer.file_name,
      start_line: selection.start,
      end_line: selection.end,
    };
    setClaims((current) =>
      current.map((claim) => {
        if (claim.key !== activeClaimKey) return claim;
        const duplicate = claim.citations.some(
          (existing) =>
            existing.file_name === citation.file_name &&
            existing.start_line === citation.start_line &&
            existing.end_line === citation.end_line,
        );
        return duplicate ? claim : { ...claim, citations: [...claim.citations, citation] };
      }),
    );
    setResult(null);
  };

  const removeCitation = (key: number, index: number) => {
    setClaims((current) =>
      current.map((claim) =>
        claim.key === key
          ? { ...claim, citations: claim.citations.filter((_, at) => at !== index) }
          : claim,
      ),
    );
    setClaimNote(null);
    setResult(null);
    focusHeading();
  };

  const blocker = useMemo(() => {
    // The page already states why at the top; say only that this waits on it.
    if (unavailable) return "Export is waiting on the status note at the top of the page.";
    if (files.length === 0) return "Add at least one text or Markdown file.";
    if (filledClaims.length === 0) return "Write at least one claim.";
    return null;
  }, [unavailable, files.length, filledClaims.length]);

  const generate = async () => {
    if (blocker || running) return;
    const release = beginExport();
    if (!release) return;
    setRunning(true);
    setRunError(null);
    try {
      const payload = {
        enabled_capabilities: capabilityNames,
        artifact_tags_csv: "BINDER",
        control_families_csv: "Traceability",
        sources: files.map((file) => ({ file_name: file.file_name, text: file.text })),
        claims: filledClaims.map((claim) => ({
          text: claim.text,
          citations: claim.citations,
        })),
      };
      const exported = await invoke<BinderResult>("generate_evidence_binder", { input: payload });
      setResult(exported);
    } catch (error) {
      setRunError(String(error));
      setResult(null);
    } finally {
      setRunning(false);
      release();
    }
  };

  return (
    <section className="binder" aria-labelledby="binder-heading">
      <h2 id="binder-heading" ref={headingRef} tabIndex={-1}>
        Evidence binder
      </h2>
      <p>
        Load up to {MAX_BINDER_FILES} text or Markdown files, write claims, and attach the lines
        that support each claim. The export holds one page: choose a claim and it opens the lines it
        cites. A claim with no lines is listed as unsupported, never as a strict claim.
      </p>

      <fieldset className="binder-editing" disabled={running}>
        <div className="binder-block">
          <label htmlFor="binder-files">Files</label>
          <input
            id="binder-files"
            type="file"
            multiple
            accept=".txt,.md,.markdown,text/plain,text/markdown"
            onChange={(event) => {
              void addFiles(event.target.files);
              event.target.value = "";
            }}
          />
          {fileError && (
            <p className="error" role="alert">
              {fileError}
            </p>
          )}
          {files.length === 0 ? (
            <p className="meta">
              No files yet. The export will carry the full text of every file you add, so add only
              files you are willing to put in the bundle.
            </p>
          ) : (
            <>
              <p className="meta">
                These files, in full, will be inside the exported bundle ({files.length} of{" "}
                {MAX_BINDER_FILES}):
              </p>
              <ul className="binder-files" aria-label="Files that will be exported">
                {files.map((file) => (
                  <li key={file.file_name}>
                    <span>
                      {file.file_name}{" "}
                      <span className="meta">
                        {file.lines.length} lines, {file.bytes.toLocaleString()} bytes
                      </span>
                    </span>
                    <button
                      type="button"
                      className="quiet"
                      aria-label={`Remove ${file.file_name}`}
                      onClick={() => removeFile(file.file_name)}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>

        <div className="binder-block">
          <h3>Claims</h3>
          <ol className="binder-claims">
            {claims.map((claim, index) => (
              <li key={claim.key}>
                <label htmlFor={`binder-claim-${claim.key}`}>Claim {index + 1}</label>
                <textarea
                  id={`binder-claim-${claim.key}`}
                  rows={2}
                  maxLength={MAX_CLAIM_CHARS}
                  value={claim.text}
                  onChange={(event) => updateClaim(claim.key, event.target.value)}
                />
                {claim.text.trim().length > 0 && claim.citations.length === 0 && (
                  <p className="binder-nosupport">
                    No supporting lines yet. This claim will be listed as unsupported.
                  </p>
                )}
                {claim.citations.length > 0 && (
                  <ul className="binder-cites" aria-label={`Lines cited by claim ${index + 1}`}>
                    {claim.citations.map((citation, at) => (
                      <li key={`${citation.file_name}-${citation.start_line}-${citation.end_line}`}>
                        {citation.file_name},{" "}
                        {describeRange({ start: citation.start_line, end: citation.end_line })}
                        <button
                          type="button"
                          className="quiet"
                          aria-label={`Remove ${citation.file_name} ${describeRange({
                            start: citation.start_line,
                            end: citation.end_line,
                          })} from claim ${index + 1}`}
                          onClick={() => removeCitation(claim.key, at)}
                        >
                          Remove
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
                <button type="button" className="quiet" onClick={() => removeClaim(claim.key)}>
                  Remove claim {index + 1}
                </button>
              </li>
            ))}
          </ol>
          <button type="button" disabled={claims.length >= MAX_BINDER_CLAIMS} onClick={addClaim}>
            Add a claim
          </button>
          {claimNote && (
            <p className="error" role="alert">
              {claimNote}
            </p>
          )}
        </div>

        <div className="binder-block">
          <h3>Pick supporting lines</h3>
          {!viewer ? (
            <p className="meta">Add a file to choose lines from it.</p>
          ) : (
            <>
              <div className="row">
                <label htmlFor="binder-viewer">File</label>
                <select
                  id="binder-viewer"
                  value={viewer.file_name}
                  onChange={(event) => chooseViewer(event.target.value)}
                >
                  {files.map((file) => (
                    <option key={file.file_name} value={file.file_name}>
                      {file.file_name}
                    </option>
                  ))}
                </select>
              </div>
              <p className="meta" id="binder-line-help">
                Click a line to select it. Shift and click, or Shift and the arrow keys, extends the
                selection. Arrow keys move between lines; Enter or Space selects.
              </p>
              <LineList
                file={viewer}
                selection={selection}
                focusLine={focusLine}
                lineRefs={lineRefs}
                onPick={onPick}
                onKeyDown={onLineKeyDown}
              />
              <div className="row">
                <label htmlFor="binder-target">Attach to</label>
                <select
                  id="binder-target"
                  value={activeClaimKey}
                  onChange={(event) => setTargetClaim(Number(event.target.value))}
                >
                  {claims.map((claim, index) => (
                    <option key={claim.key} value={claim.key}>
                      {`Claim ${index + 1}${claim.text.trim() ? `: ${claim.text.trim().slice(0, 40)}` : ""}`}
                    </option>
                  ))}
                </select>
                <button type="button" disabled={!selection} onClick={attach}>
                  {selection ? `Attach ${describeRange(selection)}` : "Select lines to attach"}
                </button>
              </div>
            </>
          )}
        </div>
      </fieldset>

      <p className="meta" role="status" aria-live="polite">
        {filledClaims.length === 0
          ? "No claims written yet."
          : `${supportedCount} ${supportedCount === 1 ? "claim has" : "claims have"} supporting lines. ${unsupportedCount} will be listed as unsupported.`}
      </p>
      <button
        type="button"
        disabled={Boolean(blocker) || running}
        aria-describedby={blocker ? "binder-blocker" : undefined}
        onClick={generate}
      >
        {running ? "Generating binder…" : "Generate binder bundle"}
      </button>
      {blocker && (
        <p id="binder-blocker" className="meta">
          {blocker}
        </p>
      )}
      {runError && (
        <p className="error" role="alert">
          Binder export failed: {runError}
        </p>
      )}
      {result && (
        <div className="result" role="status" aria-live="polite" aria-atomic="true">
          <p>
            Export status: <StatusBadge status={result.status} />
          </p>
          <p>Bundle path: {result.bundle_path}</p>
          <p>Bundle SHA-256: {result.bundle_sha256}</p>
          <p>
            Missing controls:{" "}
            {result.missing_control_ids.length > 0 ? result.missing_control_ids.join(", ") : "None"}
          </p>
          <p>
            Unzip the bundle and open exports/evidenceos/attachments/binder.html in a browser. It
            works offline.
          </p>
          <EvidenceAuthorityNotice authority={result.evidence_authority} />
        </div>
      )}
    </section>
  );
}
