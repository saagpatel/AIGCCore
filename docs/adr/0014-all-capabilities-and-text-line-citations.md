# 0014. All Capabilities and Text Line Citations

## Status

Accepted — 2026-12-24

## Context

Two parts of an EvidenceOS export said more, or less, than they showed.

- Choosing "ALL" in the form sent an empty capability list. The export command turned an empty list into the Traceability capability alone, while the control library reads an empty list as all six. The default form therefore reported only one control and could never list the controls that had no evidence.
- Every citation was written as a PDF text span on page 0, characters 0 to 30, with the hash of the raw input. The pasted text is not a PDF and the range was not a real place in it. The Phase 2.5 lock addendum (section 5.3) already defines `TEXT_LINE_RANGE_V1` for plain text, but only says "normalized full text" without defining the normalization.

## Decision

`pack_version` for the EvidenceOS pack is `1.1.0`. `bundle_version` stays `1.1.0` (ADR 0012); the two numbers are separate.

- An empty `enabled_capabilities` list reaches the control library and means all six capabilities. The export command no longer narrows it. The desktop form sends all six names for ALL so the request states what it covers.
- A claim over pasted text is cited as `TEXT_LINE_RANGE_V1` with `start_line`, `end_line` and `text_sha256`.
  - Lines are 1-based and inclusive.
  - Text is normalized by turning `\r\n` and lone `\r` into `\n`. Nothing is trimmed and no Unicode form is changed. A final line break does not start another line, so an empty text has no lines.
  - `text_sha256` is the SHA-256 of the normalized text, not of the raw bytes. The input artifact keeps its raw-byte hash.
  - The command accepts an optional `citation_start_line` and `citation_end_line` pair. With neither, the claim cites every line. A range outside the text, a range that holds only blank lines, a half-given pair, or an empty text is refused before the export starts.
- The line helpers live in `aigc_core::evidenceos::text_lines` so the export and later validator checks count lines the same way.

## Consequences

- The untouched default form now lists exactly the controls that have no evidence: Access Control, Data Protection and Model Governance.
- A bundle with `pack_version: "1.0.0"` was written under the old meaning. Its empty-list export from the desktop command covered Traceability only and its citation locator was a placeholder. Readers must not treat it as an all-capabilities export or as a line citation. The validator still reads old bundles as it did before; this decision does not change how they are read.
- Callers that sent an empty list to get the Traceability control now get six controls and a longer missing-evidence list. They should send `["Traceability"]`.
- A control family label that is not one of the six library families (for example `Data Protection` for `DataProtection`) is refused, so a misspelling cannot report a control as having no evidence.
- The export no longer writes the path of the running program into `run_manifest.json` (only its file name; the program hash identifies it), and the `EXPORT_COMPLETED` audit line names the archive by file name, as the taxonomy says, not by its folder.
- A capability name that is not in the control library is refused, including when it sits beside valid names. Before, unknown names in a mixed list were dropped without notice.
- The `output_claim_locator` that points into `evidence_narrative.md` carries the hash of the whole normalized narrative, as the addendum asks. The first `1.1.0` packs carried the hash of the claim text alone, so a check of this hash fails on them although nobody changed them. `pack_version` does not tell the two apart; `core_build` in `BUNDLE_INFO.json` does, and so does the version of the `narrative_md` template in `templates_used.json`, which went from 1.0.0 to 1.1.0.
- The run id and input fingerprint still come from the artifact alone. Two exports of the same text that cite different lines, or map different capabilities, share a run id although their citation and mapping files differ. This predates the decision and is unchanged here.
- A redaction cannot yet cover a line citation: the validator's text-span rule knows PDF character positions only. A line citation over text tagged PII, PHI, PCI or SECRET therefore still fails the redaction gate, as before. Supporting it needs the cited text to travel with the bundle.
- The validator does not yet check that a cited range exists in carried source text. Source text is not in the bundle, only its hash. That check needs the text to travel with the bundle and is a separate decision.

## Alternatives Considered

- Keep the empty-list special case and have the form send six names. Rejected because any other caller sending an empty list would still silently get one control.
- Leave the old PDF-span locator in place and only fix the range. Rejected because a PDF span names pages and characters that pasted text does not have.
- Change `bundle_version` instead of `pack_version`. Rejected because the bundle layout did not change; the pack's meaning did.
