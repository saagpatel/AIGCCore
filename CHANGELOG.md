# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Summary (planned 0.2.0; no tag or release)

- Summarize waves 1–5: consolidate the product around the governance kernel and EvidenceOS, retain truthful validated bundle exports, harden integrity and deterministic contracts, and refresh the frontend toolchain and setup documentation.

### Changed (breaking)

- `generate_evidenceos_artifacts` rejects CR or LF in `artifact_id`, `artifact_sha256`, citation `artifact_id` and `claim_id` instead of rewriting them.
- `render_evidence_index_pdf` takes the run ID used for the PDF document IDs.
- Eval reports from earlier builds fail `CHK.EVAL.REPORT_AND_GATES`: `DETERMINISM.PDF_CAPABLE_V1` now lists the evidence index CSV, policy snapshot and `BUNDLE_INFO.json` as evidence.
- EvidenceOS PDF indexes from earlier renderers fail the current byte-for-byte rebuild check.
- Vault layout: data lives in `generations/<name>/` with `meta/active_generation` as the commit point. Flat-layout vaults still open and migrate on their first key rotation.
- `VaultStorage::write_blob` refuses to overwrite an existing blob.
- `VaultStorage::create` refuses to create over an existing vault, and on macOS no longer falls back to a file key when the Keychain fails.
- Key rotation requires that no other instance has the vault open (`VAULT_IN_USE`).
- Blob IDs, pack IDs and deliverable paths are validated; absolute paths, `..` and symlinked parents are rejected.
- Exported ZIPs are created with mode 0600 on unix.

### Fixed

- EvidenceOS indexes paginate and wrap, and the PDF determinism gate checks bundled bytes and artifact IDs against the evidence index CSV.
- Deterministic evidence index PDFs use epoch dates, run-derived IDs, and pinned Helvetica metrics. The gate compares both rebuilds incrementally, checks artifact IDs as separate fields, and rejects CSVs over 50,000 rows or 8 MiB. The Helvetica font carries a `/FontDescriptor` with its widths, and artifact IDs are shown injectively (`%XX` for characters the PDF cannot display). Text deliverables normalize display-text line endings to LF.
- Rotating a flat-layout vault no longer fails with "File name too long".
- Audit appends are single writes, and opening a log takes a shared lock and never truncates.
- ZIP validation bounds decompression by actual bytes read, not declared sizes.
- Build provenance no longer stamps a clean revision on a binary built from a dirty tree.
- A failed executable hash is no longer cached for the process lifetime.

## [0.1.0] - 2026-03-24

### Added

- Close out phases 4 and 5 hardening
- Begin phase 4–7 implementation scaffolding
- HealthcareOS Pack: clinical documentation workflow with consent validation
- FinanceOS Pack: financial analysis, exception detection, dual-template reporting
- IncidentOS Pack: log analysis, timeline reconstruction, dual-template rendering
- RedlineOS Pack: extraction, segmentation, risk assessment, and rendering
- EvidenceOS: complete phase 3 pack implementation
- Core: implement phase 2 governance baseline
- Codex reliability gate workflow
- CodeQL analysis workflow configuration
- Comprehensive review and validation report for all phases

### Fixed

- Restore Windows icon packaging and closeout evidence
- Remove duplicate TruffleHog fail flag
- Avoid Unix checksum self-hash artifact
- Prevent Windows checksum self-hash file lock
- Include Windows ico in Tauri bundle icons
- Resolve policy diff base for main/master repos
- Add Windows icon resource and unblock Windows and Linux release gates
- Correct release metadata parsing delimiter
- Address EvidenceOS phase 3 follow-up risks
- Use a valid Trivy action tag and repair Codex security workflow

### Changed

- Align agent communication contract labels
- Capture glib remediation execution blocker
- Close phase 5 follow-up artifacts and remaining phase completion items
- Refresh v0.1.0 evidence packet
- Make CodeQL advanced workflow manual-only
- Phase 5 closeout and evidence sync
- Harden phase 3 artifact contract
- Bootstrap tests and docs defaults
- Prune legacy docs and fix Tauri redline export
- Bump flatted dependency
