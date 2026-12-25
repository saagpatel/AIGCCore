# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Summary (planned 0.2.0; no tag or release)

- Summarize waves 1–5: consolidate the product around the governance kernel and EvidenceOS, retain truthful validated bundle exports, harden integrity and deterministic contracts, and refresh the frontend toolchain and setup documentation.

### Changed (breaking)

- Vault layout: data lives in `generations/<name>/` with `meta/active_generation` as the commit point. Flat-layout vaults still open and migrate on their first key rotation.
- `VaultStorage::write_blob` refuses to overwrite an existing blob.
- `VaultStorage::create` refuses to create over an existing vault, and on macOS no longer falls back to a file key when the Keychain fails.
- Key rotation requires that no other instance has the vault open (`VAULT_IN_USE`).
- Blob IDs, pack IDs and deliverable paths are validated; absolute paths, `..` and symlinked parents are rejected.
- Exported ZIPs are created with mode 0600 on unix.

### Fixed

- Exporting with "ALL" capabilities now covers all six controls instead of Traceability alone, so the default form can list the controls with no evidence. The pack version is 1.1.0 (ADR 0014).
- The export records only the program's file name, and the `EXPORT_COMPLETED` audit line only the archive's file name, instead of full paths. A misspelled control family and a citation of only blank lines are refused.
- A control family field with only commas in it is refused instead of being read as Traceability.
- A claim over pasted text is cited by `TEXT_LINE_RANGE_V1` with real line numbers and the hash of the normalized text, not a placeholder PDF span.
- The evidence index PDF shows every row: it starts new pages and wraps long rows instead of running off the page, and shows characters outside the PDF font encoding (WinAnsi) as code points. `DETERMINISM.PDF_CAPABLE_V1` now reads the PDFs in a bundle instead of always reporting "not applicable".
- A claim's place in `evidence_narrative.md` carries the hash of the whole normalized narrative, as the lock addendum asks, not of the claim text alone, and a lone `\r` in a claim no longer shifts the line numbers behind it. Development packs carry the old hash.
- `CHK.ARTIFACT_HASHES.VERIFY` no longer passes when `artifact_hashes.csv` is empty or misses a row. Every manifest input and output needs exactly one row with the same hash and size, and every file under `exports/` needs a row. Every deliverable must be a manifest output, and `artifact_list.json` must name the same inputs. Duplicate rows and unknown input export profiles are refused.
- The export writes an `ARTIFACT_INGESTED` audit event for the pasted text, and the validator requires a matching event for each input. Bundles stamped 1.1.0 that an earlier development build wrote without the event now fail; export them again. Bundles before 1.1.0 stay inspectable.
- An `INCLUDE_INPUT_BYTES` bundle must hold the recorded bytes of every input, and a `HASH_ONLY` bundle must not hold files under `inputs_snapshot/artifacts/`. Before, the profile could promise bytes that were missing or different.
- The validator refuses archives with two entries of one name (`DUPLICATE_ENTRY_NAME`) or with names that are absolute or hold a backslash, an empty part, `.` or `..` (`UNSAFE_ENTRY_NAME`).
- A `|`, a backslash or a line break in a title or tag no longer moves the cells of the Markdown evidence index into the wrong columns.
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
