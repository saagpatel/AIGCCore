# AIGCCore

[![Rust](https://img.shields.io/badge/Rust-dea584?style=flat-square&logo=rust&logoColor=white)](#) [![TypeScript](https://img.shields.io/badge/TypeScript-3178c6?style=flat-square&logo=typescript&logoColor=white)](#) [![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](#)

> Offline-first governance, a hash-chained audit trail, and deterministic artifact serialization.

AIGCCore is a local-first governance and audit kernel for privacy-first desktop AI applications, with EvidenceOS as its sole pack. EvidenceOS maps evidence to capability-based controls and produces citation-grounded exports through the kernel's deterministic bundle and audit pipeline. The scope decision is recorded in [ADR 0011](docs/adr/0011-scope-kernel-and-evidenceos.md).

## Features

- **Offline-by-default enforcement** — EvidenceOS exports run locally. The webview configuration sets `connect-src 'self'`, and adapter endpoints must use literal IPv4 loopback addresses or `::1`.
- **Deterministic outputs** — canonical JSON and ZIP serialization are deterministic for identical bundle contents; runtime audit timestamps can change complete bundle hashes between runs
- **Hash-chained audit trail** — recorded audit events are canonicalized and hash-chained; local verification detects edits inconsistent with the stored hash chain without an external service
- **Evidence Bundle v1 exports** — each ZIP contains the generated deliverables, input and output hashes, run metadata, and audit log for local verification
- **Eval gates** — stable-ID quality and security correctness gates run before any bundle export is finalized
- **Fuzz/property tests** — a cargo-fuzz target exercises the Rust authority-integrity loopback policy boundary; fast-check property tests cover the UI request handoff before Rust validation

## OpenSSF Best Practices

AIGCCore is preparing OpenSSF Best Practices badge registration. The registration
plan and closure criteria live in [`docs/openssf-best-practices.md`](docs/openssf-best-practices.md).

## Setup

### Prerequisites

- Rust **1.97.1**, pinned in `rust-toolchain.toml` with rustfmt and Clippy
  (install [rustup](https://rustup.rs); Cargo selects the pin automatically).
- Node.js **26.11.1**, pinned in `.node-version`; the supported major is 26.
- pnpm **11.28.5**, pinned by `packageManager` in `package.json`.
- Make and the [Tauri platform prerequisites](https://tauri.app/start/prerequisites/)
  for macOS, Windows, or Linux. On Windows, run Make with a POSIX shell available.

From the repository root, run setup and checks with network access to download
dependencies and Chromium:

```bash
make setup && make check
```

`make setup` uses only frozen pnpm installs. `make check` checks Rust formatting
and Clippy, lint/typecheck, Rust and JS tests, authority integrity, integration
gates, and UI regression without rewriting source or lockfiles. `make test`
runs just the tests. On macOS and Linux, `make build` builds the desktop app.
On Windows, run `pnpm exec tauri build` from the repository root. Native platform
dependencies must be installed first; Linux browser hosts may additionally need
`pnpm exec playwright install-deps chromium`.

### Usage

For fixture tests, static checks, and the full CI verification lane, see
[Contributing: verification](CONTRIBUTING.md#verification). Release and cleanup
commands below are separate operations, not verification prerequisites.

```bash
# Development mode
pnpm dev

# Low-disk development mode
pnpm lean:dev

# Run tests
pnpm test

# Optional fuzzer example for x86-64 or ARM64 Unix
# Requires nightly Rust and a C++17-capable compiler.
cargo install cargo-fuzz
cargo +nightly fuzz run authority_integrity_loopback

# Desktop build on macOS (.app) or Linux
pnpm build

# Desktop build on Windows
pnpm exec tauri build

# Production macOS direct-distribution release
pnpm release:macos

# Clean heavy build artifacts
pnpm clean:heavy
```

`pnpm release:macos` is the only production macOS distribution path. It
requires a usable Developer ID identity plus complete Apple notarization
credentials, builds the app in a temporary Cargo target by default,
normalizes unsafe extended attributes, packages a metadata-clean DMG, mounts
the image to verify the embedded app, and requires Gatekeeper and stapled-ticket
validation. The multi-platform release workflow uses this path for macOS;
Windows and Linux jobs currently prove packaging and checksums, not platform
signing.

AIGCCore does not currently claim an in-app Tauri updater, automatic upgrade,
downgrade, or rollback channel. A rollback is a manual reinstall of a separately
qualified prior artifact and requires its own execution receipt.

### Lighthouse

Build the UI with `pnpm build:ui`, then run `pnpm exec lhci autorun`.
Lighthouse writes reports to `.lighthouseci/`. In GitHub Actions, download
them from the workflow run’s `lighthouse-reports` artifact.

To publish a temporary public link, set the upload target for that run.

```bash
LHCI_UPLOAD__TARGET=temporary-public-storage pnpm exec lhci autorun
```

## Status

Active infrastructure development is focused on the governance kernel and its sole
pack, EvidenceOS. The Rust core owns governance logic, audit canonicalization,
hash chaining, determinism enforcement, and bundle assembly.

### Stack

| Layer          | Technology                                                                                             |
| -------------- | ------------------------------------------------------------------------------------------------------ |
| Desktop shell  | Tauri 2.12                                                                                             |
| Core logic     | Rust (aes-gcm, sha2, serde)                                                                            |
| UI             | React 19.3 + TypeScript 6.0                                                                            |
| Build          | Vite 8.3                                                                                               |
| Storage        | Vault library in the core crate (SQLite bytes and blob artifacts); the desktop app does not use it yet |
| Cryptography   | AES-256-GCM, XChaCha20-Poly1305, SHA-256                                                               |
| Audit chaining | Custom hash-chain canonicalization (Rust)                                                              |

### Known risks

- Any online capability must remain explicitly gated and allowlisted.
- Audit canonicalization and hash chaining must remain deterministic.
- Evidence Bundle v1 validity requires the validator checklist to pass.
- The React frontend must use the Tauri command surface to modify audit state.
- Desktop builds regenerate the tracked Tauri permission schemas from the locked
  dependencies. CI checks that this deterministic regeneration leaves no diff.

### Next steps

Keep future work focused on deterministic bundle validation, audit-chain integrity,
and offline enforcement. pnpm 11, React 19, Vite 8, Vitest 5, Playwright 1.64,
and Tauri 2.12 now define the frontend and desktop dependency baseline.

## Architecture

The Rust `aigc_core` crate in `core/` is the single source of truth for all governance logic — audit event canonicalization, hash chaining, determinism enforcement, and bundle assembly. It has no network access; any adapter that needs to call a local model does so only through the allowlisted loopback adapter interface defined in Annex B. The Tauri shell exposes a minimal [command surface](docs/command-surface.md) to the React frontend; the frontend cannot directly modify audit state. `src-tauri/src/lib.rs` wires the app, `commands/` owns the entry points, and `export/` owns the EvidenceOS bundle path. Evidence bundles are assembled by `EvidenceBundleBuilder` in the Rust core; `RunManager` runs eval gates and v3 bundle validation before finalizing exports. The `bundle_validator` tool validates existing ZIPs and reports results; bundle ZIPs are SHA-256 hashed, without cryptographic signatures.

## License

MIT
