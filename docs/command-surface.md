# Local Command Surface

AIGCCore exposes the governance kernel and EvidenceOS only. The app is wired in
`src-tauri/src/lib.rs`; commands live in `src-tauri/src/commands/`, and the
EvidenceOS bundle path lives in `src-tauri/src/export/`. Invocations use
`invoke(command, arguments)`; these are local IPC commands, not HTTP endpoints.
The documentation contract is `openapi/openapi.generated.json`. Despite its
filename, this contract is hand-maintained; no generator is defined in the repo.
Rust DTO serialization is checked against its network schemas by a Cargo test
using Ajv (run `pnpm install --frozen-lockfile` before Rust tests).

## Command: `get_network_snapshot`

Purpose: Return the current command's network posture declaration. No arguments.
Implementation: `commands/network.rs`.

Response:

```json
{
  "network_mode": "OFFLINE",
  "proof_level": "OFFLINE_STRICT",
  "proof_source": "POLICY_DECLARATION",
  "ui_remote_fetch_disabled": true
}
```

`POLICY_DECLARATION` means this response reports the enforced offline policy;
it does not report a network measurement. This command reports policy only.
The bundle network snapshot separately records `adapter_endpoints` as objects
with `endpoint`, `is_loopback`, and an optional `validation_error`; its list is
empty when no adapter ran.

## Command: `list_control_library`

Purpose: Return EvidenceOS controls for the requested capabilities. An omitted,
null, or empty `enabledCapabilities` returns all controls. The argument key uses
Tauri's default camelCase naming; nested serialized DTO fields use snake_case.
Implementation: `commands/evidenceos.rs`.

Request:

```json
{ "enabledCapabilities": ["Traceability"] }
```

Response entries have this shape (illustrative control identifier):

```json
[
  {
    "control_id": "CTRL_EXAMPLE",
    "title": "Example control",
    "capability": "Traceability",
    "control_family": "Traceability",
    "description": "Example control description."
  }
]
```

## Command: `generate_evidenceos_bundle`

Purpose: Run EvidenceOS capability mapping and strict-citation export through
the kernel pipeline. Implementation: `commands/evidenceos.rs` delegates to
`export/mod.rs`. The six base input fields are required by the serialized DTO;
`artifact_sha256`, `citation_start_line` and `citation_end_line` are optional.

Request:

```json
{
  "input": {
    "enabled_capabilities": ["Traceability"],
    "artifact_title": "Controlled evidence",
    "artifact_body": "Bounded local evidence",
    "artifact_sha256": "a73e5152bf4d84940a7f0e552bbf99478b5e6882c74f89ac804cd3e4af0ad1e2",
    "artifact_tags_csv": "OPS,NETWORK",
    "control_families_csv": "Traceability",
    "claim_text": "The controlled bundle path was exercised.",
    "citation_start_line": 1,
    "citation_end_line": 1
  }
}
```

`enabled_capabilities` lists the capability names to map. An empty list means
all six capabilities, not one. The desktop form sends all six names when "ALL"
is chosen. A name that is not in the control library is rejected, also beside valid names.

The claim is cited as `TEXT_LINE_RANGE_V1`: `start_line` and `end_line`
(1-based, inclusive) plus `text_sha256`, the SHA-256 of the normalized text.
Normalization turns `\r\n` and lone `\r` into `\n` and changes nothing else;
a final line break does not start another line. `citation_start_line` and
`citation_end_line` are optional and come as a pair. With neither, the claim
cites every line of `artifact_body`. A range that is past the last line, a range of
only blank lines, or an empty body (which has no lines), is rejected before the
export starts. `control_families_csv` names must be library families
(`AccessControl`, `Auditability`, `DataProtection`, `NetworkGovernance`,
`ModelGovernance`, `Traceability`); another name is rejected.

`artifact_sha256`, when present, must be the lowercase SHA-256 of the exact
UTF-8 bytes of `artifact_body`, including an empty body as zero bytes. The
backend rejects malformed digests and digests that do not match. If omitted,
the backend computes the digest from those exact bytes; it does not substitute
fallback text or bytes.

Invalid requests include both a malformed digest and a well-formed digest for
different payload bytes:

<!-- prettier-ignore -->
```json
{"input":{"enabled_capabilities":["Traceability"],"artifact_title":"Example","artifact_body":"Bounded local evidence","artifact_sha256":"demo_sha256","artifact_tags_csv":"OPS","control_families_csv":"Traceability","claim_text":"Example claim"}}
```

<!-- prettier-ignore -->
```json
{"input":{"enabled_capabilities":["Traceability"],"artifact_title":"Example","artifact_body":"Bounded local evidence","artifact_sha256":"0000000000000000000000000000000000000000000000000000000000000000","artifact_tags_csv":"OPS","control_families_csv":"Traceability","claim_text":"Example claim"}}
```

Both invocations reject with a command error. The first digest fails format
validation; the second does not match the payload bytes.

Successful response fields:

- `status`: `COMPLETED` (other export outcomes become command errors).
- `bundle_path`: path to the exported ZIP.
- `bundle_sha256`: SHA-256 of the ZIP bytes.
- `missing_control_ids`: array of controls without mapped evidence.
- `encryption_at_rest`: whether this exported run actually used at-rest
  encryption.
- `model_used`: whether model inference ran in this exported run.
- `evidence_authority`: the `EVIDENCE_AUTHORITY_V1` object bound into the final
  run manifest, including producer, executable/arguments/environment/audit
  digests, timestamps, tools, effects, state scope, and permitted/prohibited
  downstream claims. See `core/src/evidence_bundle/authority.rs` for the contract.

The exported archive uses `bundle_version: "1.1.0"` and `pack_version: "1.1.0"`.
Packs written before the all-capabilities and line-citation change carry
`pack_version: "1.0.0"` and are read as they were written; see
`docs/adr/0014-all-capabilities-and-text-line-citations.md`.
Its snapshots report `encryption_at_rest: false` with no algorithm and `model_snapshot.json: null`
when the EvidenceOS run uses neither vault encryption nor model inference;
`network_snapshot.adapter_endpoints` is empty in the same no-adapter case.
The run manifest has an empty `model_calls` array. Build metadata identifies
the package version and compiled source revision. Older archives remain
inspectable but validators label their truth status `LEGACY_UNVERIFIABLE`.
The network snapshot's `POLICY_DECLARATION` describes enforced offline policy;
the export records no network measurement or blocked request.

Failures reject the invocation with a string. They do not return a demo-pack
status/error-code object. An export blocked by policy also rejects; there is no
successful response until the kernel export outcome is `COMPLETED`.

The UI checks required non-empty fields. The backend hashes the body exactly as
received and does not replace its bytes with fallback content. An empty body can
be hashed but has no line to cite, so it cannot be exported. This archive export uses
`CONTROLLED / LOCAL_ARTIFACT_EXPORT`; `CONTROL_SIMULATION` is reserved for
actual control-simulation runs. The local export records no blocked-egress
event or network measurement. Its required audit `vault_id` is a logical
namespace derived from run input identity and does not mean vault storage was
used. The authority receipt cannot authorize live execution or production
authority.

## Test-only command: `authority_integrity_probe_adapter`

Purpose: Exercise the source-owned Tauri IPC dispatcher through the production
loopback adapter policy to a run-owned socket-attempt sensor.

Availability: The command is registered only when the
`authority-integrity-test-hooks` Cargo feature is enabled. Production builds do
not enable the feature or expose this command.

Request:

```json
{
  "input": {
    "endpoint": "http://127.0.0.1:<run-owned-port>"
  }
}
```

Response:

```json
{
  "adapter_id": "authority-integrity-probe",
  "endpoint": "http://127.0.0.1:<run-owned-port>",
  "dependency_path_reached": true
}
```

The feature-enabled Rust test proves the Tauri IPC-to-adapter-dependency path.
The TypeScript invocation envelope is covered separately by
`src/ui/authorityIntegrity.spec.ts`; there is no single cross-language test from
executing frontend code through the dependency sensor, so this evidence does
not claim a frontend-to-dependency `FULL_PATH` result.

## Command: `generate_evidence_binder`

Purpose: export several text or Markdown files and the claims that cite their
lines as one bundle with a clickable page. Implementation:
`commands/evidenceos.rs` delegates to `export/mod.rs`, which shares its pipeline
with `generate_evidenceos_bundle`.

Request:

```json
{
  "input": {
    "enabled_capabilities": [],
    "artifact_tags_csv": "ESSAY",
    "control_families_csv": "Traceability",
    "sources": [{ "file_name": "notes.md", "text": "first line\nsecond line" }],
    "claims": [
      {
        "text": "The second line exists.",
        "citations": [{ "file_name": "notes.md", "start_line": 2, "end_line": 2 }]
      },
      { "text": "A claim nothing backs.", "citations": [] }
    ]
  }
}
```

Limits: 1 to 12 files, each at most 1,000,000 bytes and 4,000,000 bytes in all;
names end in `.txt`, `.md` or `.markdown` and are unique; no file may be
empty or hold a NUL character. 1 to 200 claims, each at most 4,000 characters
and 20 citations. A citation must name a loaded file and a range that exists in
it and holds some text (1-based, inclusive, after line endings are normalized). A bad request is
rejected before anything is written. The response is the same as for
`generate_evidenceos_bundle`.

The bundle differs from the single-text export in these ways:

- `inputs_snapshot/policy_snapshot.json` records
  `export_profile.inputs: "INCLUDE_INPUT_BYTES"`, and each file is carried at
  `inputs_snapshot/artifacts/<artifact_id>/bytes`. Anyone who opens the bundle
  can read the full text of every file, so the desktop form lists the files
  before export.
- `exports/evidenceos/attachments/sources_manifest.json` maps each
  `artifact_id` to its file name, path, SHA-256, byte count and line count.
- Claims with at least one citation are the strict claims (`C0001`, ...) in
  `citations_map.json` and the narrative. Claims with none are listed in
  `exports/evidenceos/attachments/unsupported_claims.json` (`U0001`, ...) and
  on the page, and are never exported as strict claims.
- `exports/evidenceos/attachments/binder.html` is one page with no script and
  no network loads. Choosing a claim jumps to the first cited line, and the
  cited lines are highlighted in browsers that support `:has()`.
- The bundle validator re-reads every carried file. Each must be listed in the
  manifest and the run manifest at its own `inputs_snapshot/artifacts/` path
  and match both hashes. A text line citation fails if its file is missing or
  changed, its range does not exist or holds only blank lines, or its hash does not match the normalized
  text. Only the citations into a changed file fail.

See `docs/adr/0015-evidence-binder.md`.
