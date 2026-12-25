use aigc_core::audit::event::{Actor, AuditEvent};
use aigc_core::audit::log::AuditLog;
use aigc_core::determinism::json_canonical;
use aigc_core::determinism::run_id::sha256_hex;
use aigc_core::error::CoreResult;
use aigc_core::eval::runner::EvalRunner;
use aigc_core::evidence_bundle::artifact_hashes::{render_artifact_hashes_csv, ArtifactHashRow};
use aigc_core::evidence_bundle::authority::EvidenceAuthorityManifest;
use aigc_core::evidence_bundle::builder::EvidenceBundleBuilder;
use aigc_core::evidence_bundle::schemas::*;
use aigc_core::evidenceos::model::{CitationInput, EvidenceItem, NarrativeClaimInput};
use aigc_core::evidenceos::render::{
    render_evidence_index_csv, render_evidence_index_markdown, render_evidence_index_pdf,
};
use aigc_core::evidenceos::text_lines::{text_line_locator, TEXT_LINE_RANGE_V1};
use aigc_core::evidenceos::workflow::{generate_evidenceos_artifacts, EvidenceOsRequest};
use aigc_core::policy::network_snapshot::{NetworkProofSource, NetworkSnapshot};
use aigc_core::policy::types::{InputExportProfile, NetworkMode, PolicyMode, ProofLevel};
use aigc_core::validator::{BundleValidator, ValidationSummary};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

fn test_authority(run_id: &str) -> EvidenceAuthorityManifest {
    EvidenceAuthorityManifest::controlled_simulation(
        run_id,
        "aigccore-test:evidenceos_pack",
        "test-revision",
        "test-executable",
        sha256_hex(b"test-executable"),
        sha256_hex(b"test-arguments"),
        sha256_hex(b"test-environment"),
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
    )
}

#[test]
fn evidenceos_bundle_validates_and_is_deterministic() {
    let temp = tempfile::tempdir().unwrap();
    let bundle_root_1 = temp.path().join("bundle_1");
    let bundle_root_2 = temp.path().join("bundle_2");
    let zip_1 = temp.path().join("bundle_1.zip");
    let zip_2 = temp.path().join("bundle_2.zip");

    let mut inputs_1 = make_inputs(&bundle_root_1).unwrap();
    let mut inputs_2 = make_inputs(&bundle_root_2).unwrap();
    inputs_2.audit_log_ndjson = inputs_2.audit_log_ndjson.replace('\n', "\r\n");

    EvidenceBundleBuilder::build_dir(&bundle_root_1, &inputs_1).unwrap();
    EvidenceBundleBuilder::build_zip(&bundle_root_1, &zip_1).unwrap();

    let eval = EvalRunner::new_v3().unwrap();
    let gates = eval.run_all_for_bundle(&zip_1, PolicyMode::STRICT).unwrap();
    let pdf_gate = gates
        .iter()
        .find(|gate| gate.gate_id == "DETERMINISM.PDF_CAPABLE_V1")
        .unwrap();
    assert_eq!(pdf_gate.result, "PASS", "{}", pdf_gate.message);
    let report = eval
        .report_from_results(&gates, PolicyMode::STRICT, &inputs_1.pack_id)
        .unwrap();
    inputs_1.run_manifest.eval.gate_status = report.overall_status.clone();
    inputs_1.eval_report = report.clone();
    inputs_2.run_manifest.eval.gate_status = report.overall_status.clone();
    inputs_2.eval_report = report;

    EvidenceBundleBuilder::build_dir(&bundle_root_1, &inputs_1).unwrap();
    EvidenceBundleBuilder::build_dir(&bundle_root_2, &inputs_2).unwrap();
    let hash_1 = EvidenceBundleBuilder::build_zip(&bundle_root_1, &zip_1).unwrap();
    let hash_2 = EvidenceBundleBuilder::build_zip(&bundle_root_2, &zip_2).unwrap();
    assert_eq!(hash_1, hash_2);

    // The validator does not check the pack version or the locator, so check them here.
    let citations_map: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle_root_1.join("exports/evidenceos/attachments/citations_map.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(citations_map["pack_version"], "1.1.0");
    let citation = &citations_map["claims"][0]["citations"][0];
    assert_eq!(citation["locator_type"], "TEXT_LINE_RANGE_V1");
    assert_eq!(
        citation["locator"],
        json!({
            "start_line": 1,
            "end_line": 1,
            "text_sha256": sha256_hex(b"evidence-input-bytes")
        })
    );

    let validator = BundleValidator::new_v3();
    let summary = validator.validate_zip(&zip_1, PolicyMode::STRICT).unwrap();
    assert_eq!(summary.overall, "PASS");
    assert!(gates
        .iter()
        .any(|g| g.gate_id == "EVIDENCEOS.OUTPUTS_PRESENT_V1" && g.result == "PASS"));
    assert!(gates
        .iter()
        .any(|g| g.gate_id == "EVIDENCEOS.MAPPING_REVIEW_PRESENT_V1" && g.result == "PASS"));
}

#[test]
fn legacy_stamps_are_inspectable_and_current_forged_claims_fail() {
    use aigc_core::adapters::pinning::{ModelSnapshot, PinningLevel};
    use aigc_core::policy::network_snapshot::AdapterEndpointSnapshot;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("bundle");
    let zip = temp.path().join("bundle.zip");
    let mut truthful = make_inputs(&root).unwrap();
    EvidenceBundleBuilder::build_dir(&root, &truthful).unwrap();
    EvidenceBundleBuilder::build_zip(&root, &zip).unwrap();
    let eval = EvalRunner::new_v3().unwrap();
    let gates = eval.run_all_for_bundle(&zip, PolicyMode::STRICT).unwrap();
    truthful.eval_report = eval
        .report_from_results(&gates, PolicyMode::STRICT, "evidenceos")
        .unwrap();
    let validate = |inputs: &EvidenceBundleInputs| {
        EvidenceBundleBuilder::build_dir(&root, inputs).unwrap();
        EvidenceBundleBuilder::build_zip(&root, &zip).unwrap();
        BundleValidator::new_v3()
            .validate_zip(&zip, PolicyMode::STRICT)
            .unwrap()
    };
    assert_eq!(validate(&truthful).overall, "PASS");

    let mut forged = truthful.clone();
    forged.model_snapshot = Some(ModelSnapshot {
        adapter_id: "local_adapter".into(),
        adapter_version: "1.0.0".into(),
        adapter_endpoint: "http://127.0.0.1:11434".into(),
        model_id: "model-a".into(),
        model_sha256: Some(sha256_hex(b"model-a")),
        pinning_level: PinningLevel::CRYPTO_PINNED,
    });
    let rejected = validate(&forged);
    assert_eq!(rejected.overall, "FAIL");
    assert_eq!(
        rejected.result_for_check("CHK.RUN.SNAPSHOT_CONSISTENCY").0,
        "FAIL"
    );

    forged.bundle_info.bundle_version = "1.0.0".into();
    forged.policy_snapshot.encryption_at_rest = true;
    forged.policy_snapshot.encryption_algorithm = Some("XCHACHA20_POLY1305".into());
    forged
        .network_snapshot
        .adapter_endpoints
        .push(AdapterEndpointSnapshot {
            endpoint: "http://127.0.0.1:11434".into(),
            is_loopback: true,
            validation_error: None,
        });
    let legacy = validate(&forged);
    assert_eq!(legacy.overall, "LEGACY_UNVERIFIABLE");
    assert_eq!(
        legacy.result_for_check("CHK.RUN.SNAPSHOT_CONSISTENCY").0,
        "FAIL"
    );
    assert_eq!(
        legacy
            .result_for_check("CHK.VAULT_CRYPTO.POLICY_SNAPSHOT")
            .0,
        "FAIL"
    );

    forged = truthful.clone();
    forged.run_manifest.inputs[0].sha256 = "demo_sha256".into();
    assert_eq!(validate(&forged).overall, "FAIL");
}

#[test]
fn placeholder_eval_report_is_rejected_by_final_validation() {
    let temp = tempfile::tempdir().unwrap();
    let bundle_root = temp.path().join("placeholder_eval_bundle");
    let bundle_zip = temp.path().join("placeholder_eval_bundle.zip");
    let inputs = make_inputs(&bundle_root).unwrap();

    EvidenceBundleBuilder::build_dir(&bundle_root, &inputs).unwrap();
    EvidenceBundleBuilder::build_zip(&bundle_root, &bundle_zip).unwrap();

    let summary = BundleValidator::new_v3()
        .validate_zip(&bundle_zip, PolicyMode::STRICT)
        .unwrap();
    let eval_check = summary
        .checks
        .iter()
        .find(|check| check.check_id == "CHK.EVAL.REPORT_AND_GATES")
        .expect("eval report check must be present");

    assert_eq!(eval_check.result, "FAIL");
    assert!(eval_check.message.contains("missing applicable gates"));
}

#[test]
fn final_validation_checks_every_declared_sha256_location() {
    use aigc_core::adapters::pinning::{ModelSnapshot, PinningLevel};
    use aigc_core::policy::network_snapshot::AdapterEndpointSnapshot;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("hash_bundle");
    let zip = temp.path().join("hash_bundle.zip");
    let mut inputs = make_inputs(&root).unwrap();
    inputs.model_snapshot = Some(ModelSnapshot {
        adapter_id: "test-adapter".into(),
        adapter_version: "1.0".into(),
        adapter_endpoint: "http://127.0.0.1:11434".into(),
        model_id: "test-model".into(),
        model_sha256: Some(sha256_hex(b"model")),
        pinning_level: PinningLevel::CRYPTO_PINNED,
    });
    inputs
        .network_snapshot
        .adapter_endpoints
        .push(AdapterEndpointSnapshot {
            endpoint: "http://127.0.0.1:11434".into(),
            is_loopback: true,
            validation_error: None,
        });
    inputs.run_manifest.model_calls.push(ModelCallSummary {
        call_id: "test-call".into(),
        model_id: "test-model".into(),
        adapter_version: "1.0".into(),
        status: "COMPLETED".into(),
        input_hash: sha256_hex(b"input"),
        output_hash: sha256_hex(b"output"),
    });
    EvidenceBundleBuilder::build_dir(&root, &inputs).unwrap();
    EvidenceBundleBuilder::build_zip(&root, &zip).unwrap();
    let eval = EvalRunner::new_v3().unwrap();
    let gates = eval.run_all_for_bundle(&zip, PolicyMode::STRICT).unwrap();
    inputs.eval_report = eval
        .report_from_results(&gates, PolicyMode::STRICT, "evidenceos")
        .unwrap();
    inputs.run_manifest.eval.gate_status = inputs.eval_report.overall_status.clone();

    let validate = |inputs: &EvidenceBundleInputs| {
        EvidenceBundleBuilder::build_dir(&root, inputs).unwrap();
        EvidenceBundleBuilder::build_zip(&root, &zip).unwrap();
        BundleValidator::new_v3()
            .validate_zip(&zip, PolicyMode::STRICT)
            .unwrap()
    };
    assert_eq!(validate(&inputs).overall, "PASS");
    for (path, pointer) in [
        ("run_manifest.json", "/inputs/0/sha256"),
        ("run_manifest.json", "/outputs/0/sha256"),
        ("run_manifest.json", "/model_calls/0/input_hash"),
        ("run_manifest.json", "/model_calls/0/output_hash"),
        ("inputs_snapshot/artifact_list.json", "/artifacts/0/sha256"),
        ("inputs_snapshot/model_snapshot.json", "/model_sha256"),
    ] {
        for malformed in [
            json!("demo_sha256"),
            json!("A".repeat(64)),
            json!("g".repeat(64)),
            json!("a".repeat(63)),
            json!("a".repeat(65)),
            json!(42),
            json!(null),
        ] {
            // Restore a fully valid archive before independently corrupting each declaration.
            assert_eq!(validate(&inputs).overall, "PASS");
            let json_path = root.join(path);
            let mut document: serde_json::Value =
                serde_json::from_slice(&fs::read(&json_path).unwrap()).unwrap();
            *document.pointer_mut(pointer).unwrap() = malformed;
            fs::write(&json_path, serde_json::to_vec(&document).unwrap()).unwrap();
            EvidenceBundleBuilder::build_zip(&root, &zip).unwrap();
            let rejected = BundleValidator::new_v3()
                .validate_zip(&zip, PolicyMode::STRICT)
                .unwrap();
            assert_eq!(rejected.overall, "FAIL", "{path}{pointer}");
            assert_eq!(
                rejected.result_for_check("CHK.ARTIFACT_HASHES.VERIFY").0,
                "FAIL",
                "{path}{pointer}"
            );
        }
    }
    inputs.model_snapshot.as_mut().unwrap().model_sha256 = None;
    inputs.model_snapshot.as_mut().unwrap().pinning_level = PinningLevel::VERSION_PINNED;
    assert_eq!(
        validate(&inputs).overall,
        "PASS",
        "model digest is optional"
    );
    inputs.model_snapshot = None;
    inputs.run_manifest.model_calls.clear();
    inputs.network_snapshot.adapter_endpoints.clear();
    assert_eq!(
        validate(&inputs).overall,
        "PASS",
        "unused model declares no digest"
    );
}

#[test]
fn legacy_run_manifest_v1_is_inspectable_but_non_authorizing() {
    let temp = tempfile::tempdir().unwrap();
    let bundle_root = temp.path().join("legacy_bundle");
    let bundle_zip = temp.path().join("legacy_bundle.zip");
    let mut inputs = make_inputs(&bundle_root).unwrap();
    inputs.bundle_info.schema_versions.run_manifest = "RUN_MANIFEST_V1".to_string();

    EvidenceBundleBuilder::build_dir(&bundle_root, &inputs).unwrap();
    remove_evidence_authority(&bundle_root);
    EvidenceBundleBuilder::build_zip(&bundle_root, &bundle_zip).unwrap();

    let summary = BundleValidator::new_v3()
        .validate_zip(&bundle_zip, PolicyMode::STRICT)
        .unwrap();
    let authority_check = summary
        .checks
        .iter()
        .find(|check| check.check_id == "CHK.EVIDENCE.AUTHORITY_CONTRACT")
        .expect("authority check must remain visible for a legacy bundle");

    assert_eq!(summary.overall, "FAIL");
    assert_eq!(authority_check.severity, "BLOCKER");
    assert_eq!(authority_check.result, "FAIL");
    assert_eq!(
        authority_check.message,
        "legacy RUN_MANIFEST_V1 is inspectable but non-authorizing; migrate to RUN_MANIFEST_V2 with explicit evidence authority"
    );
    assert!(summary
        .checks
        .iter()
        .any(|check| { check.check_id == "CHK.BUNDLE.REQUIRED_FILES" && check.result == "PASS" }));
}

#[test]
fn run_manifest_v2_without_authority_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let bundle_root = temp.path().join("missing_authority_bundle");
    let bundle_zip = temp.path().join("missing_authority_bundle.zip");
    let inputs = make_inputs(&bundle_root).unwrap();

    EvidenceBundleBuilder::build_dir(&bundle_root, &inputs).unwrap();
    remove_evidence_authority(&bundle_root);
    EvidenceBundleBuilder::build_zip(&bundle_root, &bundle_zip).unwrap();

    let summary = BundleValidator::new_v3()
        .validate_zip(&bundle_zip, PolicyMode::STRICT)
        .unwrap();
    let authority_check = summary
        .checks
        .iter()
        .find(|check| check.check_id == "CHK.EVIDENCE.AUTHORITY_CONTRACT")
        .expect("authority check must fail closed");

    assert_eq!(summary.overall, "FAIL");
    assert_eq!(authority_check.result, "FAIL");
    assert!(authority_check
        .message
        .contains("failed to read run_manifest.json"));
    assert!(authority_check.message.contains("evidence_authority"));
}

const INDEX_CSV: &str = "exports/evidenceos/deliverables/evidence_index.csv";

/// A valid final pack on disk, to be damaged by one test and judged again.
struct FinalPack {
    temp: tempfile::TempDir,
    inputs: EvidenceBundleInputs,
}

impl FinalPack {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("bundle");
        let zip = temp.path().join("bundle.zip");
        let mut inputs = make_inputs(&root).unwrap();
        EvidenceBundleBuilder::build_dir(&root, &inputs).unwrap();
        EvidenceBundleBuilder::build_zip(&root, &zip).unwrap();
        let eval = EvalRunner::new_v3().unwrap();
        let gates = eval.run_all_for_bundle(&zip, PolicyMode::STRICT).unwrap();
        inputs.eval_report = eval
            .report_from_results(&gates, PolicyMode::STRICT, "evidenceos")
            .unwrap();
        inputs.run_manifest.eval.gate_status = inputs.eval_report.overall_status.clone();
        let pack = Self { temp, inputs };
        pack.write();
        let summary = pack.judge();
        assert_eq!(summary.overall, "PASS", "{:?}", summary.checks);
        pack
    }

    fn root(&self) -> PathBuf {
        self.temp.path().join("bundle")
    }

    fn write(&self) {
        EvidenceBundleBuilder::build_dir(&self.root(), &self.inputs).unwrap();
    }

    fn judge(&self) -> ValidationSummary {
        let zip = self.temp.path().join("bundle.zip");
        EvidenceBundleBuilder::build_zip(&self.root(), &zip).unwrap();
        BundleValidator::new_v3()
            .validate_zip(&zip, PolicyMode::STRICT)
            .unwrap()
    }

    /// Judge the pack after the entry `from` got the name `to` inside the ZIP. Both names have the
    /// same length, so only the name bytes in the two headers change.
    fn judge_renamed(&self, from: &str, to: &[u8]) -> CoreResult<ValidationSummary> {
        let zip = self.temp.path().join("bundle.zip");
        EvidenceBundleBuilder::build_zip(&self.root(), &zip).unwrap();
        let mut bytes = fs::read(&zip).unwrap();
        assert_eq!(from.len(), to.len());
        let found: Vec<usize> = (0..bytes.len())
            .filter(|at| bytes[*at..].starts_with(from.as_bytes()))
            .collect();
        assert_eq!(found.len(), 2, "local and central header");
        for at in found {
            bytes[at..at + to.len()].copy_from_slice(to);
        }
        fs::write(&zip, bytes).unwrap();
        BundleValidator::new_v3().validate_zip(&zip, PolicyMode::STRICT)
    }

    fn edit_hash_list(&self, edit: impl FnOnce(&mut Vec<String>)) {
        let path = self.root().join("artifact_hashes.csv");
        let text = fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        edit(&mut lines);
        fs::write(&path, lines.join("\n") + "\n").unwrap();
    }

    fn edit_json(&self, relative: &str, pointer: &str, value: serde_json::Value) {
        let path = self.root().join(relative);
        let mut document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        *document.pointer_mut(pointer).unwrap() = value;
        fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    }

    /// Replace the audit log by an edited copy whose hash chain is valid again.
    fn edit_audit_events(&mut self, edit: impl FnOnce(&mut Vec<AuditEvent>)) {
        let mut events: Vec<AuditEvent> = self
            .inputs
            .audit_log_ndjson
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        edit(&mut events);
        let path = self.temp.path().join("edited_audit.ndjson");
        let mut log = AuditLog::open_or_create(&path).unwrap();
        for event in events {
            log.append(event).unwrap();
        }
        self.inputs.audit_log_ndjson = fs::read_to_string(&path).unwrap();
        self.write();
    }

    fn assert_rejected(&self, message_part: &str) {
        let summary = self.judge();
        assert_eq!(summary.overall, "FAIL", "expected: {message_part}");
        let (result, message) = summary.result_for_check("CHK.ARTIFACT_HASHES.VERIFY");
        assert_eq!(result, "FAIL", "expected: {message_part}");
        assert!(message.contains(message_part), "{message}");
    }
}

/// The position of the only line of the hash list that holds `text`.
fn row_index(lines: &[String], text: &str) -> usize {
    let found: Vec<usize> = (0..lines.len())
        .filter(|index| lines[*index].contains(text))
        .collect();
    assert_eq!(found.len(), 1, "{text}");
    found[0]
}

#[test]
fn a_hash_list_cut_to_its_header_is_rejected() {
    let pack = FinalPack::new();
    pack.edit_hash_list(|lines| lines.truncate(1));
    pack.assert_rejected("no row");

    // The manifest still holds the old hash of the changed file.
    fs::write(pack.root().join(INDEX_CSV), b"changed").unwrap();
    pack.assert_rejected("no row");
}

#[test]
fn a_missing_row_is_rejected_when_its_file_was_changed() {
    for path in [
        INDEX_CSV,
        // Attachments are not manifest outputs; only the hash list covers them.
        "exports/evidenceos/attachments/templates_used.json",
    ] {
        let pack = FinalPack::new();
        pack.edit_hash_list(|lines| {
            let index = row_index(lines, path);
            lines.remove(index);
        });
        fs::write(pack.root().join(path), b"{}").unwrap();
        pack.assert_rejected(path);
    }
}

#[test]
fn a_missing_input_row_is_rejected() {
    let pack = FinalPack::new();
    pack.edit_hash_list(|lines| {
        let index = row_index(lines, "a_ev_0001,");
        lines.remove(index);
    });
    pack.assert_rejected("a_ev_0001");
}

#[test]
fn a_manifest_that_contradicts_the_hash_list_is_rejected() {
    for (pointer, value) in [
        ("/outputs/0/sha256", json!(sha256_hex(b"other"))),
        ("/outputs/0/bytes", json!(1)),
        ("/inputs/0/sha256", json!(sha256_hex(b"other"))),
        ("/inputs/0/bytes", json!(1)),
    ] {
        let pack = FinalPack::new();
        pack.edit_json("run_manifest.json", pointer, value);
        pack.assert_rejected("disagree");
    }

    // An input that only the hash list names has nothing to be compared with.
    let pack = FinalPack::new();
    pack.edit_json("run_manifest.json", "/inputs", json!([]));
    pack.assert_rejected("a_ev_0001");
}

#[test]
fn an_exported_file_that_nobody_lists_is_rejected() {
    let pack = FinalPack::new();
    let extra = "exports/evidenceos/deliverables/extra.txt";
    fs::write(pack.root().join(extra), b"unlisted").unwrap();
    pack.assert_rejected(extra);
}

#[test]
fn a_duplicate_hash_row_is_rejected() {
    let pack = FinalPack::new();
    pack.edit_hash_list(|lines| {
        let copy = lines[1].clone();
        lines.insert(2, copy);
    });
    pack.assert_rejected("more than one row");

    // The same file under a second artifact ID is a duplicate too.
    let pack = FinalPack::new();
    pack.edit_hash_list(|lines| {
        let copy = lines[row_index(lines, INDEX_CSV)].replacen("o:", "z:", 1);
        lines.push(copy);
    });
    pack.assert_rejected("more than one row");
}

#[test]
fn a_hash_row_for_an_absent_file_is_rejected() {
    let pack = FinalPack::new();
    pack.edit_hash_list(|lines| {
        let absent =
            lines[row_index(lines, INDEX_CSV)].replace("evidence_index.csv", "not_there.csv");
        lines.push(absent);
        lines[1..].sort();
    });
    pack.assert_rejected("missing path listed in csv");
}

const POLICY: &str = "inputs_snapshot/policy_snapshot.json";
const INPUT_BYTES: &str = "inputs_snapshot/artifacts/a_ev_0001/bytes";

fn write_file(pack: &FinalPack, relative: &str, bytes: &[u8]) {
    let path = pack.root().join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn promise_input_bytes(pack: &FinalPack) {
    pack.edit_json(
        POLICY,
        "/export_profile/inputs",
        json!("INCLUDE_INPUT_BYTES"),
    );
}

#[test]
fn switching_only_the_input_profile_is_rejected() {
    let pack = FinalPack::new();
    pack.edit_json(POLICY, "/export_profile/inputs", json!("ANYTHING"));
    pack.assert_rejected("unknown input export profile");

    promise_input_bytes(&pack);
    pack.assert_rejected("no input bytes at inputs_snapshot/artifacts/a_ev_0001/bytes");
}

#[test]
fn included_input_bytes_must_be_the_recorded_ones() {
    let pack = FinalPack::new();
    promise_input_bytes(&pack);
    write_file(&pack, INPUT_BYTES, b"evidence-input-bytes");
    let summary = pack.judge();
    assert_eq!(summary.overall, "PASS", "{:?}", summary.checks);

    // Same size, other content; then another size.
    for other in [&b"evidence-other-bytes"[..], b"short"] {
        write_file(&pack, INPUT_BYTES, other);
        pack.assert_rejected("are not the recorded input");
    }

    write_file(&pack, INPUT_BYTES, b"evidence-input-bytes");
    write_file(&pack, "inputs_snapshot/artifacts/a_unknown/bytes", b"x");
    pack.assert_rejected("inputs_snapshot/artifacts/a_unknown/bytes");
}

#[test]
fn included_input_bytes_do_not_replace_the_ingest_event() {
    let mut pack = FinalPack::new();
    pack.edit_audit_events(|events| events.retain(|e| e.event_type != "ARTIFACT_INGESTED"));
    promise_input_bytes(&pack);
    write_file(&pack, INPUT_BYTES, b"evidence-input-bytes");
    pack.assert_rejected("no ARTIFACT_INGESTED event");
}

#[test]
fn a_hash_only_pack_with_raw_input_files_is_rejected() {
    let pack = FinalPack::new();
    write_file(&pack, INPUT_BYTES, b"evidence-input-bytes");
    pack.assert_rejected("HASH_ONLY");

    // Raw input under another name, listed as the input's file.
    let pack = FinalPack::new();
    write_file(&pack, "raw.txt", b"evidence-input-bytes");
    pack.edit_hash_list(|lines| {
        let index = row_index(lines, "a_ev_0001,");
        lines[index] = lines[index].replacen("a_ev_0001,,", "a_ev_0001,raw.txt,", 1);
    });
    pack.assert_rejected("HASH_ONLY");
}

#[test]
fn a_deliverable_that_the_manifest_does_not_name_is_rejected() {
    let pack = FinalPack::new();
    pack.edit_json("run_manifest.json", "/outputs", json!([]));
    pack.assert_rejected(INDEX_CSV);
}

#[test]
fn an_artifact_list_that_contradicts_the_manifest_is_rejected() {
    let list = "inputs_snapshot/artifact_list.json";
    for (pointer, value) in [
        ("/artifacts/0/artifact_id", json!("a_other")),
        ("/artifacts/0/sha256", json!(sha256_hex(b"other"))),
        ("/artifacts/0/bytes", json!(1)),
        ("/artifacts", json!([])),
    ] {
        let pack = FinalPack::new();
        pack.edit_json(list, pointer, value);
        pack.assert_rejected("artifact_list.json and run_manifest.json inputs disagree");
    }

    let pack = FinalPack::new();
    let entry = serde_json::to_value(&pack.inputs.artifact_list.artifacts[0]).unwrap();
    pack.edit_json(list, "/artifacts", json!([entry, entry]));
    pack.assert_rejected("artifact_list.json and run_manifest.json inputs disagree");
}

#[test]
fn an_archive_with_two_entries_of_one_name_is_refused() {
    let pack = FinalPack::new();
    write_file(&pack, "first.txt", b"one");
    write_file(&pack, "other.txt", b"two");
    let error = pack.judge_renamed("other.txt", b"first.txt").unwrap_err();
    assert!(
        error.to_string().contains("DUPLICATE_ENTRY_NAME"),
        "{error}"
    );

    // The same letters, once as UTF-8 and once as CP437 bytes.
    let pack = FinalPack::new();
    write_file(&pack, "\u{e9}.txt", b"one");
    write_file(&pack, "#.txt", b"two");
    let error = pack.judge_renamed("#.txt", b"\x82.txt").unwrap_err();
    assert!(
        error.to_string().contains("DUPLICATE_ENTRY_NAME"),
        "{error}"
    );
}

#[test]
fn an_archive_with_an_unsafe_entry_name_is_refused() {
    let pack = FinalPack::new();
    write_file(&pack, "other.txt", b"data");
    // The last name is a folder that holds data.
    for name in [
        "sub\\a.txt",
        "sub//.txt",
        "a/./b.txt",
        "../ab.txt",
        "/abcd.txt",
        "C:/ab.txt",
        "other.tx/",
    ] {
        let error = pack
            .judge_renamed("other.txt", name.as_bytes())
            .expect_err(name);
        assert!(error.to_string().contains("UNSAFE_ENTRY_NAME"), "{error}");
    }
}

#[test]
fn an_unlisted_export_is_found_whatever_the_case_of_its_folder() {
    let pack = FinalPack::new();
    write_file(&pack, "exportz/a.txt", b"unlisted");
    let summary = pack
        .judge_renamed("exportz/a.txt", b"EXPORTS/a.txt")
        .unwrap();
    assert_eq!(summary.overall, "FAIL");
    let (_, message) = summary.result_for_check("CHK.ARTIFACT_HASHES.VERIFY");
    assert!(message.contains("EXPORTS/a.txt"), "{message}");
}

fn ingest_event(events: &mut [AuditEvent]) -> &mut AuditEvent {
    events
        .iter_mut()
        .find(|event| event.event_type == "ARTIFACT_INGESTED")
        .unwrap()
}

#[test]
fn a_hash_only_input_needs_a_matching_ingest_event() {
    let mut pack = FinalPack::new();
    pack.edit_audit_events(|events| events.retain(|e| e.event_type != "ARTIFACT_INGESTED"));
    pack.assert_rejected("no ARTIFACT_INGESTED event");

    // Bundles before 1.1.0 never held the event. They stay inspectable.
    pack.edit_json("BUNDLE_INFO.json", "/bundle_version", json!("1.0.0"));
    assert_eq!(pack.judge().overall, "LEGACY_UNVERIFIABLE");

    for (field, value) in [
        ("artifact_sha256", json!(sha256_hex(b"other"))),
        ("size_bytes", json!(1)),
    ] {
        let mut pack = FinalPack::new();
        pack.edit_audit_events(|events| ingest_event(events).details[field] = value);
        pack.assert_rejected("ARTIFACT_INGESTED event disagrees");
    }

    let mut pack = FinalPack::new();
    pack.edit_audit_events(|events| ingest_event(events).run_id = "r_another_run".to_string());
    pack.assert_rejected("no ARTIFACT_INGESTED event");
}

/// Split a Markdown table row at the bars that are not escaped, and undo the escapes.
fn markdown_cells(row: &str) -> Vec<String> {
    let mut cells = vec![String::new()];
    let mut chars = row.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => cells.last_mut().unwrap().extend(chars.next()),
            '|' => cells.push(String::new()),
            _ => cells.last_mut().unwrap().push(c),
        }
    }
    // The bars at both ends of the row add an empty first and last cell.
    cells[1..cells.len() - 1]
        .iter()
        .map(|cell| cell[1..cell.len() - 1].to_string())
        .collect()
}

fn awkward_item(title: &str, tag: &str) -> EvidenceItem {
    EvidenceItem {
        artifact_id: "a_1".to_string(),
        artifact_sha256: sha256_hex(b"a_1"),
        title: title.to_string(),
        tags: vec![tag.to_string()],
        control_family_labels: vec!["Auditability".to_string(), "Traceability".to_string()],
    }
}

#[test]
fn markdown_index_keeps_every_cell_in_its_column() {
    let revoked = "Access policy | revoked 2026";
    for (title, tag, shown_title) in [
        (revoked, "OPS", revoked),
        ("Plain", "OPS|NET", "Plain"),
        ("Folder C:\\", "OPS\\", "Folder C:\\"),
        ("a \\| b", "OPS", "a \\| b"),
        ("one\ntwo\r\nthree\rfour", "OPS", "one two three four"),
        (
            "a\u{b}b\u{c}c\u{85}d\u{2028}e\u{2029}f",
            "OPS",
            "a b c d e f",
        ),
    ] {
        let item = awkward_item(title, tag);
        let markdown = render_evidence_index_markdown(std::slice::from_ref(&item));
        let lines: Vec<&str> = markdown.split('\n').collect();
        assert_eq!(lines.len(), 6, "one row and a final line break: {markdown}");
        let expected = [
            "a_1",
            item.artifact_sha256.as_str(),
            shown_title,
            tag,
            "Auditability, Traceability",
        ];
        assert_eq!(markdown_cells(lines[4]), expected, "{markdown}");
    }
}

#[test]
fn csv_and_pdf_indexes_keep_awkward_text() {
    let title = "Access policy | revoked\n2026 \\";
    let items = [awkward_item(title, "OPS|NET")];

    let csv_text = render_evidence_index_csv(&items).unwrap();
    let mut reader = csv::Reader::from_reader(csv_text.as_bytes());
    let rows: Vec<csv::StringRecord> = reader.records().map(Result::unwrap).collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(&rows[0][2], title);
    assert_eq!(&rows[0][3], "OPS|NET");
    assert_eq!(&rows[0][4], "Auditability;Traceability");

    let pdf = String::from_utf8(render_evidence_index_pdf(&items, "r_test")).unwrap();
    let shown = r"(a_1 | Access policy | revoked[U+000A]2026 \\ | OPS|NET | Auditability,";
    assert!(pdf.contains(shown), "{pdf}");
}

fn remove_evidence_authority(bundle_root: &Path) {
    let manifest_path = bundle_root.join("run_manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let removed = manifest
        .as_object_mut()
        .expect("run manifest must be an object")
        .remove("evidence_authority");
    assert!(removed.is_some(), "fixture must begin with bound authority");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn make_inputs(bundle_root: &Path) -> Result<EvidenceBundleInputs, Box<dyn std::error::Error>> {
    let input_bytes = b"evidence-input-bytes";
    let input_sha = sha256_hex(input_bytes);
    let artifact_id = "a_ev_0001".to_string();
    let run_fingerprint = sha256_hex(format!("{}:{}", artifact_id, input_sha).as_bytes());
    let run_id = format!("r_{}", &run_fingerprint[..32]);
    let vault_id = "v_0001".to_string();
    let pack_id = "evidenceos".to_string();
    let pack_version = "1.1.0".to_string();

    let evidence_req = EvidenceOsRequest {
        determinism_enabled: true,
        pack_id: pack_id.clone(),
        pack_version: pack_version.clone(),
        run_id: run_id.clone(),
        policy_mode: PolicyMode::STRICT,
        enabled_capabilities: vec![],
        evidence_items: vec![EvidenceItem {
            artifact_id: artifact_id.clone(),
            artifact_sha256: input_sha.clone(),
            title: "Network posture report".to_string(),
            tags: vec!["OPS".to_string()],
            control_family_labels: vec![
                "Auditability".to_string(),
                "NetworkGovernance".to_string(),
                "Traceability".to_string(),
            ],
        }],
        narrative_claims: vec![NarrativeClaimInput {
            claim_id: "C0001".to_string(),
            text: "The control simulation exercised the offline block path without live traffic."
                .to_string(),
            citations: vec![CitationInput {
                artifact_id: artifact_id.clone(),
                locator_type: TEXT_LINE_RANGE_V1.to_string(),
                locator: text_line_locator(
                    std::str::from_utf8(input_bytes).expect("input is text"),
                    1,
                    1,
                )
                .expect("input has one line"),
            }],
        }],
    };
    let pack_artifacts = generate_evidenceos_artifacts(&evidence_req)?;

    let audit_path = bundle_root.join("audit.ndjson");
    let mut audit = AuditLog::open_or_create(&audit_path)?;
    let base_events = vec![
        (
            "NETWORK_MODE_SET",
            Actor::User,
            json!({"network_mode":"OFFLINE","proof_level":"OFFLINE_STRICT","ui_remote_fetch_disabled":true}),
        ),
        (
            "ALLOWLIST_UPDATED",
            Actor::System,
            json!({"allowlist_hash_sha256": sha256_hex(b""), "allowlist_count":0}),
        ),
        (
            "ARTIFACT_INGESTED",
            Actor::System,
            json!({
                "artifact_id": artifact_id,
                "artifact_sha256": input_sha,
                "content_type": "text/plain",
                "size_bytes": input_bytes.len(),
                "origin_path": null,
                "ingest_transformations": []
            }),
        ),
        (
            "EGRESS_REQUEST_BLOCKED",
            Actor::System,
            json!({
                "destination":{"scheme":"https","host":"example.invalid","port":443,"path":"/"},
                "block_reason":"OFFLINE_MODE",
                "request_hash_sha256": sha256_hex(b"blocked"),
                "evidence_origin":"CONTROL_SIMULATION"
            }),
        ),
    ];
    for (event_type, actor, details) in base_events {
        audit.append(AuditEvent {
            ts_utc: "2026-02-10T00:00:00Z".to_string(),
            event_type: event_type.to_string(),
            run_id: run_id.clone(),
            vault_id: vault_id.clone(),
            actor,
            details,
            prev_event_hash: String::new(),
            event_hash: String::new(),
        })?;
    }
    let audit_log_ndjson = std::fs::read_to_string(&audit_path)?;

    let templates_rel = format!("exports/{}/attachments/templates_used.json", pack_id);
    let citations_rel = format!("exports/{}/attachments/citations_map.json", pack_id);
    let redactions_rel = format!("exports/{}/attachments/redactions_map.json", pack_id);
    let templates_bytes = json_canonical::to_canonical_bytes(&pack_artifacts.templates_used_json)?;
    let citations_bytes = json_canonical::to_canonical_bytes(&pack_artifacts.citations_map_json)?;
    let redactions_bytes = json_canonical::to_canonical_bytes(&pack_artifacts.redactions_map_json)?;

    let mut hash_rows = vec![ArtifactHashRow {
        artifact_id: artifact_id.clone(),
        bundle_rel_path: String::new(),
        sha256: input_sha.clone(),
        bytes: input_bytes.len() as u64,
        content_type: "text/plain".to_string(),
        logical_role: "INPUT".to_string(),
    }];
    for (path, bytes, content_type) in &pack_artifacts.deliverables {
        hash_rows.push(ArtifactHashRow {
            artifact_id: format!("o:{}", path),
            bundle_rel_path: path.clone(),
            sha256: sha256_hex(bytes),
            bytes: bytes.len() as u64,
            content_type: content_type.clone(),
            logical_role: "DELIVERABLE".to_string(),
        });
    }
    hash_rows.push(ArtifactHashRow {
        artifact_id: format!("o:{}", templates_rel),
        bundle_rel_path: templates_rel,
        sha256: sha256_hex(&templates_bytes),
        bytes: templates_bytes.len() as u64,
        content_type: "application/json".to_string(),
        logical_role: "ATTACHMENT".to_string(),
    });
    hash_rows.push(ArtifactHashRow {
        artifact_id: format!("o:{}", citations_rel),
        bundle_rel_path: citations_rel,
        sha256: sha256_hex(&citations_bytes),
        bytes: citations_bytes.len() as u64,
        content_type: "application/json".to_string(),
        logical_role: "ATTACHMENT".to_string(),
    });
    hash_rows.push(ArtifactHashRow {
        artifact_id: format!("o:{}", redactions_rel),
        bundle_rel_path: redactions_rel,
        sha256: sha256_hex(&redactions_bytes),
        bytes: redactions_bytes.len() as u64,
        content_type: "application/json".to_string(),
        logical_role: "ATTACHMENT".to_string(),
    });
    let artifact_hashes_csv = render_artifact_hashes_csv(hash_rows)?;

    let outputs: Vec<ManifestOutputRef> = pack_artifacts
        .deliverables
        .iter()
        .map(|(path, bytes, content_type)| ManifestOutputRef {
            path: path.clone(),
            sha256: sha256_hex(bytes),
            bytes: bytes.len() as u64,
            content_type: content_type.clone(),
            logical_role: "DELIVERABLE".to_string(),
        })
        .collect();

    Ok(EvidenceBundleInputs {
        run_manifest: RunManifest {
            run_id: run_id.clone(),
            vault_id: vault_id.clone(),
            evidence_authority: test_authority(&run_id),
            determinism: DeterminismManifest {
                enabled: true,
                manifest_inputs_fingerprint: run_fingerprint,
            },
            inputs: vec![ManifestArtifactRef {
                artifact_id: artifact_id.clone(),
                sha256: input_sha.clone(),
                bytes: input_bytes.len() as u64,
                mime_type: "text/plain".to_string(),
                logical_role: "INPUT".to_string(),
            }],
            outputs,
            model_calls: vec![],
            eval: EvalSummary {
                gate_status: "PASS".to_string(),
            },
        },
        bundle_info: BundleInfo {
            bundle_version: "1.1.0".to_string(),
            schema_versions: SchemaVersions {
                run_manifest: "RUN_MANIFEST_V2".to_string(),
                eval_report: "EVAL_REPORT_V1".to_string(),
                citations_map: "LOCATOR_SCHEMA_V1".to_string(),
                redactions_map: "REDACTION_SCHEMA_V1".to_string(),
            },
            pack_id: pack_id.clone(),
            pack_version: pack_version.clone(),
            core_build: "dev".to_string(),
            run_id: run_id.clone(),
        },
        audit_log_ndjson,
        eval_report: EvalReport {
            overall_status: "PASS".to_string(),
            tests: vec![],
            gates: vec![],
            registry_version: "gates_registry_v3".to_string(),
        },
        artifact_hashes_csv,
        artifact_list: ArtifactList {
            artifacts: vec![ArtifactListEntry {
                artifact_id,
                sha256: input_sha,
                bytes: input_bytes.len() as u64,
                content_type: "text/plain".to_string(),
                logical_role: "INPUT".to_string(),
                classification: "Internal".to_string(),
                tags: vec!["OPS".to_string()],
                retention_policy_id: "ret_default".to_string(),
            }],
        },
        policy_snapshot: PolicySnapshot {
            policy_mode: PolicyMode::STRICT,
            determinism: DeterminismPolicy {
                enabled: true,
                pdf_determinism_enabled: true,
            },
            export_profile: ExportProfile {
                inputs: InputExportProfile::HASH_ONLY,
            },
            encryption_at_rest: false,
            encryption_algorithm: None,
        },
        network_snapshot: NetworkSnapshot {
            network_mode: NetworkMode::OFFLINE,
            proof_level: ProofLevel::OFFLINE_STRICT,
            proof_source: NetworkProofSource::POLICY_DECLARATION,
            allowlist: vec![],
            ui_remote_fetch_disabled: true,
            adapter_endpoints: vec![],
        },
        model_snapshot: None,
        pack_id,
        pack_version,
        deliverables: pack_artifacts.deliverables,
        attachments: PackAttachments {
            templates_used_json: pack_artifacts.templates_used_json,
            citations_map_json: Some(pack_artifacts.citations_map_json),
            redactions_map_json: Some(pack_artifacts.redactions_map_json),
        },
    })
}
