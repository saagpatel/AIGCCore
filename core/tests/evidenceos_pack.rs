use aigc_core::audit::event::{Actor, AuditEvent};
use aigc_core::audit::log::AuditLog;
use aigc_core::determinism::json_canonical;
use aigc_core::determinism::run_id::sha256_hex;
use aigc_core::eval::runner::EvalRunner;
use aigc_core::evidence_bundle::artifact_hashes::{render_artifact_hashes_csv, ArtifactHashRow};
use aigc_core::evidence_bundle::authority::EvidenceAuthorityManifest;
use aigc_core::evidence_bundle::builder::EvidenceBundleBuilder;
use aigc_core::evidence_bundle::schemas::*;
use aigc_core::evidenceos::model::{CitationInput, EvidenceItem, NarrativeClaimInput};
use aigc_core::evidenceos::text_lines::{text_line_locator, TEXT_LINE_RANGE_V1};
use aigc_core::evidenceos::workflow::{generate_evidenceos_artifacts, EvidenceOsRequest};
use aigc_core::policy::network_snapshot::{NetworkProofSource, NetworkSnapshot};
use aigc_core::policy::types::{InputExportProfile, NetworkMode, PolicyMode, ProofLevel};
use aigc_core::validator::BundleValidator;
use serde_json::json;
use std::fs;
use std::path::Path;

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
