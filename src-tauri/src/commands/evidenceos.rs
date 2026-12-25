use aigc_core::evidence_bundle::authority::EvidenceAuthorityManifest;
use aigc_core::evidenceos::binder::{ClaimInput, SourceFileInput};
use aigc_core::evidenceos::control_library::{controls_for_capabilities, ControlDefinition};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub(crate) struct EvidenceOsRunResult {
    pub(crate) status: String,
    pub(crate) bundle_path: String,
    pub(crate) bundle_sha256: String,
    pub(crate) missing_control_ids: Vec<String>,
    pub(crate) evidence_authority: EvidenceAuthorityManifest,
    pub(crate) encryption_at_rest: bool,
    pub(crate) model_used: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct EvidenceOsRunInput {
    pub(crate) enabled_capabilities: Vec<String>,
    pub(crate) artifact_title: String,
    pub(crate) artifact_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) artifact_sha256: Option<String>,
    pub(crate) artifact_tags_csv: String,
    pub(crate) control_families_csv: String,
    pub(crate) claim_text: String,
    /// First cited line of `artifact_body` (1-based). Give both lines or
    /// neither; with neither, the claim cites every line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) citation_start_line: Option<u64>,
    /// Last cited line of `artifact_body` (1-based, inclusive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) citation_end_line: Option<u64>,
}

#[tauri::command]
pub(crate) fn list_control_library(
    enabled_capabilities: Option<Vec<String>>,
) -> Vec<ControlDefinition> {
    controls_for_capabilities(&enabled_capabilities.unwrap_or_default())
}

#[tauri::command]
pub(crate) fn generate_evidenceos_bundle(
    input: EvidenceOsRunInput,
) -> Result<EvidenceOsRunResult, String> {
    crate::export::generate_evidenceos_bundle(input)
}

/// Up to twelve text or Markdown files and the claims that cite their lines.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct EvidenceBinderInput {
    /// Capability names to map; empty means all six.
    pub(crate) enabled_capabilities: Vec<String>,
    pub(crate) artifact_tags_csv: String,
    pub(crate) control_families_csv: String,
    pub(crate) sources: Vec<SourceFileInput>,
    /// A claim with no citations is listed as unsupported, not exported as strict.
    pub(crate) claims: Vec<ClaimInput>,
}

#[tauri::command]
pub(crate) fn generate_evidence_binder(
    input: EvidenceBinderInput,
) -> Result<EvidenceOsRunResult, String> {
    crate::export::generate_evidence_binder(input)
}
