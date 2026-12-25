use aigc_core::evidence_bundle::authority::EvidenceAuthorityManifest;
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

/// For an optional field that the command schema does not allow to be `null`.
/// An omitted field stays `None` through `#[serde(default)]`; a field that is
/// present must hold a real value, so `null` is refused instead of being read
/// as "omitted".
fn present_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct EvidenceOsRunInput {
    pub(crate) enabled_capabilities: Vec<String>,
    pub(crate) artifact_title: String,
    pub(crate) artifact_body: String,
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) artifact_sha256: Option<String>,
    pub(crate) artifact_tags_csv: String,
    pub(crate) control_families_csv: String,
    pub(crate) claim_text: String,
    /// First cited line of `artifact_body` (1-based). Give both lines or
    /// neither; with neither, the claim cites every line.
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) citation_start_line: Option<u64>,
    /// Last cited line of `artifact_body` (1-based, inclusive).
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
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

#[cfg(test)]
mod tests {
    use super::EvidenceOsRunInput;
    use serde_json::{json, Value};

    fn parse(extra: Value) -> Result<EvidenceOsRunInput, serde_json::Error> {
        let mut input = json!({
            "enabled_capabilities": [],
            "artifact_title": "Title",
            "artifact_body": "one\ntwo",
            "artifact_tags_csv": "OPS",
            "control_families_csv": "Traceability",
            "claim_text": "Claim"
        });
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(input)
    }

    #[test]
    fn omitted_bounds_are_none_and_a_valid_pair_is_read() {
        let none = parse(json!({})).unwrap();
        assert_eq!(
            (none.citation_start_line, none.citation_end_line),
            (None, None)
        );
        assert!(none.artifact_sha256.is_none());
        let pair = parse(json!({"citation_start_line": 1, "citation_end_line": 2})).unwrap();
        assert_eq!(
            (pair.citation_start_line, pair.citation_end_line),
            (Some(1), Some(2))
        );
    }

    #[test]
    fn a_present_field_must_hold_a_real_value_not_null() {
        for extra in [
            json!({"citation_start_line": null}),
            json!({"citation_end_line": null}),
            json!({"citation_start_line": null, "citation_end_line": null}),
            json!({"citation_start_line": "1", "citation_end_line": 2}),
            json!({"citation_start_line": 1, "citation_end_line": -2}),
            json!({"citation_start_line": 1.5, "citation_end_line": 2}),
            json!({"artifact_sha256": null}),
        ] {
            assert!(parse(extra.clone()).is_err(), "{extra} must be refused");
        }
        let hash = "0".repeat(64);
        assert!(parse(json!({"artifact_sha256": hash})).is_ok());
    }
}
