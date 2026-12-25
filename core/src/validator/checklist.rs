use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checklist {
    pub checklist_version: String,
    pub checks: Vec<ChecklistCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecklistCheck {
    pub check_id: String,
    pub severity: String,
    pub description: String,
    pub validate: serde_json::Value,
}

impl Checklist {
    /// True when `check_id` sets the flag at `pointer` (a JSON pointer into `validate`) to true.
    pub fn requires(&self, check_id: &str, pointer: &str) -> bool {
        self.checks
            .iter()
            .find(|check| check.check_id == check_id)
            .and_then(|check| check.validate.pointer(pointer))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    }
}

pub fn checklist_v3() -> Checklist {
    // Embedded for reference/documentation; validator logic is implemented in code in mod.rs.
    // This ensures we still "ship" the checklist contract and can surface versions.
    let json = include_str!("checklist_v3.json");
    serde_json::from_str(json).expect("embedded checklist v3 JSON must parse")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_reads_only_flags_that_are_true() {
        let mut checklist = checklist_v3();
        let id = "CHK.ARTIFACT_HASHES.VERIFY";
        let profile = "/artifact_hashes_csv/if_inputs_profile_hash_only";
        let anchor = format!("{profile}/require_audit_ingest_anchor");
        let alignment = format!("{profile}/require_manifest_hash_alignment");
        // The validator switches these checks on from the shipped checklist.
        assert!(checklist.requires(id, &anchor));
        assert!(checklist.requires(id, &alignment));
        for flag in [
            "require_inputs_snapshot_artifacts_dir",
            "recompute_input_hash_match",
        ] {
            let pointer = format!("/artifact_hashes_csv/if_inputs_profile_include_bytes/{flag}");
            assert!(checklist.requires(id, &pointer), "{flag}");
        }

        assert!(!checklist.requires(id, "/artifact_hashes_csv/no_such_flag"));
        assert!(!checklist.requires(id, "/artifact_hashes_csv/hash_algo"));
        assert!(!checklist.requires("CHK.UNKNOWN", &anchor));
        let check = checklist
            .checks
            .iter_mut()
            .find(|check| check.check_id == id)
            .unwrap();
        *check.validate.pointer_mut(&anchor).unwrap() = serde_json::Value::Bool(false);
        assert!(!checklist.requires(id, &anchor));
    }
}
