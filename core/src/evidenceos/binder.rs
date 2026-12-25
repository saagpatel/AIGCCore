//! Source files and claims for an evidence binder.
//!
//! A binder carries up to [`MAX_SOURCE_FILES`] plain text or Markdown files and
//! a list of claims. A claim cites lines in those files with
//! `TEXT_LINE_RANGE_V1`. A claim with no citation is not a strict claim: it is
//! kept apart as an unsupported claim and is listed on its own, never dropped.

use super::model::{CitationInput, EvidenceItem, NarrativeClaimInput};
use super::text_lines::{
    check_line_range, check_range_not_blank, line_count, locator_value, non_blank_prefix,
    normalized_text_sha256, TEXT_LINE_RANGE_V1,
};
use crate::determinism::run_id::sha256_hex;
use crate::error::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_SOURCE_FILES: usize = 12;
pub const MAX_SOURCE_BYTES: usize = 1_000_000;
pub const MAX_TOTAL_SOURCE_BYTES: usize = 4_000_000;
pub const MAX_CLAIMS: usize = 200;
pub const MAX_CITATIONS_PER_CLAIM: usize = 20;
pub const MAX_CLAIM_CHARS: usize = 4_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceFileInput {
    pub file_name: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CitationRefInput {
    pub file_name: String,
    pub start_line: u64,
    pub end_line: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimInput {
    pub text: String,
    #[serde(default)]
    pub citations: Vec<CitationRefInput>,
}

/// A source file as it is carried in the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedSource {
    pub artifact_id: String,
    pub file_name: String,
    /// Where the raw bytes sit in the bundle (`inputs_snapshot/artifacts/<id>/bytes`).
    pub bundle_path: String,
    pub text: String,
    /// SHA-256 of the raw bytes as carried.
    pub sha256: String,
    /// SHA-256 of the line-ending-normalized text, as citations record it.
    pub normalized_sha256: String,
    /// See `text_lines::non_blank_prefix`: lets a citation of only blank lines be refused.
    pub non_blank_prefix: Vec<u32>,
    pub bytes: u64,
    pub lines: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedClaim {
    pub claim_id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinderPlan {
    pub sources: Vec<CarriedSource>,
    /// Claims with at least one citation. These are the strict claims.
    pub supported: Vec<NarrativeClaimInput>,
    pub unsupported: Vec<UnsupportedClaim>,
}

impl BinderPlan {
    /// One evidence item per carried source.
    pub fn evidence_items(
        &self,
        tags: &[String],
        control_families: &[String],
    ) -> Vec<EvidenceItem> {
        self.sources
            .iter()
            .map(|source| EvidenceItem {
                artifact_id: source.artifact_id.clone(),
                artifact_sha256: source.sha256.clone(),
                title: source.file_name.clone(),
                tags: tags.to_vec(),
                control_family_labels: control_families.to_vec(),
            })
            .collect()
    }

    /// `sources_manifest.json`: which carried file each artifact id names.
    pub fn sources_manifest_json(&self, pack_id: &str, run_id: &str) -> Value {
        json!({
            "schema_version": "SOURCES_MANIFEST_V1",
            "pack_id": pack_id,
            "run_id": run_id,
            "sources": self.sources.iter().map(|source| json!({
                "artifact_id": source.artifact_id,
                "file_name": source.file_name,
                "bundle_path": source.bundle_path,
                "sha256": source.sha256,
                "bytes": source.bytes,
                "lines": source.lines,
            })).collect::<Vec<_>>(),
        })
    }

    /// `unsupported_claims.json`: claims that cite nothing. Strict claims are
    /// never mixed with these.
    pub fn unsupported_claims_json(&self, pack_id: &str, run_id: &str) -> Value {
        json!({
            "schema_version": "UNSUPPORTED_CLAIMS_V1",
            "pack_id": pack_id,
            "run_id": run_id,
            "claims": self.unsupported.iter().map(|claim| json!({
                "claim_id": claim.claim_id,
                "text": claim.text,
            })).collect::<Vec<_>>(),
        })
    }
}

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::EvidenceOsValidation(message.into())
}

fn has_text_extension(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    [".txt", ".md", ".markdown"]
        .iter()
        .any(|extension| lower.ends_with(extension) && lower.len() > extension.len())
}

/// Check sources and claims and decide which claims are strict.
pub fn plan_binder(sources: &[SourceFileInput], claims: &[ClaimInput]) -> CoreResult<BinderPlan> {
    if sources.is_empty() {
        return Err(invalid("add at least one text or Markdown file"));
    }
    if sources.len() > MAX_SOURCE_FILES {
        return Err(invalid(format!(
            "at most {MAX_SOURCE_FILES} files can be loaded; got {}",
            sources.len()
        )));
    }
    if claims.is_empty() {
        return Err(invalid("add at least one claim"));
    }
    if claims.len() > MAX_CLAIMS {
        return Err(invalid(format!(
            "at most {MAX_CLAIMS} claims are allowed; got {}",
            claims.len()
        )));
    }

    let mut carried: Vec<CarriedSource> = Vec::with_capacity(sources.len());
    let mut total_bytes = 0usize;
    for (index, source) in sources.iter().enumerate() {
        let name = source.file_name.trim();
        if name.is_empty() {
            return Err(invalid("a file has no name"));
        }
        if !has_text_extension(name) {
            return Err(invalid(format!(
                "{name:?} is not a .txt, .md or .markdown file; only text and Markdown are accepted"
            )));
        }
        if carried.iter().any(|existing| existing.file_name == name) {
            return Err(invalid(format!("two files are named {name:?}")));
        }
        if source.text.contains('\0') {
            return Err(invalid(format!("{name:?} contains a NUL character")));
        }
        if source.text.len() > MAX_SOURCE_BYTES {
            return Err(invalid(format!(
                "{name:?} is larger than {MAX_SOURCE_BYTES} bytes"
            )));
        }
        total_bytes += source.text.len();
        if total_bytes > MAX_TOTAL_SOURCE_BYTES {
            return Err(invalid(format!(
                "files add up to more than {MAX_TOTAL_SOURCE_BYTES} bytes"
            )));
        }
        let lines = line_count(&source.text);
        if lines == 0 {
            return Err(invalid(format!("{name:?} has no lines to cite")));
        }
        let sha256 = sha256_hex(source.text.as_bytes());
        let artifact_id = format!("a_src_{:02}_{}", index + 1, &sha256[..8]);
        carried.push(CarriedSource {
            bundle_path: format!("inputs_snapshot/artifacts/{artifact_id}/bytes"),
            artifact_id,
            file_name: name.to_string(),
            normalized_sha256: normalized_text_sha256(&source.text),
            non_blank_prefix: non_blank_prefix(&source.text),
            text: source.text.clone(),
            sha256,
            bytes: source.text.len() as u64,
            lines,
        });
    }

    let mut supported = Vec::new();
    let mut unsupported = Vec::new();
    for claim in claims {
        let text = claim.text.trim();
        if text.is_empty() {
            return Err(invalid("a claim has no text"));
        }
        if text.chars().count() > MAX_CLAIM_CHARS {
            return Err(invalid(format!(
                "a claim is longer than {MAX_CLAIM_CHARS} characters"
            )));
        }
        if claim.citations.len() > MAX_CITATIONS_PER_CLAIM {
            return Err(invalid(format!(
                "a claim has more than {MAX_CITATIONS_PER_CLAIM} citations"
            )));
        }
        if claim.citations.is_empty() {
            unsupported.push(UnsupportedClaim {
                claim_id: format!("U{:04}", unsupported.len() + 1),
                text: text.to_string(),
            });
            continue;
        }
        let mut citations = Vec::with_capacity(claim.citations.len());
        for citation in &claim.citations {
            let source = carried
                .iter()
                .find(|source| source.file_name == citation.file_name.trim())
                .ok_or_else(|| {
                    invalid(format!(
                        "a citation names {:?}, which is not one of the loaded files",
                        citation.file_name
                    ))
                })?;
            check_line_range(source.lines, citation.start_line, citation.end_line)
                .and_then(|()| {
                    check_range_not_blank(
                        &source.non_blank_prefix,
                        citation.start_line,
                        citation.end_line,
                    )
                })
                .map_err(|error| invalid(format!("{}: {error}", source.file_name)))?;
            let locator = locator_value(
                citation.start_line,
                citation.end_line,
                &source.normalized_sha256,
            );
            citations.push(CitationInput {
                artifact_id: source.artifact_id.clone(),
                locator_type: TEXT_LINE_RANGE_V1.to_string(),
                locator,
            });
        }
        supported.push(NarrativeClaimInput {
            claim_id: format!("C{:04}", supported.len() + 1),
            text: text.to_string(),
            citations,
        });
    }

    Ok(BinderPlan {
        sources: carried,
        supported,
        unsupported,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(name: &str, text: &str) -> SourceFileInput {
        SourceFileInput {
            file_name: name.to_string(),
            text: text.to_string(),
        }
    }

    fn cite(name: &str, start: u64, end: u64) -> CitationRefInput {
        CitationRefInput {
            file_name: name.to_string(),
            start_line: start,
            end_line: end,
        }
    }

    fn claim(text: &str, citations: Vec<CitationRefInput>) -> ClaimInput {
        ClaimInput {
            text: text.to_string(),
            citations,
        }
    }

    #[test]
    fn claims_with_support_are_strict_and_the_rest_are_listed_apart() {
        let plan = plan_binder(
            &[source("a.md", "one\ntwo\nthree"), source("b.txt", "x\ny")],
            &[
                claim(
                    "Supported twice",
                    vec![cite("a.md", 2, 3), cite("b.txt", 1, 1)],
                ),
                claim("  Nothing backs this  ", vec![]),
                claim("Supported once", vec![cite("a.md", 1, 1)]),
            ],
        )
        .unwrap();
        let ids: Vec<&str> = plan.supported.iter().map(|c| c.claim_id.as_str()).collect();
        assert_eq!(ids, ["C0001", "C0002"]);
        assert_eq!(plan.supported[0].citations.len(), 2);
        assert_eq!(plan.supported[0].citations[0].locator["start_line"], 2);
        assert_eq!(
            plan.supported[0].citations[1].artifact_id,
            plan.sources[1].artifact_id
        );
        assert_eq!(plan.unsupported.len(), 1);
        assert_eq!(plan.unsupported[0].claim_id, "U0001");
        assert_eq!(plan.unsupported[0].text, "Nothing backs this");
        // An unsupported claim never reaches the strict list.
        assert!(plan
            .supported
            .iter()
            .all(|c| !c.text.contains("Nothing backs")));
        assert_eq!(
            plan.sources[0].bundle_path,
            format!(
                "inputs_snapshot/artifacts/{}/bytes",
                plan.sources[0].artifact_id
            )
        );
    }

    #[test]
    fn a_citation_outside_its_file_or_to_an_unknown_file_is_refused() {
        let sources = [source("a.md", "one\ntwo")];
        for bad in [
            cite("a.md", 1, 3),
            cite("a.md", 0, 1),
            cite("a.md", 2, 1),
            cite("c.md", 1, 1),
        ] {
            let error = plan_binder(&sources, &[claim("c", vec![bad.clone()])])
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("past the last line")
                    || error.contains("invalid")
                    || error.contains("not one of the loaded files"),
                "{bad:?}: {error}"
            );
        }
    }

    #[test]
    fn file_rules_cover_count_type_names_and_emptiness() {
        let ok = source("a.md", "x");
        let twelve: Vec<SourceFileInput> =
            (0..12).map(|i| source(&format!("f{i}.txt"), "x")).collect();
        assert!(plan_binder(&twelve, &[claim("c", vec![])]).is_ok());
        let thirteen: Vec<SourceFileInput> =
            (0..13).map(|i| source(&format!("f{i}.txt"), "x")).collect();
        assert!(plan_binder(&thirteen, &[claim("c", vec![])])
            .unwrap_err()
            .to_string()
            .contains("at most 12"));

        for (files, expected) in [
            (vec![source("notes.pdf", "x")], "only text and Markdown"),
            (vec![source(".md", "x")], "only text and Markdown"),
            (vec![ok.clone(), source("a.md", "y")], "two files are named"),
            (vec![source("e.md", "")], "no lines"),
            (vec![source("n.md", "a\0b")], "NUL"),
            (vec![source("  ", "x")], "no name"),
        ] {
            let error = plan_binder(&files, &[claim("c", vec![])])
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        assert!(plan_binder(&[], &[claim("c", vec![])]).is_err());
        assert!(plan_binder(&[ok.clone()], &[]).is_err());
        assert!(plan_binder(&[ok], &[claim("  ", vec![])])
            .unwrap_err()
            .to_string()
            .contains("no text"));
    }

    #[test]
    fn size_and_count_limits_are_enforced_with_a_reason() {
        let one = [source("a.md", "x")];
        let big = "y".repeat(MAX_SOURCE_BYTES + 1);
        let error = plan_binder(&[source("big.md", &big)], &[claim("c", vec![])]).unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error}");

        let four = "z".repeat(MAX_SOURCE_BYTES);
        let five: Vec<SourceFileInput> =
            (0..5).map(|i| source(&format!("f{i}.md"), &four)).collect();
        let error = plan_binder(&five, &[claim("c", vec![])]).unwrap_err();
        assert!(error.to_string().contains("add up to more than"), "{error}");

        let many: Vec<ClaimInput> = (0..=MAX_CLAIMS).map(|_| claim("c", vec![])).collect();
        assert!(plan_binder(&one, &many)
            .unwrap_err()
            .to_string()
            .contains("at most 200"));
        assert!(plan_binder(&one, &many[..MAX_CLAIMS]).is_ok());

        let long = "w".repeat(MAX_CLAIM_CHARS + 1);
        assert!(plan_binder(&one, &[claim(&long, vec![])])
            .unwrap_err()
            .to_string()
            .contains("longer than"));

        let cites: Vec<CitationRefInput> = (0..=MAX_CITATIONS_PER_CLAIM)
            .map(|_| cite("a.md", 1, 1))
            .collect();
        assert!(plan_binder(&one, &[claim("c", cites.clone())])
            .unwrap_err()
            .to_string()
            .contains("more than 20 citations"));
        assert!(plan_binder(
            &one,
            &[claim("c", cites[..MAX_CITATIONS_PER_CLAIM].to_vec())]
        )
        .is_ok());
    }

    #[test]
    fn a_citation_of_only_blank_lines_is_refused() {
        let sources = [source("a.md", "one\n\n  \ntwo")];
        let error = plan_binder(&sources, &[claim("c", vec![cite("a.md", 2, 3)])])
            .unwrap_err()
            .to_string();
        assert!(error.contains("only blank lines"), "{error}");
        assert!(plan_binder(&sources, &[claim("c", vec![cite("a.md", 1, 2)])]).is_ok());
        assert!(plan_binder(&sources, &[claim("c", vec![cite("a.md", 3, 4)])]).is_ok());
    }

    #[test]
    fn a_citation_may_carry_stray_spaces_around_the_file_name() {
        let plan = plan_binder(
            &[source(" a.md ", "one\ntwo")],
            &[claim("c", vec![cite(" a.md", 1, 2)])],
        )
        .unwrap();
        assert_eq!(plan.sources[0].file_name, "a.md");
        assert_eq!(plan.supported[0].citations[0].locator["end_line"], 2);
    }

    #[test]
    fn hostile_file_names_never_reach_a_bundle_path() {
        let plan = plan_binder(
            &[
                source("../../etc/pass wd.md", "x"),
                source("..\\win\\n.txt", "y"),
            ],
            &[claim("c", vec![])],
        )
        .unwrap();
        for source in &plan.sources {
            // The name is data in the manifest; the path is built from the artifact id only.
            assert!(source
                .bundle_path
                .starts_with("inputs_snapshot/artifacts/a_src_0"));
            assert!(!source.bundle_path.contains(".."));
            assert!(!source.bundle_path.contains("pass"));
        }
        assert_eq!(plan.sources[0].file_name, "../../etc/pass wd.md");
    }
}
