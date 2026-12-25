use super::model::NarrativeClaimInput;
use super::text_lines::{normalize_text, normalized_text_sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimLineRange {
    pub claim_id: String,
    pub start_line: u64,
    pub end_line: u64,
    /// SHA-256 of the whole normalized narrative, the same for every claim in it.
    pub text_sha256: String,
}

pub fn render_narrative_markdown(claims: &[NarrativeClaimInput]) -> (String, Vec<ClaimLineRange>) {
    let mut lines = vec![
        "# Evidence Narrative".to_string(),
        "".to_string(),
        "All claims below require citation support under strict mode.".to_string(),
        "".to_string(),
    ];
    let mut ranges = Vec::new();

    for claim in claims {
        lines.push(format!("<!-- CLAIM:{} -->", claim.claim_id));
        let start_line = lines.len() as u64 + 1;
        // A reader counts lines after normalizing, so a lone `\r` has to end a line here too.
        for content_line in normalize_text(&claim.text).lines() {
            lines.push(content_line.to_string());
        }
        let end_line = lines.len() as u64;
        ranges.push(ClaimLineRange {
            claim_id: claim.claim_id.clone(),
            start_line,
            end_line,
            text_sha256: String::new(),
        });
        lines.push("".to_string());
    }

    let narrative = lines.join("\n");
    let text_sha256 = normalized_text_sha256(&narrative);
    for range in &mut ranges {
        range.text_sha256.clone_from(&text_sha256);
    }
    (narrative, ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidenceos::text_lines::{lines_in_range, text_line_locator};

    fn claim(claim_id: &str, text: &str) -> NarrativeClaimInput {
        NarrativeClaimInput {
            claim_id: claim_id.to_string(),
            text: text.to_string(),
            citations: vec![],
        }
    }

    #[test]
    fn a_reader_of_the_narrative_gets_the_same_locator_for_every_claim() {
        // Old Mac and Windows line ends must not move the claims behind them.
        let claims = [
            claim("C0001", "first\rsecond"),
            claim("C0002", "third\r\nfourth\n"),
            claim("C0003", "fifth"),
        ];
        let (narrative, ranges) = render_narrative_markdown(&claims);

        let words = ["first\nsecond", "third\nfourth", "fifth"];
        assert_eq!(ranges.len(), words.len());
        for (range, words) in ranges.iter().zip(words) {
            assert_eq!(
                lines_in_range(&narrative, range.start_line, range.end_line).unwrap(),
                words
            );
            let read = text_line_locator(&narrative, range.start_line, range.end_line).unwrap();
            assert_eq!(read["text_sha256"], range.text_sha256.as_str());
        }
    }

    #[test]
    fn a_change_anywhere_in_the_narrative_changes_the_hash() {
        let hash = |second: &str| {
            let (_, ranges) = render_narrative_markdown(&[claim("C1", "a"), claim("C2", second)]);
            ranges[0].text_sha256.clone()
        };
        assert_ne!(hash("b"), hash("c"));
        assert_eq!(hash("b\nc"), hash("b\r\nc"));
    }
}
