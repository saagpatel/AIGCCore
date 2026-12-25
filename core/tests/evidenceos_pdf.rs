//! The evidence index PDF must show every row, on the page, whatever its length.

use aigc_core::evidenceos::model::{EvidenceItem, NarrativeClaimInput};
use aigc_core::evidenceos::workflow::{generate_evidenceos_artifacts, EvidenceOsRequest};
use aigc_core::policy::types::PolicyMode;

const RUN_ID: &str = "r_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PAGE_WIDTH: f64 = 612.0;

fn item(artifact_id: &str, title: &str) -> EvidenceItem {
    EvidenceItem {
        artifact_id: artifact_id.to_string(),
        artifact_sha256: "0".repeat(64),
        title: title.to_string(),
        tags: vec!["ops".to_string()],
        control_family_labels: vec!["Traceability".to_string()],
    }
}

fn index_pdf(items: Vec<EvidenceItem>, run_id: &str) -> Vec<u8> {
    let request = EvidenceOsRequest {
        pack_id: "evidenceos".to_string(),
        pack_version: "1.1.0".to_string(),
        run_id: run_id.to_string(),
        policy_mode: PolicyMode::BALANCED,
        determinism_enabled: true,
        enabled_capabilities: vec![],
        evidence_items: items,
        narrative_claims: vec![NarrativeClaimInput {
            claim_id: "C0001".to_string(),
            text: "Claim".to_string(),
            citations: vec![],
        }],
    };
    generate_evidenceos_artifacts(&request)
        .expect("artifacts")
        .deliverables
        .into_iter()
        .find(|(path, _, _)| path.ends_with("evidence_index.pdf"))
        .expect("evidence index PDF")
        .1
}

/// Text lines per page as a viewer places them: (baseline y, text). Read from the raw
/// operators, not through the writer under test. Panics if a line leaves the page.
fn visible_pages(pdf: &[u8]) -> Vec<Vec<String>> {
    let text = String::from_utf8_lossy(pdf);
    let mut pages = Vec::new();
    let (mut x, mut y, mut size) = (0.0, 0.0, 0.0);
    for line in text.lines() {
        if line == "BT" {
            (x, y) = (0.0, 0.0);
            pages.push(Vec::new());
        } else if let Some(font) = line.strip_suffix(" Tf") {
            size = font.rsplit(' ').next().unwrap().parse::<f64>().unwrap();
        } else if let Some(offset) = line.strip_suffix(" Td") {
            let (dx, dy) = offset.split_once(' ').unwrap();
            x += dx.parse::<f64>().unwrap();
            y += dy.parse::<f64>().unwrap();
        } else if let Some(shown) = line.strip_suffix(") Tj") {
            let shown = shown.strip_prefix('(').unwrap();
            assert!(y >= 18.0, "line falls off the bottom at y={y}: {shown}");
            // Courier is 600/1000 em wide for every glyph.
            let right = x + shown.chars().count() as f64 * size * 0.6;
            assert!(right <= PAGE_WIDTH, "line runs off the right: {shown}");
            pages.last_mut().unwrap().push(shown.to_string());
        }
    }
    pages
}

#[test]
fn every_row_of_a_long_index_is_on_a_page() {
    let items: Vec<_> = (0..200)
        .map(|n| item(&format!("a_{n:03}"), &format!("Log {n:03}")))
        .collect();
    let pdf = index_pdf(items, RUN_ID);
    let pages = visible_pages(&pdf);
    let shown = pages.concat();

    assert!(pages.len() > 1);
    let raw = String::from_utf8_lossy(&pdf);
    assert!(raw.contains(&format!("/Count {} ", pages.len())));
    for n in 0..200 {
        let row = format!("a_{n:03} | Log {n:03} | ops | Traceability");
        assert_eq!(shown.iter().filter(|line| **line == row).count(), 1);
    }
}

#[test]
fn a_page_break_neither_drops_nor_adds_a_line() {
    // Three heading lines, then one line per item, on both sides of the first breaks.
    for count in [46, 47, 48, 97, 98] {
        let items = (0..count)
            .map(|n| item(&format!("a_{n:03}"), "x"))
            .collect();
        let pages = visible_pages(&index_pdf(items, RUN_ID));
        assert_eq!(pages.concat().len(), count + 3);
        assert!(pages.iter().all(|page| !page.is_empty()));
    }
}

#[test]
fn a_long_row_wraps_without_losing_text() {
    let title: String = (0..120).map(|n| format!("word{n:03} ")).collect();
    let pages = visible_pages(&index_pdf(vec![item("a_1", title.trim())], RUN_ID));
    let joined: String = pages
        .concat()
        .iter()
        .skip(3)
        .enumerate()
        .map(|(n, line)| if n == 0 { line.as_str() } else { &line[2..] })
        .collect();
    assert_eq!(
        joined,
        format!("a_1 | {} | ops | Traceability", title.trim())
    );
}

#[test]
fn special_characters_stay_visible_and_cannot_break_the_file() {
    let title = "caf\u{e9} (draft) \\ \u{65e5}\nnew ) Tj ET";
    let shown = visible_pages(&index_pdf(vec![item("a_1", title)], RUN_ID)).concat();
    assert_eq!(
        shown[3],
        "a_1 | caf\\351 \\(draft\\) \\\\ [U+65E5][U+000A]new \\) Tj ET | ops | Traceability"
    );
}

#[test]
fn the_file_repeats_exactly_and_its_id_follows_the_run() {
    let items = || (0..70).map(|n| item(&format!("a_{n:03}"), "x")).collect();
    let first = index_pdf(items(), RUN_ID);
    assert_eq!(first, index_pdf(items(), RUN_ID));
    let other = index_pdf(items(), "r_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert_ne!(first, other);
    assert_eq!(visible_pages(&first), visible_pages(&other));
}
