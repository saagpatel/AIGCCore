use aigc_core::evidenceos::model::EvidenceItem;
use aigc_core::evidenceos::render::render_evidence_index_pdf;
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::process::Command;

fn evidence_rows(row_count: usize) -> Vec<EvidenceItem> {
    (0..row_count)
        .rev()
        .map(|index| EvidenceItem {
            artifact_id: format!("artifact-{index:03}"),
            artifact_sha256: String::new(),
            title: format!("Evidence title {index:03}"),
            tags: vec![],
            control_family_labels: vec![],
        })
        .collect()
}

#[test]
fn long_evidence_indexes_show_every_row_in_deterministic_content_streams() {
    for row_count in [60, 120, 200] {
        let rows = evidence_rows(row_count);
        let pdf = render_evidence_index_pdf(&rows, "r_test");
        assert_eq!(pdf, render_evidence_index_pdf(&rows, "r_test"));

        let pdf = std::str::from_utf8(&pdf).unwrap();
        let streams: Vec<_> = pdf
            .split("\nstream\n")
            .skip(1)
            .map(|stream| stream.split_once("\nendstream").unwrap().0)
            .collect();
        let shown_rows: Vec<_> = streams
            .iter()
            .flat_map(|stream| stream.lines())
            .filter(|line| line.starts_with("(artifact-") && line.ends_with(") Tj % field"))
            .collect();
        assert_eq!(shown_rows.len(), row_count, "{row_count}-row index");
        for (shown, row) in shown_rows.iter().zip(rows.iter().rev()) {
            assert_eq!(*shown, format!("({}) Tj % field", row.artifact_id));
            assert!(pdf.contains(&format!("( | ) Tj\n({}) Tj % field", row.title)));
        }
        assert!(
            streams.len() > 1,
            "{row_count}-row index needs more than one page"
        );
        assert!(pdf.contains(&format!("/Count {}", streams.len())));
        for (index, stream) in streams.iter().enumerate() {
            assert!(stream.contains(&format!("(Page {} of {}) Tj", index + 1, streams.len())));
        }
    }
}

#[test]
fn pdf_xref_references_page_tree_stream_lengths_and_font_conform() {
    let bytes = render_evidence_index_pdf(&evidence_rows(200), "r_test");
    let pdf = std::str::from_utf8(&bytes).unwrap();
    let (_, startxref) = pdf.rsplit_once("\nstartxref\n").unwrap();
    let xref_offset: usize = startxref.lines().next().unwrap().parse().unwrap();
    let (xref, trailer) = pdf[xref_offset..].split_once("\ntrailer\n").unwrap();
    let mut entries = xref.lines();
    assert_eq!(entries.next(), Some("xref"));
    let size: usize = entries
        .next()
        .unwrap()
        .strip_prefix("0 ")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(entries.next(), Some("0000000000 65535 f "));
    let mut offsets: Vec<usize> = entries
        .map(|entry| entry.strip_suffix(" 00000 n ").unwrap().parse().unwrap())
        .collect();
    assert_eq!(offsets.len() + 1, size);
    assert!(trailer.starts_with(&format!("<< /Size {size} ")));
    offsets.push(xref_offset);

    let mut dictionaries = Vec::new();
    let mut stream_count = 0;
    for (index, range) in offsets.windows(2).enumerate() {
        let id = index + 1;
        let object = pdf[range[0]..range[1]]
            .strip_prefix(&format!("{id} 0 obj\n"))
            .unwrap_or_else(|| panic!("xref offset does not point to object {id}"))
            .strip_suffix("\nendobj\n")
            .unwrap();
        let dictionary = if let Some((dictionary, stream)) = object.split_once("\nstream\n") {
            let length: usize = dictionary
                .strip_prefix("<< /Length ")
                .and_then(|value| value.strip_suffix(" >>"))
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(stream.strip_suffix("endstream").unwrap().len(), length);
            stream_count += 1;
            dictionary
        } else {
            object
        };
        dictionaries.push(dictionary);
    }

    let references = regex::Regex::new(r"\b([0-9]+)\s+([0-9]+)\s+R\b").unwrap();
    for dictionary in dictionaries.iter().copied().chain(std::iter::once(trailer)) {
        for reference in references.captures_iter(dictionary) {
            let id: usize = reference[1].parse().unwrap();
            assert!((1..size).contains(&id), "missing object {id}");
            assert_eq!(&reference[2], "0", "wrong generation for object {id}");
        }
    }
    let pages = dictionaries
        .iter()
        .find_map(|body| body.strip_prefix("<< /Type /Pages /Kids ["))
        .unwrap();
    let (kids, count) = pages.split_once("] /Count ").unwrap();
    let count: usize = count.strip_suffix(" >>").unwrap().parse().unwrap();
    let child_ids: BTreeSet<usize> = references
        .captures_iter(kids)
        .map(|reference| reference[1].parse().unwrap())
        .collect();
    assert_eq!(count, references.captures_iter(kids).count());
    assert_eq!(count, stream_count);
    assert!(count > 1, "expected a multipage fixture");
    assert_eq!(
        child_ids,
        dictionaries
            .iter()
            .enumerate()
            .filter_map(|(index, body)| body.starts_with("<< /Type /Page ").then_some(index + 1))
            .collect()
    );

    let font = dictionaries
        .iter()
        .find(|body| body.starts_with("<< /Type /Font "))
        .unwrap();
    assert!(font.contains(" /FirstChar 32 /LastChar 255 /Widths ["));
    let (_, descriptor_ref) = font.split_once("] /FontDescriptor ").unwrap();
    let descriptor_id: usize = descriptor_ref
        .strip_suffix(" 0 R >>")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        dictionaries[descriptor_id - 1],
        "<< /Type /FontDescriptor /FontName /Helvetica /Flags 32 /FontBBox [-166 -225 1000 931] /ItalicAngle 0 /Ascent 718 /Descent -207 /CapHeight 718 /XHeight 523 /StemV 88 >>"
    );
}

#[test]
fn pdf_passes_external_validation_when_tool_is_available() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("evidence_index.pdf");
    std::fs::write(
        &path,
        render_evidence_index_pdf(&evidence_rows(200), "r_test"),
    )
    .unwrap();
    for (tool, args) in [("qpdf", &["--check"][..]), ("pdfinfo", &[][..])] {
        match Command::new(tool).args(args).arg(&path).output() {
            Ok(output) => {
                // pdfinfo exits 0 after repairing many structural errors and only reports them on
                // stderr, so a clean run must also be silent there.
                assert!(
                    output.status.success() && output.stderr.is_empty(),
                    "{tool} exited with {}\n{}\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                eprintln!("{tool} validated the 200-row evidence index PDF");
                return;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => panic!("could not run {tool}: {error}"),
        }
    }
    eprintln!("skipping external PDF validation: neither qpdf nor pdfinfo is on PATH");
}

#[test]
fn pdf_shows_distinct_artifact_ids_distinctly() {
    use aigc_core::evidenceos::model::EvidenceItem;
    let item = |id: &str| EvidenceItem {
        artifact_id: id.to_string(),
        artifact_sha256: "0".repeat(64),
        title: "Same title".to_string(),
        tags: vec![],
        control_family_labels: vec![],
    };
    // These pairs would all display identically if IDs were shown with `?` replacements.
    for (a, b) in [
        ("证-1", "据-1"),
        ("a\t1", "a?1"),
        ("a%3F1", "a?1"),
        ("a b", "a\u{a0}b"),
        ("a-b", "a\u{ad}b"),
    ] {
        let left = render_evidence_index_pdf(&[item(a)], "r_test");
        let right = render_evidence_index_pdf(&[item(b)], "r_test");
        assert_ne!(left, right, "{a:?} and {b:?} render identically");
    }
    let shown = render_evidence_index_pdf(&[item("证-1")], "r_test");
    assert!(
        String::from_utf8_lossy(&shown).contains("(%E8%AF%81-1) Tj % field"),
        "the ID is shown as %XX UTF-8 bytes"
    );
}
