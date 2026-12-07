use aigc_core::evidenceos::model::EvidenceItem;
use aigc_core::evidenceos::render::render_evidence_index_pdf;

#[test]
fn long_evidence_indexes_show_every_row_in_deterministic_content_streams() {
    for row_count in [60, 120, 200] {
        let rows: Vec<_> = (0..row_count)
            .rev()
            .map(|index| EvidenceItem {
                artifact_id: format!("artifact-{index:03}"),
                artifact_sha256: String::new(),
                title: format!("Evidence title {index:03}"),
                tags: vec![],
                control_family_labels: vec![],
            })
            .collect();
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
