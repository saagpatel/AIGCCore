use crate::error::{CoreError, CoreResult};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::convert::Infallible;
use std::fmt::Write;

use super::model::EvidenceItem;
use super::render::{evidence_index_items, EVIDENCE_INDEX_HEADER};

// Absolute gate budgets for CSV input and rebuild work, independent of PDF size.
pub(crate) const MAX_PDF_CSV_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PDF_CSV_ROWS: usize = 50_000;
const PDF_REPLACEMENT_NOTICE: &str = "Characters outside Latin-1 were replaced with ?";
const PDF_ROWS_PER_PAGE: usize = 50;
// Allow for wide Helvetica glyphs at 11 pt between the 50 pt side margins.
const PDF_WRAP_CHARS: usize = 44;
const FIELD_SEPARATOR: &str = " | ";
const FIELD_END: &str = " % field";
const FIELD_CONTINUATION: &str = " % continued";
const PDF_FOOTER_POSITION: &str = "1 0 0 1 50 32 Tm\n";
const EPOCH_DATE: &str = "(D:19700101000000Z)";
const FONT_PREFIX: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 255 /Widths [";
const FONT_DESCRIPTOR_REF: &str = " /FontDescriptor 5 0 R >>";
// Adobe Core14 Helvetica AFM metrics (StdVW 88 supplies StemV). Flag 32 is Nonsymbolic.
const HELVETICA_DESCRIPTOR: &str = "<< /Type /FontDescriptor /FontName /Helvetica /Flags 32 /FontBBox [-166 -225 1000 931] /ItalicAngle 0 /Ascent 718 /Descent -207 /CapHeight 718 /XHeight 523 /StemV 88 >>";

// Adobe Core14 AFM, Helvetica, in WinAnsiEncoding order (codes 32 through 255).
// WinAnsi maps unused codes in this range to bullet.
#[rustfmt::skip]
const HELVETICA_WIDTHS: [u16; 224] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, 350,
    556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350,
    350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
    278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333,
    400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
    667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278,
    722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
    556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
];

pub fn render_evidence_index_pdf(items: &[EvidenceItem], run_id: &str) -> Vec<u8> {
    let rows: Vec<_> = evidence_index_items(items)
        .into_iter()
        .map(|item| EvidenceIndexPdfRow {
            artifact_id: item.artifact_id,
            title: item.title,
            tags: item.tags.join(";"),
            control_families: item.control_family_labels.join(";"),
        })
        .collect();
    let mut out = Vec::new();
    render_evidence_index_pdf_rows(&rows, run_id, |_, chunk| {
        out.extend_from_slice(chunk.as_bytes());
        Ok::<_, Infallible>(())
    })
    .unwrap();
    out
}

#[derive(Deserialize)]
pub(crate) struct EvidenceIndexPdfRow {
    pub(crate) artifact_id: String,
    title: String,
    tags: String,
    control_families: String,
}

impl EvidenceIndexPdfRow {
    fn fields(&self) -> [Cow<'_, str>; 4] {
        [
            pdf_id_display(&self.artifact_id),
            Cow::Borrowed(&self.title),
            Cow::Borrowed(&self.tags),
            Cow::Borrowed(&self.control_families),
        ]
    }
}

/// The artifact ID as the PDF shows it. Encode `%`, the field delimiter character `|`, every
/// character the PDF cannot show (outside Latin-1 or a control character), and the two Latin-1
/// characters WinAnsiEncoding draws with another character's glyph (no-break space as space and
/// soft hyphen as hyphen) as `%XX` per UTF-8 byte. This keeps IDs distinct and their boundary visible.
pub(crate) fn pdf_id_display(id: &str) -> Cow<'_, str> {
    fn encoded(c: char) -> bool {
        matches!(c, '%' | '|' | '\u{a0}' | '\u{ad}') || pdf_display_char(c) != c
    }
    if !id.chars().any(encoded) {
        return Cow::Borrowed(id);
    }
    let mut out = String::with_capacity(id.len() * 3);
    for c in id.chars() {
        if encoded(c) {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Preserve the bundled CSV order for the PDF comparison.
pub(crate) fn read_evidence_index_pdf_rows(csv: &[u8]) -> CoreResult<Vec<EvidenceIndexPdfRow>> {
    let mut reader = csv::Reader::from_reader(csv);
    if reader.headers()?.iter().ne(EVIDENCE_INDEX_HEADER) {
        return Err(CoreError::InvalidInput(
            "unexpected evidence index CSV header".into(),
        ));
    }
    let mut rows: Vec<EvidenceIndexPdfRow> = Vec::new();
    for row in reader.deserialize() {
        if rows.len() == MAX_PDF_CSV_ROWS {
            return Err(CoreError::InvalidInput(format!(
                "CSV row count exceeds the PDF rebuild budget of {MAX_PDF_CSV_ROWS} rows"
            )));
        }
        rows.push(row?);
    }
    Ok(rows)
}

#[derive(Clone, Copy)]
pub(crate) enum PdfPart {
    Font,
    FontDescriptor,
    Info,
    PageStream,
    Trailer,
    Other,
}

pub(crate) fn render_evidence_index_pdf_rows<E>(
    rows: &[EvidenceIndexPdfRow],
    run_id: &str,
    emit: impl FnMut(PdfPart, &str) -> Result<(), E>,
) -> Result<(), E> {
    let mut header = vec!["Evidence Index", "Generated by AIGC Core EvidenceOS", ""];
    let mut line_count = header.len();
    let mut replaced = false;
    for row in rows {
        let mut chars = 3 * FIELD_SEPARATOR.len();
        for field in row.fields() {
            for c in field.chars() {
                chars += 1;
                replaced |= pdf_display_char(c) != c;
            }
        }
        line_count += chars.div_ceil(PDF_WRAP_CHARS);
    }
    if replaced {
        header.insert(2, PDF_REPLACEMENT_NOTICE);
        line_count += 1;
    }
    let page_count = line_count.div_ceil(PDF_ROWS_PER_PAGE);
    let mut writer = PdfWriter {
        emit,
        offset: 0,
        offsets: vec![0],
        page_count,
        page_index: 0,
        page_lines: 0,
        columns: 0,
        stream: String::new(),
    };
    writer.write(PdfPart::Other, "%PDF-1.4\n")?;
    writer.object(PdfPart::Other, "<< /Type /Catalog /Pages 2 0 R >>")?;
    let mut pages = String::from("<< /Type /Pages /Kids [");
    // Objects 1–5 are the catalog, page tree, font, info, and font descriptor.
    for index in 0..page_count {
        write!(pages, "{} 0 R ", 6 + 2 * index).unwrap();
    }
    write!(pages, "] /Count {page_count} >>").unwrap();
    writer.object(PdfPart::Other, &pages)?;

    let mut font = FONT_PREFIX.to_string();
    for width in HELVETICA_WIDTHS {
        write!(font, "{width} ").unwrap();
    }
    font.push(']');
    font.push_str(FONT_DESCRIPTOR_REF);
    writer.object(PdfPart::Font, &font)?;
    writer.object(
        PdfPart::Info,
        &format!("<< /CreationDate {EPOCH_DATE} /ModDate {EPOCH_DATE} >>"),
    )?;
    writer.object(PdfPart::FontDescriptor, HELVETICA_DESCRIPTOR)?;

    for line in header {
        writer.start_line()?;
        show_text(&mut writer.stream, line, "");
    }
    for row in rows {
        writer.start_line()?;
        for (index, field) in row.fields().into_iter().enumerate() {
            if index != 0 {
                writer.wrapped_text(FIELD_SEPARATOR, false)?;
            }
            writer.wrapped_text(&field, true)?;
        }
    }
    writer.finish_page()?;
    debug_assert_eq!(writer.page_index, page_count);
    let xref_offset = writer.offset;
    let size = writer.offsets.len();
    writer.write(
        PdfPart::Other,
        &format!("xref\n0 {size}\n0000000000 65535 f \n"),
    )?;
    for index in 1..size {
        writer.write(
            PdfPart::Other,
            &format!("{:010} 00000 n \n", writer.offsets[index]),
        )?;
    }
    let id = pdf_document_id(run_id);
    writer.write(
        PdfPart::Trailer,
        &format!("trailer\n<< /Size {size} /Root 1 0 R /Info 4 0 R /ID [<{id}> <{id}>] >>\nstartxref\n{xref_offset}\n%%EOF\n"),
    )
}

struct PdfWriter<F> {
    emit: F,
    offset: usize,
    offsets: Vec<usize>,
    page_count: usize,
    page_index: usize,
    page_lines: usize,
    columns: usize,
    stream: String,
}

impl<F, E> PdfWriter<F>
where
    F: FnMut(PdfPart, &str) -> Result<(), E>,
{
    fn write(&mut self, part: PdfPart, chunk: &str) -> Result<(), E> {
        (self.emit)(part, chunk)?;
        self.offset += chunk.len();
        Ok(())
    }

    fn object(&mut self, part: PdfPart, body: &str) -> Result<(), E> {
        self.offsets.push(self.offset);
        self.write(
            PdfPart::Other,
            &format!("{} 0 obj\n", self.offsets.len() - 1),
        )?;
        self.write(part, body)?;
        self.write(PdfPart::Other, "\nendobj\n")
    }

    fn start_line(&mut self) -> Result<(), E> {
        if self.page_lines == PDF_ROWS_PER_PAGE {
            self.finish_page()?;
        }
        self.stream.push_str(if self.page_lines == 0 {
            "BT\n/F1 11 Tf\n50 760 Td\n"
        } else {
            "0 -14 Td\n"
        });
        self.page_lines += 1;
        self.columns = PDF_WRAP_CHARS;
        Ok(())
    }

    fn wrapped_text(&mut self, mut text: &str, is_field: bool) -> Result<(), E> {
        while let Some((end, _)) = text.char_indices().nth(self.columns) {
            let (fragment, rest) = text.split_at(end);
            if !fragment.is_empty() {
                let marker = if is_field { FIELD_CONTINUATION } else { "" };
                show_text(&mut self.stream, fragment, marker);
            }
            self.start_line()?;
            text = rest;
        }
        let marker = if is_field { FIELD_END } else { "" };
        show_text(&mut self.stream, text, marker);
        self.columns -= text.chars().count();
        Ok(())
    }

    fn finish_page(&mut self) -> Result<(), E> {
        let stream_id = self.offsets.len() + 1;
        let mut stream = std::mem::take(&mut self.stream);
        self.page_index += 1;
        stream.push_str(PDF_FOOTER_POSITION);
        writeln!(
            stream,
            "(Page {} of {}) Tj\nET",
            self.page_index, self.page_count
        )
        .unwrap();
        self.object(
            PdfPart::Other,
            &format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {stream_id} 0 R /Resources << /Font << /F1 3 0 R >> >> >>"),
        )?;
        self.object(
            PdfPart::PageStream,
            &format!("<< /Length {} >>\nstream\n{stream}endstream", stream.len()),
        )?;
        stream.clear();
        self.stream = stream;
        self.page_lines = 0;
        Ok(())
    }
}

pub(crate) fn pdf_display_char(c: char) -> char {
    if c > '\u{ff}' || c.is_control() {
        '?'
    } else {
        c
    }
}

fn show_text(out: &mut String, text: &str, marker: &str) {
    out.push('(');
    for c in text.chars().map(pdf_display_char) {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\u{a0}'..='\u{ff}' => write!(out, "\\{:03o}", u32::from(c)).unwrap(),
            _ => out.push(c),
        }
    }
    writeln!(out, ") Tj{marker}").unwrap();
}

fn pdf_document_id(run_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"aigc-pdf-id-v1:");
    hash.update(run_id.as_bytes());
    hex::encode_upper(&hash.finalize()[..16])
}

// Parse the objects in the canonical EvidenceOS layout. The byte comparison also
// binds the object numbers, xref, stream lengths, and all bytes outside these objects.
pub(crate) fn check_pdf_contract(
    part: PdfPart,
    actual: &[u8],
    run_id: &str,
) -> Result<(), &'static str> {
    let body = std::str::from_utf8(actual).unwrap_or_default();
    match part {
        PdfPart::Info => {
            let dates = body
                .strip_prefix("<< /CreationDate ")
                .and_then(|body| body.strip_suffix(" >>"))
                .and_then(|body| body.split_once(" /ModDate "));
            if dates != Some((EPOCH_DATE, EPOCH_DATE)) {
                return Err("PDF /Info must contain exactly the epoch CreationDate and ModDate");
            }
        }
        PdfPart::Font => {
            let (widths, descriptor_ref) = body
                .strip_prefix(FONT_PREFIX)
                .and_then(|body| body.split_once(']'))
                .ok_or("PDF font must use pinned Helvetica widths and WinAnsiEncoding")?;
            if widths
                .split_whitespace()
                .map(str::parse::<u16>)
                .ne(HELVETICA_WIDTHS.map(Ok))
            {
                return Err("PDF font must use pinned Helvetica widths and WinAnsiEncoding");
            }
            if descriptor_ref != FONT_DESCRIPTOR_REF {
                return Err("PDF font must reference the pinned Helvetica /FontDescriptor");
            }
        }
        PdfPart::FontDescriptor => {
            if body != HELVETICA_DESCRIPTOR {
                return Err(
                    "PDF /FontDescriptor must contain exactly the pinned Helvetica metrics",
                );
            }
        }
        PdfPart::Trailer => {
            let id = pdf_document_id(run_id);
            let ids = body
                .split_once(" /Info 4 0 R /ID [<")
                .and_then(|(_, body)| body.split_once(">] >>\nstartxref\n"))
                .and_then(|(ids, _)| ids.split_once("> <"));
            if ids != Some((id.as_str(), id.as_str())) {
                return Err("PDF trailer /Info and /ID must match the run manifest");
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct PdfTextRows {
    fragment: String,
    fields: Vec<String>,
}

impl PdfTextRows {
    /// Decode renderer text operators, carrying the current field across page boundaries.
    pub(crate) fn read_page(
        &mut self,
        stream_object: &[u8],
        mut show_row: impl FnMut(&[String]) -> Result<(), String>,
    ) -> Result<(), String> {
        let body = std::str::from_utf8(stream_object)
            .ok()
            .and_then(|object| object.split_once("\nstream\n"))
            .and_then(|(_, stream)| stream.split_once(PDF_FOOTER_POSITION))
            .map(|(body, _)| body)
            .ok_or("could not extract shown PDF text")?;
        for line in body.lines() {
            if let Some(operator) = line.strip_suffix(FIELD_CONTINUATION) {
                decode_pdf_text(operator, &mut self.fragment).ok_or("invalid PDF field text")?;
            } else if let Some(operator) = line.strip_suffix(FIELD_END) {
                decode_pdf_text(operator, &mut self.fragment).ok_or("invalid PDF field text")?;
                self.fields.push(std::mem::take(&mut self.fragment));
                if self.fields.len() == 4 {
                    show_row(&self.fields)?;
                    self.fields.clear();
                }
            }
        }
        Ok(())
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.fragment.is_empty() && self.fields.is_empty()
    }
}

fn decode_pdf_text(operator: &str, decoded: &mut String) -> Option<()> {
    let mut bytes = operator.strip_prefix('(')?.strip_suffix(") Tj")?.bytes();
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'\\' {
            match bytes.next()? {
                escaped @ (b'\\' | b'(' | b')') => escaped,
                first @ b'0'..=b'3' => {
                    let second = char::from(bytes.next()?).to_digit(8)? as u8;
                    let third = char::from(bytes.next()?).to_digit(8)? as u8;
                    (first - b'0') * 64 + second * 8 + third
                }
                _ => return None,
            }
        } else {
            byte
        };
        decoded.push(char::from(byte));
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn pdf_shows_where_the_artifact_id_ends() {
        let shown_row = |id: &str, title: &str| {
            let row = EvidenceItem {
                artifact_id: id.into(),
                artifact_sha256: String::new(),
                title: title.into(),
                tags: vec![],
                control_family_labels: vec![],
            };
            let pdf = render_evidence_index_pdf(&[row], "r_test");
            let (_, stream) = std::str::from_utf8(&pdf)
                .unwrap()
                .split_once("\nstream\n")
                .unwrap();
            let (body, _) = stream.split_once(PDF_FOOTER_POSITION).unwrap();
            let (_, row_text) = body.rsplit_once("\n0 -14 Td\n").unwrap();
            row_text
                .lines()
                .map(|line| {
                    let mut decoded = String::new();
                    decode_pdf_text(line.strip_suffix(FIELD_END).unwrap_or(line), &mut decoded)
                        .unwrap();
                    decoded
                })
                .collect::<Vec<_>>()
        };

        let pipe_in_id = shown_row("a | b", "c");
        let pipe_in_title = shown_row("a", "b | c");
        assert_ne!(pipe_in_id.concat(), pipe_in_title.concat());
        assert_eq!(pipe_in_id[0], "a %7C b");
        assert_eq!(pipe_in_title.concat(), "a | b | c |  | ");
    }

    #[test]
    fn pdf_artifact_id_display_round_trips_without_delimiters() {
        let mut seen = BTreeSet::new();
        for id in [
            "|",
            " | ",
            "%",
            "%7C",
            "%257C",
            "a b",
            "a\u{a0}b",
            "a-b",
            "a\u{ad}b",
            "证据",
            "e\0\t\n\r\u{85}",
            "café | 证据%7C",
        ] {
            let shown = pdf_id_display(id);
            assert!(!shown.contains('|'), "{id:?} displays as {shown:?}");
            assert!(seen.insert(shown.clone()), "duplicate display {shown:?}");

            let mut parts = shown.split('%');
            let mut decoded = parts.next().unwrap().as_bytes().to_vec();
            for part in parts {
                let (escaped, literal) = part.split_at(2);
                decoded.push(u8::from_str_radix(escaped, 16).unwrap());
                decoded.extend_from_slice(literal.as_bytes());
            }
            assert_eq!(String::from_utf8(decoded).unwrap(), id);
        }
    }

    #[test]
    fn pdf_text_round_trips_escapes_and_wraps_fields_across_pages() {
        let id = format!("café | (\\){}", "W".repeat(2_500));
        let row = EvidenceItem {
            artifact_id: id.clone(),
            artifact_sha256: String::new(),
            title: "Café (report) \\ 中国\r\n\u{85}".into(),
            tags: vec!["tag".into()],
            control_family_labels: vec![],
        };
        let pdf = render_evidence_index_pdf(&[row], "r_test");
        let raw = std::str::from_utf8(&pdf).unwrap();
        assert!(raw.contains(PDF_REPLACEMENT_NOTICE));
        assert!(raw.contains(r"Caf\351 \(report\) \\ ????"));
        assert!(raw.contains("(Page 1 of 2) Tj"));
        assert!(raw.contains("(Page 2 of 2) Tj"));

        let mut text = PdfTextRows::default();
        let mut shown = Vec::new();
        for stream in raw.split("\nstream\n").skip(1) {
            let (body, _) = stream.split_once("endstream").unwrap();
            text.read_page(format!("\nstream\n{body}").as_bytes(), |fields| {
                shown.push(fields.to_vec());
                Ok(())
            })
            .unwrap();
        }
        assert!(text.is_complete());
        assert_eq!(
            shown,
            [vec![
                id.replace('|', "%7C"),
                "Café (report) \\ ????".into(),
                "tag".into(),
                String::new()
            ]]
        );
    }

    #[test]
    fn pdf_id_is_the_uppercase_truncated_domain_separated_sha256() {
        assert_eq!(
            pdf_document_id("r_test"),
            "EF1423A0F97A6E893FB9A4480871C886"
        );
    }
}
