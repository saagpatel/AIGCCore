//! Deterministic text PDF for the evidence index, and the check that a PDF is one.
//!
//! The file depends only on its text and the run ID: dates are fixed to the epoch, the document
//! ID is derived from the run ID, and the font is the standard PDF font Courier, whose glyphs all
//! have the same width, so wrapping needs no font metrics.

use crate::determinism::run_id::sha256_hex;

const FONT_SIZE: usize = 9;
const LEFT: usize = 50;
const TOP: usize = 742;
const LEADING: usize = 14;
/// The last baseline is at 742 - 49 * 14 = 56 points, inside the bottom margin.
const LINES_PER_PAGE: usize = 50;
/// 94 glyphs of 5.4 points fill 507.6 of the 512 points between the margins.
const COLUMNS: usize = 94;
/// WinAnsiEncoding from 0x80 to 0x9f; `None` where the encoding has no character. From 0xa0 to
/// 0xff its codes equal the Unicode code points.
#[rustfmt::skip]
const WIN_ANSI_80_9F: [Option<char>; 32] = [
    Some('€'), None,      Some('‚'), Some('ƒ'), Some('„'), Some('…'), Some('†'), Some('‡'),
    Some('ˆ'), Some('‰'), Some('Š'), Some('‹'), Some('Œ'), None,      Some('Ž'), None,
    None,      Some('‘'), Some('’'), Some('“'), Some('”'), Some('•'), Some('–'), Some('—'),
    Some('˜'), Some('™'), Some('š'), Some('›'), Some('œ'), None,      Some('ž'), Some('Ÿ'),
];
const CONTINUATION: &str = "  ";
/// Objects before the first page: catalog, page tree, font, document information.
const FIXED_OBJECTS: usize = 4;

/// Render lines of text, wrapping long ones and starting new pages as needed.
pub fn render_text_pdf(lines: &[String], run_id: &str) -> Vec<u8> {
    let wrapped: Vec<String> = lines.iter().flat_map(|line| wrap(line)).collect();
    assemble(&wrapped, run_id)
}

/// Check that `pdf` is exactly what this writer produces for `run_id` from the text it shows.
///
/// The text is read back from the file and written again. Equal bytes prove the fixed dates, the
/// run-derived ID, the pinned font and the page layout at once.
pub fn verify_text_pdf(pdf: &[u8], run_id: &str) -> Result<(), String> {
    let text = std::str::from_utf8(pdf)
        .ok()
        .filter(|text| text.is_ascii())
        .ok_or("not written by the deterministic PDF writer")?;
    let shown: Vec<String> = text
        .lines()
        .filter_map(|line| line.strip_prefix('(')?.strip_suffix(") Tj"))
        .map(str::to_string)
        .collect();
    for line in &shown {
        match glyph_count(line) {
            Some(count) if count <= COLUMNS => {}
            Some(_) => return Err("a line is wider than the page".to_string()),
            None => return Err("a line holds text the PDF writer cannot produce".to_string()),
        }
    }
    if assemble(&shown, run_id) != pdf {
        return Err(
            "bytes differ from the deterministic PDF writer's output for this run".to_string(),
        );
    }
    Ok(())
}

/// One string-literal token per input character, with the number of glyphs it shows.
fn encode(c: char) -> (String, usize) {
    // Written as octal to keep the file ASCII.
    if let Some(index) = WIN_ANSI_80_9F.iter().position(|known| *known == Some(c)) {
        return (format!("\\{:03o}", 0x80 + index), 1);
    }
    match c {
        '\\' | '(' | ')' => (format!("\\{c}"), 1),
        ' '..='~' => (c.to_string(), 1),
        '\u{a0}'..='\u{ff}' => (format!("\\{:03o}", c as u32), 1),
        // Not in WinAnsiEncoding: show the code point instead of dropping or garbling it.
        _ => {
            let code = format!("[U+{:04X}]", c as u32);
            let width = code.len();
            (code, width)
        }
    }
}

fn wrap(line: &str) -> Vec<String> {
    let mut wrapped = vec![String::new()];
    let mut used = 0;
    for (token, width) in line.chars().map(encode) {
        if used + width > COLUMNS {
            wrapped.push(CONTINUATION.to_string());
            used = CONTINUATION.len();
        }
        wrapped.last_mut().expect("never empty").push_str(&token);
        used += width;
    }
    wrapped
}

/// Glyphs shown by a literal, or `None` if `encode` cannot have written it. A bare bracket would
/// end the string early and let the rest of the line act as drawing commands.
fn glyph_count(literal: &str) -> Option<usize> {
    let mut rest = literal;
    let mut count = 0;
    while let Some(c) = rest.chars().next() {
        let length = match c {
            '\\' => match rest.get(1..4).map(|code| u8::from_str_radix(code, 8)) {
                Some(Ok(code)) if is_win_ansi_high(code) => 4,
                _ if rest[1..].starts_with(['\\', '(', ')']) => 2,
                _ => return None,
            },
            '(' | ')' => return None,
            ' '..='~' => 1,
            _ => return None,
        };
        rest = &rest[length..];
        count += 1;
    }
    Some(count)
}

fn is_win_ansi_high(code: u8) -> bool {
    match code {
        0..=0x7f => false,
        0x80..=0x9f => WIN_ANSI_80_9F[usize::from(code - 0x80)].is_some(),
        0xa0..=0xff => true,
    }
}

fn assemble(encoded_lines: &[String], run_id: &str) -> Vec<u8> {
    let pages: Vec<&[String]> = if encoded_lines.is_empty() {
        vec![&[]]
    } else {
        encoded_lines.chunks(LINES_PER_PAGE).collect()
    };
    let page_object = |index: usize| FIXED_OBJECTS + 1 + 2 * index;
    let kids: Vec<String> = (0..pages.len())
        .map(|index| format!("{} 0 R", page_object(index)))
        .collect();

    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            pages.len()
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
            .to_string(),
        "<< /CreationDate (D:19700101000000Z) /ModDate (D:19700101000000Z) >>".to_string(),
    ];
    for (index, page) in pages.iter().enumerate() {
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {} 0 R /Resources << /Font << /F1 3 0 R >> >> >>",
            page_object(index) + 1
        ));
        let mut stream = format!("BT\n/F1 {FONT_SIZE} Tf\n{LEFT} {TOP} Td\n");
        for (row, line) in page.iter().enumerate() {
            if row > 0 {
                stream.push_str(&format!("0 -{LEADING} Td\n"));
            }
            stream.push_str(&format!("({line}) Tj\n"));
        }
        stream.push_str("ET\n");
        objects.push(format!(
            "<< /Length {} >>\nstream\n{stream}endstream",
            stream.len()
        ));
    }

    let mut out = "%PDF-1.4\n".to_string();
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for (index, object) in objects.iter().enumerate() {
        xref.push_str(&format!("{:010} 00000 n \n", out.len()));
        out.push_str(&format!("{} 0 obj\n{object}\nendobj\n", index + 1));
    }
    let id = &sha256_hex(format!("AIGC_CORE_PDF_ID_V1\n{run_id}").as_bytes())[..32];
    let start = out.len();
    out.push_str(&format!(
        "{xref}trailer\n<< /Size {} /Root 1 0 R /Info 4 0 R /ID [<{id}> <{id}>] >>\nstartxref\n{start}\n%%EOF\n",
        objects.len() + 1
    ));
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::{render_text_pdf, verify_text_pdf, wrap, COLUMNS, LINES_PER_PAGE};

    fn lines(count: usize) -> Vec<String> {
        (0..count)
            .map(|n| format!("row {n} \\ (caf\u{e9}) \u{65e5}"))
            .collect()
    }

    #[test]
    fn accepts_its_own_files() {
        for count in [0, 1, LINES_PER_PAGE, LINES_PER_PAGE + 1, 500] {
            let pdf = render_text_pdf(&lines(count), "r_1");
            assert_eq!(verify_text_pdf(&pdf, "r_1"), Ok(()), "{count} lines");
        }
        let full = render_text_pdf(&["\u{e9}(\\".repeat(COLUMNS)], "r_1");
        assert_eq!(verify_text_pdf(&full, "r_1"), Ok(()));
    }

    #[test]
    fn shows_common_punctuation_as_one_glyph() {
        assert_eq!(
            wrap("\u{2019}\u{2013}\u{20ac}\u{178}"),
            ["\\222\\226\\200\\237"]
        );
        let every: String = super::WIN_ANSI_80_9F.iter().flatten().collect();
        assert_eq!(every.chars().count(), 27);
        assert_eq!(super::glyph_count(&wrap(&every)[0]), Some(27));
        let pdf = render_text_pdf(&[every], "r_1");
        assert_eq!(verify_text_pdf(&pdf, "r_1"), Ok(()));
    }

    #[test]
    fn refuses_a_changed_date_font_id_or_page() {
        let text = String::from_utf8(render_text_pdf(&lines(80), "r_1")).unwrap();
        for (from, to) in [
            ("/ModDate (D:1970", "/ModDate (D:2026"),
            ("/Courier", "/Helveti"),
            ("/ID [<", "/ID [<0"),
            ("/Count 2", "/Count 1"),
            ("0 -14 Td", "0 -99 Td"),
        ] {
            assert!(text.contains(from));
            let changed = text.replacen(from, to, 1);
            assert!(verify_text_pdf(changed.as_bytes(), "r_1").is_err(), "{to}");
        }
        assert!(verify_text_pdf(text.as_bytes(), "r_2").is_err());
        assert!(verify_text_pdf(&[text.as_bytes(), b"\n"].concat(), "r_1").is_err());
        assert!(verify_text_pdf(b"%PDF-1.4\n\xff", "r_1").is_err());
        assert!(verify_text_pdf(b"", "r_1").is_err());
    }

    #[test]
    fn refuses_a_line_wider_than_the_page() {
        let pdf = super::assemble(&["x".repeat(COLUMNS + 1)], "r_1");
        let error = verify_text_pdf(&pdf, "r_1").unwrap_err();
        assert!(error.contains("wider than the page"), "{error}");
    }

    #[test]
    fn refuses_commands_hidden_in_a_line() {
        for line in [
            "a) Tj 0 -900 Td (b",
            "a\\",
            "a\\n",
            "a\\101",
            "a\\201",
            "a\tb",
        ] {
            let pdf = super::assemble(&[line.to_string()], "r_1");
            let error = verify_text_pdf(&pdf, "r_1").unwrap_err();
            assert!(error.contains("cannot produce"), "{line:?}: {error}");
        }
    }

    #[test]
    fn wraps_only_when_the_line_is_full() {
        assert_eq!(wrap(""), [""]);
        assert_eq!(wrap(&"x".repeat(COLUMNS)).len(), 1);
        assert_eq!(wrap(&"x".repeat(COLUMNS + 1))[1], "  x");
        // A code point is never split across two lines.
        let near_end = format!("{}\u{65e5}", "x".repeat(COLUMNS - 1));
        assert_eq!(wrap(&near_end)[1], "  [U+65E5]");
    }
}
