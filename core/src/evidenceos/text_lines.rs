//! Plain-text line citations (`TEXT_LINE_RANGE_V1`).
//!
//! A citation names `start_line` and `end_line` (both 1-based, inclusive) and
//! the SHA-256 of the normalized full text. Normalization is deliberately
//! small: `\r\n` and lone `\r` become `\n`. Nothing is trimmed and no Unicode
//! form is changed. A final line break does not start another line, so
//! `"a\nb\n"` has two lines.

use crate::determinism::run_id::sha256_hex;
use crate::error::{CoreError, CoreResult};
use serde_json::{json, Value};

pub const TEXT_LINE_RANGE_V1: &str = "TEXT_LINE_RANGE_V1";

/// Normalize line endings so that line numbers do not depend on the platform
/// that pasted the text.
pub fn normalize_text(raw: &str) -> String {
    raw.replace("\r\n", "\n").replace('\r', "\n")
}

/// Number of lines in `raw` after normalization. Empty text has no lines.
pub fn line_count(raw: &str) -> u64 {
    normalize_text(raw).lines().count() as u64
}

/// SHA-256 (lowercase hex) of the normalized text.
pub fn normalized_text_sha256(raw: &str) -> String {
    sha256_hex(normalize_text(raw).as_bytes())
}

/// The range that covers every line of `raw`, or an error when it has none.
pub fn whole_text_range(raw: &str) -> CoreResult<(u64, u64)> {
    match line_count(raw) {
        0 => Err(CoreError::EvidenceOsValidation(
            "text has no lines to cite".to_string(),
        )),
        last => Ok((1, last)),
    }
}

/// Refuse a range that does not exist in a text with `last` lines.
pub fn check_line_range(last: u64, start_line: u64, end_line: u64) -> CoreResult<()> {
    if start_line < 1 || end_line < start_line {
        return Err(CoreError::EvidenceOsValidation(format!(
            "line range {start_line}-{end_line} is invalid: lines start at 1 and the end cannot come before the start"
        )));
    }
    if end_line > last {
        return Err(CoreError::EvidenceOsValidation(format!(
            "line range {start_line}-{end_line} is past the last line ({last})"
        )));
    }
    Ok(())
}

fn check_range(raw: &str, start_line: u64, end_line: u64) -> CoreResult<()> {
    check_line_range(line_count(raw), start_line, end_line)
}

/// The words on lines `start_line..=end_line` of `raw`, joined with `\n`.
pub fn lines_in_range(raw: &str, start_line: u64, end_line: u64) -> CoreResult<String> {
    check_range(raw, start_line, end_line)?;
    let normalized = normalize_text(raw);
    let selected: Vec<&str> = normalized
        .lines()
        .skip((start_line - 1) as usize)
        .take((end_line - start_line + 1) as usize)
        .collect();
    Ok(selected.join("\n"))
}

/// The `locator` object of a `TEXT_LINE_RANGE_V1` citation, from a hash and a
/// range that have already been checked against the text.
pub fn locator_value(start_line: u64, end_line: u64, text_sha256: &str) -> Value {
    json!({
        "start_line": start_line,
        "end_line": end_line,
        "text_sha256": text_sha256,
    })
}

/// Running count of lines that hold something other than whitespace:
/// `prefix[n]` is how many of the first `n` lines are not blank. A range
/// `start..=end` holds only blank lines when `prefix[end] == prefix[start - 1]`.
pub fn non_blank_prefix(raw: &str) -> Vec<u32> {
    let normalized = normalize_text(raw);
    let mut prefix = vec![0u32];
    for line in normalized.lines() {
        let last = *prefix.last().expect("prefix starts with one entry");
        prefix.push(last + u32::from(!line.trim().is_empty()));
    }
    prefix
}

/// Refuse a range that exists but holds only blank lines: a citation of nothing.
pub fn check_range_not_blank(prefix: &[u32], start_line: u64, end_line: u64) -> CoreResult<()> {
    let (start, end) = (start_line as usize, end_line as usize);
    // Reversed, zero and past-the-end ranges hold nothing to cite either; check
    // them first so the lookups below cannot go out of bounds.
    if start == 0 || start > end || end >= prefix.len() || prefix[end] == prefix[start - 1] {
        return Err(CoreError::EvidenceOsValidation(format!(
            "line range {start_line}-{end_line} holds only blank lines, so it cites nothing"
        )));
    }
    Ok(())
}

/// Build the `locator` object of a `TEXT_LINE_RANGE_V1` citation. The range
/// must exist in `raw` and must hold some text.
pub fn text_line_locator(raw: &str, start_line: u64, end_line: u64) -> CoreResult<Value> {
    check_range(raw, start_line, end_line)?;
    check_range_not_blank(&non_blank_prefix(raw), start_line, end_line)?;
    Ok(locator_value(
        start_line,
        end_line,
        &normalized_text_sha256(raw),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_lookup_returns_exactly_the_cited_words() {
        let text = "alpha\nbeta\ngamma\ndelta\n";
        assert_eq!(lines_in_range(text, 2, 3).unwrap(), "beta\ngamma");
        assert_eq!(lines_in_range(text, 1, 1).unwrap(), "alpha");
        assert_eq!(lines_in_range(text, 4, 4).unwrap(), "delta");
    }

    #[test]
    fn range_past_the_last_line_or_out_of_order_is_refused() {
        let text = "one\ntwo\nthree";
        assert_eq!(line_count(text), 3);
        for (start, end) in [(1, 4), (4, 4), (0, 2), (3, 2)] {
            assert!(
                lines_in_range(text, start, end).is_err(),
                "{start}-{end} must be refused"
            );
            assert!(
                text_line_locator(text, start, end).is_err(),
                "{start}-{end} must be refused"
            );
        }
        assert!(whole_text_range("").is_err());
    }

    #[test]
    fn a_range_of_only_blank_lines_cites_nothing_and_is_refused() {
        let text = "alpha\n\n   \n\t\nbeta\n";
        assert!(text_line_locator(text, 2, 4).is_err());
        assert!(text_line_locator(text, 3, 3).is_err());
        let message = text_line_locator(text, 2, 2).unwrap_err().to_string();
        assert!(message.contains("only blank lines"), "{message}");
        // A range with any text in it is fine, even when it starts or ends blank.
        assert!(text_line_locator(text, 1, 2).is_ok());
        assert!(text_line_locator(text, 4, 5).is_ok());
        assert!(text_line_locator(text, 2, 5).is_ok());
        assert_eq!(non_blank_prefix(text), vec![0, 1, 1, 1, 1, 2]);
        // The public helper itself never panics on a reversed, zero or past-the-end range.
        let one_line = non_blank_prefix("only");
        for (start, end) in [(3, 1), (0, 1), (2, 2), (1, 0), (u64::MAX, 1)] {
            assert!(
                check_range_not_blank(&one_line, start, end).is_err(),
                "{start}-{end}"
            );
        }
        assert!(check_range_not_blank(&one_line, 1, 1).is_ok());
    }

    #[test]
    fn line_endings_are_normalized_before_counting_and_hashing() {
        let unix = "a\nb\nc\n";
        let windows = "a\r\nb\r\nc\r\n";
        let old_mac = "a\rb\rc\r";
        for text in [unix, windows, old_mac] {
            assert_eq!(line_count(text), 3);
            assert_eq!(lines_in_range(text, 2, 3).unwrap(), "b\nc");
            assert_eq!(normalized_text_sha256(text), sha256_hex(b"a\nb\nc\n"));
        }
        // An extra blank line is a real line; a final line break is not.
        assert_eq!(line_count("a\n\n"), 2);
        assert_eq!(line_count("a\n"), 1);
        assert_eq!(whole_text_range("x\ny").unwrap(), (1, 2));
        let locator = text_line_locator("a\r\nb", 1, 2).unwrap();
        assert_eq!(locator["text_sha256"], sha256_hex(b"a\nb"));
        assert_ne!(
            text_line_locator("a\nB", 1, 2).unwrap()["text_sha256"],
            locator["text_sha256"]
        );
    }
}
