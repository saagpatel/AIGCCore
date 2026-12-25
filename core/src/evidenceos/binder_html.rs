//! The one-page binder (`binder.html`).
//!
//! The page has no script and loads nothing: a strict content policy blocks
//! scripts, images, fonts, frames and network requests. Every claim and source
//! line is escaped. Clicking a claim follows a link to an anchor placed at the
//! first cited line, and a generated style rule (`:target` with `:has`) lights
//! the cited lines. Browsers without `:has` still land on the right line; the
//! lines are just not lit.

use super::binder::{CarriedSource, UnsupportedClaim};
use super::model::NarrativeClaimInput;
use std::fmt::Write;

pub const BINDER_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

pub struct BinderView<'a> {
    pub title: &'a str,
    pub pack_version: &'a str,
    pub run_id: &'a str,
    pub sources: &'a [CarriedSource],
    pub supported: &'a [NarrativeClaimInput],
    pub unsupported: &'a [UnsupportedClaim],
}

/// Escape text for HTML element content and attribute values.
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

struct Cite {
    anchor: String,
    source_index: usize,
    start: u64,
    end: u64,
}

fn cites_for(claim: &NarrativeClaimInput, sources: &[CarriedSource]) -> Vec<Cite> {
    claim
        .citations
        .iter()
        .enumerate()
        .filter_map(|(index, citation)| {
            let source_index = sources
                .iter()
                .position(|source| source.artifact_id == citation.artifact_id)?;
            Some(Cite {
                anchor: format!("c-{}-{}", claim.claim_id, index),
                source_index,
                start: citation.locator.get("start_line")?.as_u64()?,
                end: citation.locator.get("end_line")?.as_u64()?,
            })
        })
        .collect()
}

fn range_label(start: u64, end: u64) -> String {
    if start == end {
        format!("line {start}")
    } else {
        format!("lines {start} to {end}")
    }
}

const STYLE: &str = r#"
:root{color-scheme:dark light;--bg:#0b0e14;--panel:#121826;--text:#e8eefc;--muted:#a7b3d1;--accent:#65d6ff;--warn:#ffd166;--lit:rgba(255,209,102,.28);--lit-edge:#ffd166;--border:rgba(255,255,255,.14)}
@media (prefers-color-scheme:light){:root{--bg:#f6f8fc;--panel:#fff;--text:#111827;--muted:#4b5563;--accent:#0b5cad;--warn:#8a5a00;--lit:rgba(255,196,0,.35);--lit-edge:#a86b00;--border:rgba(0,0,0,.18)}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
header{padding:16px 20px;border-bottom:1px solid var(--border);background:var(--panel)}
h1{margin:0;font-size:1.25rem;color:var(--accent)}
h2{font-size:1rem;margin:0 0 8px}
.meta{color:var(--muted);font-size:.875rem;margin:4px 0}
.layout{display:grid;grid-template-columns:minmax(0,32%) minmax(0,1fr);gap:16px;padding:16px 20px;align-items:start}
@media (max-width:760px){.layout{grid-template-columns:minmax(0,1fr)}}
nav,main,section.claims,section.source,section.unsupported{min-width:0}
ol.claims>li,ol.unsupported>li,.claim-link,.meta,h1,h2{overflow-wrap:anywhere}
nav{position:sticky;top:0;max-height:100vh;overflow:auto;padding-right:4px}
section.claims,section.source,section.unsupported{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin-bottom:16px}
ol.claims,ol.unsupported{margin:0;padding-left:1.4rem}
ol.claims>li,ol.unsupported>li{margin:0 0 12px}
ul.cites{margin:4px 0 0;padding-left:1.1rem;font-size:.875rem}
a{color:var(--accent)}
a:focus-visible{outline:3px solid var(--lit-edge);outline-offset:2px}
.claim-link{font-weight:600}
.empty{color:var(--muted);font-style:italic}
.nosupport{color:var(--warn);font-size:.875rem}
ol.lines{margin:8px 0 0;padding:0 0 0 3.2rem;font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;border:1px solid var(--border);border-radius:6px;overflow-x:auto}
ol.lines>li{white-space:pre-wrap;overflow-wrap:anywhere;padding:0 8px;min-height:1.55em;border-left:3px solid transparent}
ol.lines>li::marker{color:var(--muted)}
.anchor{display:inline;scroll-margin-top:5rem}
"#;

/// Render the binder page.
pub fn render_binder_html(view: &BinderView<'_>) -> String {
    let mut css = String::from(STYLE);
    let mut claims_html = String::new();
    // Anchors to place inside source lines: (source index, line) -> anchor ids.
    let mut anchors: Vec<(usize, u64, String)> = Vec::new();

    for claim in view.supported {
        let cites = cites_for(claim, view.sources);
        let first = cites.first().map(|c| c.anchor.clone());
        let _ = write!(
            claims_html,
            "<li id=\"claim-{}\">",
            escape_html(&claim.claim_id)
        );
        match &first {
            Some(anchor) => {
                let _ = write!(
                    claims_html,
                    "<a class=\"claim-link\" href=\"#{}\">{}</a>",
                    escape_html(anchor),
                    escape_html(&claim.text)
                );
            }
            None => {
                let _ = write!(claims_html, "<span>{}</span>", escape_html(&claim.text));
            }
        }
        claims_html.push_str("<ul class=\"cites\">");
        for cite in &cites {
            let source = &view.sources[cite.source_index];
            let _ = write!(
                claims_html,
                "<li><a href=\"#{}\">{}, {}</a></li>",
                escape_html(&cite.anchor),
                escape_html(&source.file_name),
                range_label(cite.start, cite.end)
            );
            anchors.push((cite.source_index, cite.start, cite.anchor.clone()));
            let _ = write!(
                css,
                "body:has(#{a}:target) a[href=\"#{a}\"]{{outline:2px solid var(--lit-edge);outline-offset:2px}}\n",
                a = cite.anchor
            );
        }
        // Choosing any citation of a claim lights every range the claim cites.
        let any_target = cites
            .iter()
            .map(|cite| format!("#{}:target", cite.anchor))
            .collect::<Vec<_>>()
            .join(",");
        for cite in &cites {
            let _ = write!(
                css,
                "body:has({any_target}) #src-{n} ol.lines>li:nth-child(n+{s}):nth-child(-n+{e}){{background:var(--lit);border-left-color:var(--lit-edge)}}\n",
                n = cite.source_index + 1,
                s = cite.start,
                e = cite.end
            );
        }
        claims_html.push_str("</ul></li>");
    }

    let mut unsupported_html = String::new();
    for claim in view.unsupported {
        let _ = write!(
            unsupported_html,
            "<li id=\"claim-{}\">{} <span class=\"nosupport\">No supporting lines attached.</span></li>",
            escape_html(&claim.claim_id),
            escape_html(&claim.text)
        );
    }

    let mut sources_html = String::new();
    for (index, source) in view.sources.iter().enumerate() {
        let _ = write!(
            sources_html,
            "<section class=\"source\" id=\"src-{n}\" aria-labelledby=\"src-{n}-title\"><h2 id=\"src-{n}-title\">{name}</h2><p class=\"meta\">{lines} lines, {bytes} bytes. SHA-256 {sha}</p><ol class=\"lines\">",
            n = index + 1,
            name = escape_html(&source.file_name),
            lines = source.lines,
            bytes = source.bytes,
            sha = escape_html(&source.sha256)
        );
        let normalized = super::text_lines::normalize_text(&source.text);
        for (line_index, line) in normalized.lines().enumerate() {
            let line_no = line_index as u64 + 1;
            sources_html.push_str("<li>");
            for (_, _, anchor) in anchors
                .iter()
                .filter(|(s, l, _)| *s == index && *l == line_no)
            {
                let _ = write!(
                    sources_html,
                    "<a class=\"anchor\" id=\"{}\" aria-hidden=\"true\"></a>",
                    escape_html(anchor)
                );
            }
            sources_html.push_str(&escape_html(line));
            sources_html.push_str("</li>");
        }
        sources_html.push_str("</ol></section>");
    }

    let supported_body = if claims_html.is_empty() {
        "<p class=\"empty\">No claim has supporting lines yet.</p>".to_string()
    } else {
        format!("<ol class=\"claims\">{claims_html}</ol>")
    };
    let unsupported_body = if unsupported_html.is_empty() {
        "<p class=\"empty\">None. Every claim has supporting lines.</p>".to_string()
    } else {
        format!("<ol class=\"unsupported\">{unsupported_html}</ol>")
    };

    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><title>{title}</title><style>{css}</style></head><body>\n<header><h1>{title}</h1><p class=\"meta\">Evidence binder. Pack version {pack}. Run {run}. This page has no script and loads nothing from the network. Choose a claim to jump to the lines it cites. The bundle validator, not this page, checks that the cited lines still match the carried files.</p></header>\n<div class=\"layout\">\n<nav aria-label=\"Claims\"><section class=\"claims\"><h2>Claims with support ({n_supported})</h2>{supported_body}</section><section class=\"unsupported\"><h2>Claims with no support ({n_unsupported})</h2>{unsupported_body}</section></nav>\n<main aria-label=\"Sources\">{sources_html}</main>\n</div>\n</body></html>\n",
        csp = escape_html(BINDER_CONTENT_SECURITY_POLICY),
        title = escape_html(view.title),
        css = css,
        pack = escape_html(view.pack_version),
        run = escape_html(view.run_id),
        n_supported = view.supported.len(),
        n_unsupported = view.unsupported.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::super::binder::{plan_binder, CitationRefInput, ClaimInput, SourceFileInput};
    use super::*;

    fn page(sources: Vec<(&str, &str)>, claims: Vec<ClaimInput>) -> String {
        let sources: Vec<SourceFileInput> = sources
            .into_iter()
            .map(|(name, text)| SourceFileInput {
                file_name: name.to_string(),
                text: text.to_string(),
            })
            .collect();
        let plan = plan_binder(&sources, &claims).unwrap();
        render_binder_html(&BinderView {
            title: "Binder",
            pack_version: "1.1.0",
            run_id: "r_test",
            sources: &plan.sources,
            supported: &plan.supported,
            unsupported: &plan.unsupported,
        })
    }

    fn claim(text: &str, cites: &[(&str, u64, u64)]) -> ClaimInput {
        ClaimInput {
            text: text.to_string(),
            citations: cites
                .iter()
                .map(|(file, s, e)| CitationRefInput {
                    file_name: file.to_string(),
                    start_line: *s,
                    end_line: *e,
                })
                .collect(),
        }
    }

    #[test]
    fn every_link_lands_on_an_element_and_cited_lines_get_a_lit_rule() {
        let html = page(
            vec![("a.md", "one\ntwo\nthree\nfour"), ("b.txt", "x\ny")],
            vec![
                claim("First claim", &[("a.md", 2, 3), ("b.txt", 1, 1)]),
                claim("Second claim", &[("a.md", 4, 4)]),
            ],
        );
        let mut checked = 0;
        for part in html.split("href=\"#").skip(1) {
            let target = part.split('"').next().unwrap();
            assert!(
                html.contains(&format!("id=\"{target}\"")),
                "link to #{target} has no target"
            );
            checked += 1;
        }
        assert!(
            checked >= 6,
            "expected claim and citation links, saw {checked}"
        );
        // Choosing either citation of the first claim lights both of its ranges.
        assert!(html.contains(
            "body:has(#c-C0001-0:target,#c-C0001-1:target) #src-1 ol.lines>li:nth-child(n+2):nth-child(-n+3)"
        ));
        assert!(html.contains(
            "body:has(#c-C0001-0:target,#c-C0001-1:target) #src-2 ol.lines>li:nth-child(n+1):nth-child(-n+1)"
        ));
        // A claim with one citation lights only its own range.
        assert!(html.contains(
            "body:has(#c-C0002-0:target) #src-1 ol.lines>li:nth-child(n+4):nth-child(-n+4)"
        ));
        // The anchor sits on the first cited line of its own file.
        let source_one = html.split("id=\"src-1\"").nth(1).unwrap();
        let li_two = source_one.split("<li>").nth(2).unwrap();
        assert!(
            li_two.starts_with("<a class=\"anchor\" id=\"c-C0001-0\""),
            "{li_two}"
        );
    }

    #[test]
    fn claims_without_support_have_their_own_visible_list() {
        let html = page(
            vec![("a.md", "one")],
            vec![
                claim("Backed", &[("a.md", 1, 1)]),
                claim("Unbacked claim", &[]),
            ],
        );
        let supported = html.split("Claims with no support").next().unwrap();
        assert!(!supported.contains("Unbacked claim"));
        let rest = html.split("Claims with no support (1)").nth(1).unwrap();
        assert!(rest.contains("Unbacked claim"));
        assert!(rest.contains("No supporting lines attached."));
        // With none missing, the section still says so instead of vanishing.
        let all_backed = page(
            vec![("a.md", "one")],
            vec![claim("Backed", &[("a.md", 1, 1)])],
        );
        assert!(all_backed.contains("Claims with no support (0)"));
        assert!(all_backed.contains("None. Every claim has supporting lines."));
    }

    #[test]
    fn hostile_text_is_escaped_and_the_page_loads_nothing() {
        let hostile = "<script>alert(1)</script>\n<img src=x onerror=alert(2)>\n\"'&";
        let html = page(
            vec![("a<b>.md", hostile)],
            vec![claim("<b onmouseover=x>claim</b>", &[("a<b>.md", 1, 3)])],
        );
        assert!(!html.contains("<script"), "raw script tag");
        assert!(!html.contains("<img"), "raw image tag");
        assert!(!html.contains("<b onmouseover"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("a&lt;b&gt;.md"));
        assert!(html.contains("&quot;&#39;&amp;"));
        assert!(html.contains("default-src &#39;none&#39;"));
        for forbidden in ["<link", "<iframe", "@import", "url(", " src=\"", "<form"] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn line_endings_do_not_shift_the_lit_lines() {
        let html = page(
            vec![("a.md", "one\r\ntwo\r\nthree\r\n")],
            vec![claim("C", &[("a.md", 2, 3)])],
        );
        assert!(html.contains("nth-child(n+2):nth-child(-n+3)"));
        assert_eq!(html.matches("<li><a class=\"anchor\"").count(), 1);
        assert!(!html.contains('\r'));
    }
    const FIXTURE: &str = "../../../tests/ui/fixtures/binder-long-claim.html";

    /// The page the browser layout test opens. It holds a claim with no break
    /// opportunity, which used to push the page 169 pixels off to the side at
    /// 390 pixels wide. Run with UPDATE_BINDER_FIXTURE=1 to rewrite the file.
    #[test]
    fn the_layout_fixture_matches_the_renderer_and_the_columns_can_shrink() {
        let long = "unbroken".repeat(24);
        let sources = [SourceFileInput {
            file_name: "notes.md".to_string(),
            text: "first line\nsecond line\nthird line".to_string(),
        }];
        let claims = [
            claim(
                &format!("Long and supported: {long}"),
                &[("notes.md", 2, 3)],
            ),
            claim(&format!("Long and unsupported: {long}"), &[]),
        ];
        let plan = plan_binder(&sources, &claims).unwrap();
        let html = render_binder_html(&BinderView {
            title: "Layout fixture",
            pack_version: "1.1.0",
            run_id: "r_fixture",
            sources: &plan.sources,
            supported: &plan.supported,
            unsupported: &plan.unsupported,
        });
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/evidenceos")
            .join(FIXTURE);
        if std::env::var("UPDATE_BINDER_FIXTURE").is_ok() {
            std::fs::write(&path, &html).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&path).expect("fixture exists"),
            html,
            "run with UPDATE_BINDER_FIXTURE=1 to refresh {FIXTURE}"
        );
        // Grid tracks and cards may shrink below their content, and long words wrap.
        assert!(html.contains("grid-template-columns:minmax(0,32%) minmax(0,1fr)"));
        assert!(
            html.contains("@media (max-width:760px){.layout{grid-template-columns:minmax(0,1fr)}}")
        );
        assert!(html.contains("section.claims,section.source,section.unsupported{min-width:0}"));
        assert!(html.contains(".claim-link,.meta,h1,h2{overflow-wrap:anywhere}"));
    }
}
