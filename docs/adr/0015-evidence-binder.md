# 0015. Evidence Binder

## Status

Accepted — 2026-12-24

## Context

An export could cite one pasted text with one claim. The text itself was not in the bundle, only its hash, so a reader could not look up what a citation pointed at, and the validator could not tell whether a cited range existed. People work with several files and several claims, and want to open the evidence behind a sentence.

## Decision

`generate_evidence_binder` takes up to 12 plain text or Markdown files and a list of claims. Each claim cites lines in the files with `TEXT_LINE_RANGE_V1` (ADR 0014), more than once if needed. PDFs, drag and drop, signing and suggested evidence are out of scope.

- **Strict claims and unsupported claims are kept apart.** A claim with at least one citation is a strict claim in `citations_map.json` and the narrative. A claim with none is listed in `unsupported_claims.json` and in its own visible list on the page. It is never exported as a strict claim and never dropped.
- **The files travel with the bundle, as inputs.** The lock addendum (section 4.1) forbids raw input bytes in a `HASH_ONLY` bundle. A binder therefore records `export_profile.inputs: INCLUDE_INPUT_BYTES` and writes each file at `inputs_snapshot/artifacts/<artifact_id>/bytes`, as section 4.1.2 requires, where the existing hash check recomputes it. `exports/<pack>/attachments/sources_manifest.json` maps artifact ids to file names. The single-text export stays `HASH_ONLY`. The form lists every file before export, because the bundle then holds their full text.
- **The page is `exports/<pack>/attachments/binder.html`.** It has no script and loads nothing. A content security policy meta tag blocks scripts, images, fonts, frames, forms and network requests. Every file name, claim and source line is escaped; anchor ids and style rules are built from generated ids and numbers only. Choosing a claim follows a link to an anchor at the first cited line, and generated `:target` with `:has()` rules highlight the cited lines. Where `:has()` is not supported the link still lands on the line. The page follows the app's dark palette and has a light variant for `prefers-color-scheme: light`.
- **The validator checks the carried files and every citation into them** inside `CHK.CITATIONS.STRICT`. When a bundle has a `sources_manifest.json`, every carried file must be listed in it and in the run manifest, sit at exactly `inputs_snapshot/artifacts/<artifact_id>/bytes`, and match both hashes; a carried file the manifest leaves out is named. A carried source may be cited only by `TEXT_LINE_RANGE_V1`, with a range that exists and the hash of the normalized text. A bundle whose line citations name carried bytes but that has no manifest fails. Each broken citation is named as `claim_id#index (file)`, so changing one file fails only the citations into it; a changed file nothing cites is named by file. The artifact hash check also fails for the changed bytes.
- **A redaction region of type `TEXT_LINE_RANGE`** with `start_line` and `end_line` can cover a line citation that lies inside it. This only says the region contains the citation. Masking the carried text is the producer's job; the binder export writes no redactions, and text tagged PII, PHI, PCI or SECRET is blocked as before.
- **Limits.** 12 files, 1,000,000 bytes each and 4,000,000 in all, 200 claims of at most 4,000 characters, 20 citations per claim. Names end in `.txt`, `.md` or `.markdown` and are unique. A file with no lines, or a NUL character, is refused. The desktop form reads files as UTF-8 and refuses anything else instead of changing it.
- The run id follows the files (ids, hashes, names) and the claims, so changing either is a new run.

## Consequences

- A binder bundle is not private by hash alone: anyone holding it can read the files. Treat it like the files.
- Old bundles read as before. The new checks run only when a bundle has a sources manifest, or when line citations name carried input bytes. Input bytes carried by another producer, without line citations, are not affected.
- Very large citation sets cost one read and one hash per carried file, not per citation.
- The line list in the form is not virtualized; files near the size limit render slowly.

## Alternatives Considered

- Put the files under `attachments/sources/` while keeping `HASH_ONLY`. Rejected because it would contradict the locked profile and make the policy snapshot false.
- Embed the files in `binder.html` only. Rejected because the validator and any other reader need the bytes at a stable, hashed path.
- Script-driven highlighting. Rejected because a page that opens source text should have nothing in it that can run.
