// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/xml_format.ts`: A DOCUMENT THIS SERVICE WROTE, INDENTED FOR A
//! PERSON. It reads the text as tags and text, which is exact only for a
//! document whose values are escaped and which holds no comment, CDATA
//! section or mixed content. It is never for a caller's XML.

/// JavaScript's `String.prototype.trim()`: Unicode's white space without
/// U+0085, and with the byte order mark.
// A hot path, once per token of a document: no span.
pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(js_space)
}

/// One character of JavaScript's `\s`.
// A hot path, once per character: no span.
pub(crate) fn js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

/// The document's tags and the text between them, the blank ones dropped.
fn tokens(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find('<') {
        let Some(end) = rest[start..].find('>') else {
            break;
        };
        out.push(&rest[..start]);
        out.push(&rest[start..=start + end]);
        rest = &rest[start + end + 1..];
    }
    out.push(rest);
    out.retain(|one| !js_trim(one).is_empty());
    out
}

/// `XmlFormat.indent(xml)`: each element on its own line, two spaces deeper
/// than its parent; an element holding only text keeps it on its line.
#[tracing::instrument(level = "debug", skip_all)]
pub fn indent(xml: &str) -> String {
    let tokens = tokens(xml);
    let is_tag = |i: usize| tokens.get(i).is_some_and(|t| t.starts_with('<'));
    let is_close =
        |i: usize| tokens.get(i).is_some_and(|t| t.starts_with("</"));
    let mut out = String::with_capacity(xml.len() * 2);
    let mut depth = 0usize;
    let mut i = 0;
    while i < tokens.len() {
        let one = tokens[i];
        let mut line = vec![one];
        let mut deeper = false;
        if !is_tag(i) {
            line = vec![js_trim(one)];
        } else if is_close(i) {
            depth = depth.saturating_sub(1);
        } else if one.starts_with("<?")
            || one.starts_with("<!")
            || one.ends_with("/>")
        {
            // A line of its own, and nothing inside it.
        } else if !is_tag(i + 1) && is_close(i + 2) {
            line.extend([tokens[i + 1], tokens[i + 2]]);
        } else if is_close(i + 1) {
            line.push(tokens[i + 1]);
        } else {
            deeper = true;
        }
        out.push_str(&"  ".repeat(depth));
        i += line.len();
        line.iter().for_each(|part| out.push_str(part));
        out.push('\n');
        depth += usize::from(deeper);
    }
    out
}
