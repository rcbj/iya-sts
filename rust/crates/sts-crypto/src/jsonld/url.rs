// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! jsonld.js's `url.js`: which text is an absolute IRI, and one resolved
//! against a base or made relative to it. Its own parser rather than a URL
//! library's, because an IRI that is signed is signed as jsonld.js writes
//! it.
//!
//! THESE ARE A HOT PATH, called for every identifier, so they carry no
//! span.

/// What a regular expression's `\s` matches.
pub(crate) fn is_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// `[a-zA-Z][a-zA-Z0-9+-.]*`; the class's `+-.` is a range, so a comma is
/// in it.
fn is_scheme(text: &str) -> bool {
    let mut letters = text.bytes();
    letters.next().is_some_and(|b| b.is_ascii_alphabetic())
        && letters
            .all(|b| b.is_ascii_alphanumeric() || (b'+'..=b'.').contains(&b))
}

/// `isAbsolute()`: a scheme or `_`, a colon, and no white space after it.
pub(super) fn is_absolute(text: &str) -> bool {
    text.split_once(':').is_some_and(|(scheme, rest)| {
        (scheme == "_" || is_scheme(scheme)) && !rest.chars().any(is_space)
    })
}

/// `parse()`, `full`.
#[derive(Debug, Default)]
struct Parts<'a> {
    href: String,
    /// The scheme and its colon.
    protocol: &'a str,
    authority: Option<String>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

/// The authority the expression takes after `//`, and its port: user
/// information if there is an `@` it can reach, a host, and digits.
fn authority(text: &str) -> (usize, Option<&str>) {
    let mut at = 0;
    let user = text.find([':', '@']).unwrap_or(text.len());
    if text[user..].starts_with('@') {
        at = user + 1;
    } else if text[user..].starts_with(':') {
        let rest = &text[user + 1..];
        let end = rest.find([':', '@']).unwrap_or(rest.len());
        if rest[end..].starts_with('@') {
            at = user + 1 + end + 1;
        }
    }
    let rest = &text[at..];
    at += rest.find([':', '/', '?', '#']).unwrap_or(rest.len());
    match text[at..].strip_prefix(':') {
        Some(port) => {
            let digits = port.bytes().take_while(u8::is_ascii_digit).count();
            (at + 1 + digits, Some(&port[..digits]))
        }
        None => (at, None),
    }
}

fn parse(text: &str) -> Parts<'_> {
    let mut out = Parts {
        href: text.to_string(),
        ..Parts::default()
    };
    let mut rest = text;
    if let Some(colon) = rest.find(':') {
        if is_scheme(&rest[..colon]) {
            out.protocol = &rest[..colon + 1];
            rest = &rest[colon + 1..];
        }
    }
    if let Some(after) = rest.strip_prefix("//") {
        let (end, port) = authority(after);
        let mut taken = after[..end].to_string();
        if matches!(
            (out.protocol, port),
            ("https:", Some("443")) | ("http:", Some("80"))
        ) {
            let default = format!(":{}", port.unwrap_or_default());
            taken = taken.replacen(&default, "", 1);
            out.href = out.href.replacen(&default, "", 1);
        }
        out.authority = Some(taken);
        rest = &after[end..];
    }
    if let Some((before, fragment)) = rest.split_once('#') {
        out.fragment = Some(fragment);
        rest = before;
    }
    if let Some((before, query)) = rest.split_once('?') {
        out.query = Some(query);
        rest = before;
    }
    out.path = rest;
    out
}

/// `removeDotSegments()`.
fn remove_dot_segments(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let input: Vec<&str> = path.split('/').collect();
    let mut output: Vec<&str> = Vec::new();
    for (at, next) in input.iter().enumerate() {
        let done = at + 1 == input.len();
        match *next {
            "." => {}
            ".." => {
                output.pop();
            }
            other => {
                output.push(other);
                continue;
            }
        }
        if done {
            output.push("");
        }
    }
    if path.starts_with('/') && output.first().is_some_and(|s| !s.is_empty()) {
        output.insert(0, "");
    }
    if output == [""] {
        return "/".to_string();
    }
    output.join("/")
}

/// `prependBase()`: `iri` against `base`; a `None` base is `null`, under
/// which nothing is resolved.
pub(super) fn prepend_base(base: Option<&str>, iri: &str) -> String {
    let Some(base) = base else {
        return iri.to_string();
    };
    if is_absolute(iri) {
        return iri.to_string();
    }
    let base = parse(base);
    let rel = parse(iri);
    let (authority, mut path, query);
    if rel.authority.is_some() {
        authority = rel.authority.clone();
        path = rel.path.to_string();
        query = rel.query;
    } else {
        authority = base.authority.clone();
        if rel.path.is_empty() {
            path = base.path.to_string();
            query = rel.query.or(base.query);
        } else {
            if rel.path.starts_with('/') {
                path = rel.path.to_string();
            } else {
                let cut = base.path.rfind('/').map_or(0, |at| at + 1);
                path = base.path[..cut].to_string();
                let host =
                    base.authority.as_deref().is_some_and(|a| !a.is_empty());
                if (!path.is_empty() || host) && !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(rel.path);
            }
            query = rel.query;
        }
    }
    if !rel.path.is_empty() {
        path = remove_dot_segments(&path);
    }
    let mut out = base.protocol.to_string();
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(&authority);
    }
    out.push_str(&path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = rel.fragment {
        out.push('#');
        out.push_str(fragment);
    }
    if out.is_empty() {
        out.push_str("./");
    }
    out
}

/// `removeBase()`: `iri` as a reference from `base`, where it is under it.
pub(super) fn remove_base(base: Option<&str>, iri: &str) -> String {
    let Some(base) = base else {
        return iri.to_string();
    };
    let base = parse(base);
    let mut root = String::new();
    if !base.href.is_empty() {
        root.push_str(base.protocol);
        root.push_str("//");
        root.push_str(base.authority.as_deref().unwrap_or(""));
    } else if !iri.starts_with("//") {
        root.push_str("//");
    }
    let Some(under) = iri.strip_prefix(root.as_str()) else {
        return iri.to_string();
    };
    let rel = parse(under);
    let base_path = remove_dot_segments(base.path);
    let iri_path = remove_dot_segments(rel.path);
    let from: Vec<&str> = base_path.split('/').collect();
    let to: Vec<&str> = iri_path.split('/').collect();
    let named = |part: Option<&str>| part.is_some_and(|p| !p.is_empty());
    let last = usize::from(!(named(rel.fragment) || named(rel.query)));
    let mut shared = 0;
    while shared < from.len()
        && to.len() - shared > last
        && from[shared] == to[shared]
    {
        shared += 1;
    }
    let up = (from.len() - shared).saturating_sub(1);
    let mut out = "../".repeat(up);
    out.push_str(&to[shared..].join("/"));
    if let Some(query) = rel.query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = rel.fragment {
        out.push('#');
        out.push_str(fragment);
    }
    if out.is_empty() {
        out.push_str("./");
    }
    out
}
