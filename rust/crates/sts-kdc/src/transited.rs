// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The transited field, RFC 4120 section 3.3.3.2: the realms a ticket
//! passed through, DOMAIN-X500-COMPRESS. `kerberos/krb5_trusts.ts`'s two
//! static methods.

use serde::Serialize;

/// A transited field read.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Path {
    pub realms: Vec<String>,
    /// It leaves out realms between two (",,"), which this KDC does not
    /// fill in and does not accept.
    pub elided: bool,
}

/// Writes a path, a realm below the one before it shortened to what it
/// adds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encode(list: &[String]) -> Vec<u8> {
    let mut parts: Vec<String> = Vec::with_capacity(list.len());
    let mut previous = "";
    for full in list {
        let added = full
            .strip_suffix(previous)
            .filter(|added| added.len() > 1 && added.ends_with('.'))
            .filter(|_| {
                !previous.is_empty()
                    && !previous.starts_with('/')
                    && !full.starts_with('/')
            });
        parts.push(
            added
                .unwrap_or(full)
                .replace('\\', "\\\\")
                .replace(',', "\\,"),
        );
        previous = full;
    }
    parts.join(",").into_bytes()
}

fn split(text: &str) -> Vec<String> {
    let mut raw = vec![String::new()];
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // A backslash at the very end stands for itself.
        let literal = if c == '\\' { chars.next() } else { None };
        match (c, literal) {
            (',', _) => raw.push(String::new()),
            (c, literal) => {
                if let Some(part) = raw.last_mut() {
                    part.push(literal.unwrap_or(c));
                }
            }
        }
    }
    raw
}

/// Reads a path. An empty first name is the client's realm and an empty
/// last one the server's; an empty one between is an elision.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decode(contents: &[u8], crealm: &str, srealm: &str) -> Path {
    let mut out = Path::default();
    if contents.is_empty() {
        return out;
    }
    let raw = split(&String::from_utf8_lossy(contents));
    let mut previous = String::new();
    for (index, part) in raw.iter().enumerate() {
        if part.is_empty() {
            if index == 0 {
                previous = crealm.to_string();
                out.realms.push(crealm.to_string());
            } else if index == raw.len() - 1 {
                out.realms.push(srealm.to_string());
            } else {
                out.elided = true;
            }
            continue;
        }
        let full = if previous.is_empty() {
            part.clone()
        } else if part.ends_with('.') {
            format!("{part}{previous}")
        } else if part.starts_with('/') {
            format!("{previous}{part}")
        } else {
            part.clone()
        };
        out.realms.push(full.clone());
        previous = full;
    }
    out
}
