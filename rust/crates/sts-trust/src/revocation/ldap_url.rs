// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An RFC 4516 LDAP URL, held to the one search that names exactly one
//! entry (`parseLdapUrl()`), and the percent-encoding its DN is written in.

use std::sync::LazyLock;

use regex::Regex;

/// What a base-object search of one entry needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapUrl {
    pub tls: bool,
    pub host: String,
    pub port: u32,
    pub dn: String,
    pub attributes: Vec<String>,
    pub filter: String,
}

static URL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(ldaps?)://([^/?]*)(?:/([^?]*)(?:\?([^?]*)(?:\?([^?]*)(?:\?([^?]*)(?:\?([^\n\r]*))?)?)?)?)?$",
    )
    .map_err(|e| tracing::error!("revocation: {}", e))
    .ok()
});

static HOST_PORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:\[([^\]]+)\]|([^:]+))(?::([0-9]+))?$")
        .map_err(|e| tracing::error!("revocation: {}", e))
        .ok()
});

/// `decodeURIComponent()`.
fn decoded(text: &str) -> Result<String, String> {
    let malformed = || "URI malformed".to_string();
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        if b != b'%' {
            out.push(b);
            at += 1;
            continue;
        }
        let digits = bytes
            .get(at + 1..at + 3)
            .filter(|d| d.iter().all(u8::is_ascii_hexdigit))
            .and_then(|d| std::str::from_utf8(d).ok())
            .ok_or_else(malformed)?;
        out.push(u8::from_str_radix(digits, 16).map_err(|_| malformed())?);
        at += 3;
    }
    String::from_utf8(out).map_err(|_| malformed())
}

/// `encodeURIComponent()`.
// Hot path: a formatter.
pub fn encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn list(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for one in text.split(',') {
        let value = decoded(one)?.trim().to_string();
        if !value.is_empty() {
            out.push(value);
        }
    }
    Ok(out)
}

/// `parseLdapUrl()`: `Err` is why the address is not one this service
/// searches.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse(text: &str) -> Result<LdapUrl, String> {
    let not_one = || "it is not an RFC 4516 LDAP URL".to_string();
    let parts = URL
        .as_ref()
        .and_then(|r| r.captures(text))
        .ok_or_else(not_one)?;
    let part = |i: usize| parts.get(i).map_or("", |m| m.as_str());
    let scheme = part(1).to_lowercase();
    if part(2).is_empty() {
        return Err("it names no host — an ldap:/// address means \"the \
                    directory this client already uses\", and this service \
                    has none it could mean"
            .to_string());
    }
    let named = HOST_PORT
        .as_ref()
        .and_then(|r| r.captures(part(2)))
        .ok_or_else(|| format!("its host \"{}\" cannot be read", part(2)))?;
    let badly =
        |e: String| format!("it is not percent-encoded correctly: {}", e);
    let dn = decoded(part(3)).map_err(badly)?;
    let attributes = list(part(4)).map_err(badly)?;
    let scope = decoded(part(5)).map_err(badly)?.to_lowercase();
    let filter = decoded(part(6)).map_err(badly)?;
    let extensions = list(part(7)).map_err(badly)?;
    if !scope.is_empty() && scope != "base" {
        return Err(format!(
            "its scope is \"{}\", and only a base-object search names exactly one entry",
            scope
        ));
    }
    if let Some(critical) = extensions.iter().find(|e| e.starts_with('!')) {
        return Err(format!(
            "it carries a critical extension ({}) this service does not implement (RFC 4516 section 2.1)",
            critical
        ));
    }
    let tls = scheme == "ldaps";
    let port = match named.get(3) {
        // A number no port can be is refused where the request is built.
        Some(digits) => digits.as_str().parse().unwrap_or(u32::MAX),
        None if tls => 636,
        None => 389,
    };
    Ok(LdapUrl {
        tls,
        host: named
            .get(1)
            .or_else(|| named.get(2))
            .map_or_else(String::new, |m| m.as_str().to_string()),
        port,
        dn,
        attributes,
        filter: if filter.is_empty() {
            "(objectClass=*)".to_string()
        } else {
            filter
        },
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn one_entry_and_nothing_else() {
        let url = parse(
            "ldaps://[::1]:6360/cn=a%2Cb,o=x?certificateRevocationList;binary?base",
        )
        .unwrap();
        assert_eq!((url.host.as_str(), url.port), ("::1", 6360));
        assert_eq!(url.dn, "cn=a,b,o=x");
        assert!(url.tls);
        assert!(parse("ldap:///cn=a").unwrap_err().contains("names no host"));
        assert!(parse("ldap://a/cn=a??sub").unwrap_err().contains("scope"));
        assert!(parse("ldap://a/%zz").unwrap_err().contains("URI malformed"));
        assert!(parse("ldap://a/x????!bindname=y")
            .unwrap_err()
            .contains("critical extension"));
        assert_eq!(encoded("cn=a b,o=é"), "cn%3Da%20b%2Co%3D%C3%A9");
    }
}
