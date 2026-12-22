// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whether a server's certificate names the host that was dialled, as RFC
//! 9525 reads it (`outbound_tls.ts`'s `hostNameProblem()`): its
//! subjectAltName's DNS-IDs and IP-IDs, never the common name; a wildcard
//! only as the whole left-most label, in front of at least two more; an
//! address compared as an address.

use std::net::IpAddr;

use sts_pki::fields::certificate_facts;

fn names(pattern: &str, wanted: &str) -> bool {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern).to_lowercase();
    if pattern == wanted {
        return true;
    }
    let Some(rest) = pattern.strip_prefix("*.") else {
        return false;
    };
    rest.contains('.')
        && !rest.contains('*')
        && wanted
            .split_once('.')
            .is_some_and(|(label, parent)| !label.is_empty() && parent == rest)
}

/// `Err` is why the certificate does not name the host.
#[tracing::instrument(level = "debug", skip(leaf))]
pub fn names_host(leaf: &[u8], host: &str) -> Result<(), String> {
    let wanted = host.trim().trim_matches(['[', ']']);
    let wanted = wanted.strip_suffix('.').unwrap_or(wanted).to_lowercase();
    let held = certificate_facts(leaf)?.san;
    let (kind, matched) = match wanted.parse::<IpAddr>() {
        Ok(address) => (
            "IP: ",
            held.ip
                .iter()
                .any(|one| one.parse::<IpAddr>() == Ok(address)),
        ),
        Err(_) => (
            "Host: ",
            held.dns.iter().any(|pattern| names(pattern, &wanted)),
        ),
    };
    if matched && !wanted.is_empty() {
        return Ok(());
    }
    let shown: Vec<String> = held
        .dns
        .iter()
        .map(|one| format!("DNS:{one}"))
        .chain(held.ip.iter().map(|one| format!("IP Address:{one}")))
        .collect();
    Err(format!(
        "{kind}{wanted} is not in the certificate's subjectAltName ({}); the \
         common name is not consulted (RFC 9525 section 6.3)",
        if shown.is_empty() {
            "none".to_string()
        } else {
            shown.join(", ")
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::names;

    #[test]
    fn a_wildcard_is_one_whole_label() {
        assert!(names("*.Example.com", "a.example.com"));
        assert!(names("a.example.com.", "a.example.com"));
        for (pattern, host) in [
            ("*.example.com", "a.b.example.com"),
            ("*.example.com", "example.com"),
            ("f*.example.com", "foo.example.com"),
            ("*oo.example.com", "foo.example.com"),
            ("*.com", "example.com"),
            ("*.*.com", "a.b.com"),
            ("*", "example"),
        ] {
            assert!(!names(pattern, host), "{pattern} {host}");
        }
    }
}
