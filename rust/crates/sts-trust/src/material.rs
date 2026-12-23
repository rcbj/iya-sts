// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Certificates as callers hand them over: DER, PEM, or the bare base64 of
//! an `x5c` member. Read once, here, by `sts-pki`'s parser.

use std::sync::LazyLock;

use regex::Regex;
use sts_pki::fields::{certificate_facts, CertificateFacts};
use sts_pki::foreign::node_base64;
use sts_pki::path::entry::Entry;
use sts_pki::x509::keys::pem_to_der;

/// One certificate, not read yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cert {
    Der(Vec<u8>),
    /// PEM, or base64 without armour.
    Text(String),
}

impl From<&[u8]> for Cert {
    fn from(der: &[u8]) -> Cert {
        Cert::Der(der.to_vec())
    }
}

impl From<Vec<u8>> for Cert {
    fn from(der: Vec<u8>) -> Cert {
        Cert::Der(der)
    }
}

impl From<&str> for Cert {
    fn from(text: &str) -> Cert {
        Cert::Text(text.to_string())
    }
}

impl Cert {
    /// Whether anything at all was given.
    // Hot path: a comparison.
    pub fn is_empty(&self) -> bool {
        match self {
            Cert::Der(der) => der.is_empty(),
            Cert::Text(text) => text.trim().is_empty(),
        }
    }

    /// `derOf()`: re-encoded as OpenSSL holds it, `None` where it is no
    /// certificate.
    // Hot path: every certificate the door is handed.
    pub fn der(&self) -> Option<Vec<u8>> {
        self.entry().map(|e| e.der)
    }

    /// The same, parsed.
    // Hot path: as `der()`.
    pub fn entry(&self) -> Option<Entry> {
        match self {
            Cert::Der(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) if text.contains("-----BEGIN") => entry_of_pem(text),
                _ => Entry::from_der(bytes),
            },
            Cert::Text(text) if text.contains("-----BEGIN") => {
                entry_of_pem(text)
            }
            Cert::Text(text) => Entry::from_der(&node_base64(text)),
        }
    }
}

static CERTIFICATE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new("(?s)-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----")
        .map_err(|e| tracing::error!("material: {}", e))
        .ok()
});

/// Every CERTIFICATE block of a text, as it is written there.
// Hot path: every configured PEM setting goes through it.
pub fn blocks_of(text: &str) -> Vec<String> {
    CERTIFICATE.as_ref().map_or_else(Vec::new, |r| {
        r.find_iter(text).map(|m| m.as_str().to_string()).collect()
    })
}

/// The first certificate of a PEM text, parsed.
// Hot path: as `blocks_of()`.
pub fn entry_of_pem(pem: &str) -> Option<Entry> {
    let first = blocks_of(pem);
    Entry::from_der(&pem_to_der(first.first()?).ok()?)
}

/// The DER of a PEM's certificate, unread. `None` for what is not PEM:
/// never an empty certificate, which another empty one would equal.
// Hot path: as `blocks_of()`.
pub fn der_of_pem(pem: &str) -> Option<Vec<u8>> {
    match pem_to_der(pem) {
        Ok(der) if !der.is_empty() => Some(der),
        Ok(_) => None,
        Err(e) => {
            tracing::debug!("Caught in der_of_pem(): {e}");
            None
        }
    }
}

/// `stripPem()` equality: the same certificate in two PEM texts.
// Hot path: as `blocks_of()`.
pub fn same_pem(a: &str, b: &str) -> bool {
    let (a, b) = (der_of_pem(a), der_of_pem(b));
    a.is_some() && a == b
}

/// Whether subject and issuer are one name; `false` where it cannot be
/// read.
// Hot path: every configured anchor is sorted by it.
pub fn self_issued_pem(pem: &str) -> bool {
    facts_of_pem(pem).is_some_and(|f| f.self_issued)
}

/// A PEM certificate's facts.
// Hot path: as `self_issued_pem()`.
pub fn facts_of_pem(pem: &str) -> Option<CertificateFacts> {
    certificate_facts(&entry_of_pem(pem)?.der).ok()
}

/// The fingerprint a directory row is named by: SHA-256 in upper-case hex,
/// no colons.
// Hot path: as `self_issued_pem()`.
pub fn fingerprint_of(der: &[u8]) -> String {
    sts_pki::listener::fingerprint_colon_hex(der).replace(':', "")
}

/// A fingerprint a person typed, as a row holds it.
// Hot path: a formatter.
pub fn typed_fingerprint(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_uppercase()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn what_is_not_pem_is_no_certificate() {
        assert_eq!(der_of_pem(""), None);
        assert_eq!(der_of_pem("not a certificate *"), None);
        assert!(!same_pem("", ""));
        assert!(!same_pem("*", "*"));
    }
}
