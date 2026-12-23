// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE VALUES THAT BIND A CARD OR A CERTIFICATE TO ONE PERSON
//! (`stsPivCardUuid`, `stsCertificateBinding`), held to their form at every
//! write.
//!
//! A value outside its grammar would bind nothing and say nothing, and one
//! that another entry holds too would make a certificate name two people. So
//! each is put in its canonical form as it is written, a malformed one is
//! refused, and so is one of another entry of the realm.

use std::sync::LazyLock;

use regex::Regex;
use sts_core::errors::{codes, ErrorCode};
use sts_ldap::service_dn::normalize_dn;

use crate::directory::Directory;
use crate::entries::Field;
use crate::entry::Attributes;

const CARD_UUID: &str = "stspivcarduuid";
const BINDING: &str = "stscertificatebinding";
/// How much of a refused value the refusal repeats.
const SHOWN_CARD: usize = 64;
const SHOWN_BINDING: usize = 96;
/// The hexadecimal digits of a SHA-256.
const SHA256_DIGITS: usize = 64;
const MOST_SERIAL_DIGITS: usize = 40;
const MOST_KEY_ID_DIGITS: usize = 128;
const MOST_SUBJECT: usize = 1024;

static CARD_FORM: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        .ok()
});

/// `urn:uuid:` taken off and lower-cased, or None where it is no card UUID.
// A hot path (every entry filed asks it), so it carries no span.
pub(crate) fn card_uuid_of(value: &str) -> Option<String> {
    let text = value.trim().to_lowercase();
    let text = text.strip_prefix("urn:uuid:").unwrap_or(&text);
    let empty = text.chars().all(|c| c == '0' || c == '-');
    let formed = CARD_FORM.as_ref().is_some_and(|f| f.is_match(text));
    (formed && !empty).then(|| text.to_string())
}

// `text` cut at every one of `separators` that no backslash escapes.
fn split_unescaped(text: &str, separators: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut at = String::new();
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        if c == '\\' {
            at.push(c);
            at.extend(rest.next());
        } else if separators.contains(c) {
            parts.push(std::mem::take(&mut at));
        } else {
            at.push(c);
        }
    }
    parts.push(at);
    parts
}

fn attribute_of(ava: &str) -> String {
    match ava.split_once('=') {
        None => ava.trim().to_lowercase(),
        Some((ty, value)) => format!(
            "{}={}",
            ty.trim().to_lowercase(),
            value.trim().to_lowercase()
        ),
    }
}

// `canonicalDn()`: an RDN is a set, so its attributes are sorted.
fn canonical_dn(dn: &str) -> String {
    let rdns = split_unescaped(dn.trim(), ",;").into_iter().map(|rdn| {
        let mut all: Vec<String> = split_unescaped(&rdn, "+")
            .iter()
            .map(|ava| attribute_of(ava))
            .filter(|ava| !ava.is_empty())
            .collect();
        all.sort();
        all.join("+")
    });
    let rdns: Vec<String> = rdns.filter(|rdn| !rdn.is_empty()).collect();
    rdns.join(",")
}

fn subject_of(dn: &str) -> Option<String> {
    let dn = canonical_dn(dn);
    let most = dn.encode_utf16().count() <= MOST_SUBJECT;
    (most && !dn.is_empty()).then_some(dn)
}

// Hexadecimal, lower-cased, its colons and spaces taken out.
fn hex_of(value: &str) -> Option<String> {
    let text: String = value
        .to_lowercase()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let formed =
        !text.is_empty() && text.chars().all(|c| c.is_ascii_hexdigit());
    formed.then_some(text)
}

fn digest_of(value: &str) -> Option<String> {
    let text = value.trim().to_lowercase();
    let bare = ["sha256:", "sha-256:"]
        .iter()
        .find_map(|p| text.strip_prefix(p))
        .unwrap_or(&text);
    hex_of(bare).filter(|h| h.len() == SHA256_DIGITS)
}

// An issuer's digest, and what follows it.
fn scoped(rest: &str) -> Option<(String, &str)> {
    let (issuer, after) = rest.split_once(':')?;
    Some((digest_of(issuer)?, after))
}

/// `bindingValueOf()`: a certificate sign-in binding in its canonical form,
/// or None where it is not in the grammar.
#[tracing::instrument(level = "debug")]
pub fn binding_value_of(value: &str) -> Option<String> {
    let (method, rest) = value.trim().split_once(':')?;
    let method = method.trim().to_lowercase();
    let held = match method.as_str() {
        "certificate-sha256" | "spki-sha256" => digest_of(rest)?,
        "issuer-serial" => {
            let (issuer, serial) = scoped(rest)?;
            let serial = hex_of(serial)?;
            let bare = serial.trim_start_matches('0');
            let bare = if bare.is_empty() { "0" } else { bare };
            if bare.len() > MOST_SERIAL_DIGITS {
                return None;
            }
            format!("{issuer}:{bare}")
        }
        "issuer-ski" => {
            let (issuer, ski) = scoped(rest)?;
            let ski = hex_of(ski)?;
            if ski.len() > MOST_KEY_ID_DIGITS || ski.len() % 2 != 0 {
                return None;
            }
            format!("{issuer}:{ski}")
        }
        "issuer-subject" => {
            let (issuer, subject) = scoped(rest)?;
            format!("{issuer}:{}", subject_of(subject)?)
        }
        "subject" => subject_of(rest)?,
        _ => return None,
    };
    Some(format!("{method}:{held}"))
}

fn start_of(value: &str, most: usize) -> String {
    let units: Vec<u16> = value.encode_utf16().take(most).collect();
    String::from_utf16_lossy(&units)
}

impl Directory {
    // Whether an entry other than this one holds a value.
    fn held_elsewhere(&self, r: usize, dn: &str, f: Field, v: &str) -> bool {
        let own = normalize_dn(Some(dn));
        self.realms().get(r).is_some_and(|t| {
            t.entries.holding(f, v).iter().any(|(k, _)| **k != *own)
        })
    }

    /// `pivCardUuidRefusal()` and `certificateBindingRefusal()`: the values
    /// put in their canonical form in place, or why they are refused.
    // A hot path (every entry written asks it), so it carries no span.
    pub(crate) fn identity_value_refusal(
        &self,
        r: usize,
        dn: &str,
        attributes: &mut Attributes,
    ) -> Option<(ErrorCode, String)> {
        let given = attributes.get(CARD_UUID).cloned().unwrap_or_default();
        if !given.is_empty() {
            let mut out: Vec<String> = Vec::new();
            for value in &given {
                let Some(one) = card_uuid_of(value) else {
                    return Some((
                        codes::STS_PIV_0034,
                        format!(
                            "stsPivCardUuid holds a card UUID in RFC 9562 \
                             form (8-4-4-4-12 hexadecimal digits, optionally \
                             after urn:uuid:), and \"{}\" is not one.",
                            start_of(value, SHOWN_CARD)
                        ),
                    ));
                };
                if !out.contains(&one) {
                    out.push(one);
                }
            }
            let taken = out
                .iter()
                .find(|v| self.held_elsewhere(r, dn, Field::CardUuid, v));
            if let Some(one) = taken {
                return Some((
                    codes::STS_PIV_0035,
                    format!(
                        "The card UUID {one} is already in stsPivCardUuid on \
                         another entry of this realm; a card names one \
                         person."
                    ),
                ));
            }
            attributes.insert(CARD_UUID.to_string(), out);
        }
        let given = attributes.get(BINDING).cloned().unwrap_or_default();
        if given.is_empty() {
            return None;
        }
        let mut out: Vec<String> = Vec::new();
        for value in &given {
            let Some(one) = binding_value_of(value) else {
                return Some((
                    codes::STS_TLS_0069,
                    format!(
                        "stsCertificateBinding holds one certificate sign-in \
                         binding per value — certificate-sha256:, \
                         issuer-serial:, issuer-ski:, spki-sha256:, \
                         issuer-subject: or subject:, each with its issuer's \
                         SubjectPublicKeyInfo SHA-256 where it names one — \
                         and \"{}\" is not one.",
                        start_of(value, SHOWN_BINDING)
                    ),
                ));
            };
            if !out.contains(&one) {
                out.push(one);
            }
        }
        let taken = out
            .iter()
            .find(|v| self.held_elsewhere(r, dn, Field::CertificateBinding, v));
        if let Some(one) = taken {
            return Some((
                codes::STS_TLS_0070,
                format!(
                    "The certificate sign-in binding {one} is already in \
                     stsCertificateBinding on another entry of this realm; a \
                     binding names one person."
                ),
            ));
        }
        attributes.insert(BINDING.to_string(), out);
        None
    }
}
