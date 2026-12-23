// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD 10. WHAT DOES NOT DECODE IS NEVER TAKEN FOR NOTHING. An HMAC key,
//! a certificate or a salt that failed to decode and became empty is a value
//! everybody knows: anybody computes a MAC under an empty key, and two
//! certificates that do not read are equal.
//!
//! A decoder of bytes (`decode…`, `pem_to_der`) answers a `Result` or an
//! `Option`, and its caller refuses. What this refuses is a default anywhere
//! in the chain on such a call. PLACES are the ones where empty is right,
//! each with why. Text that is percent- or form-decoded is not bytes, and
//! is not read here.

#![allow(clippy::unwrap_used)] // tests

use regex::Regex;
use sts_guards::{is_service_code, listed, ratchet, Workspace};

/// `file|function`, and why nothing decides on the empty value.
const PLACES: &[(&str, &str)] = &[
    (
        "bins/sts-runtime/src/admin_certificates.rs|wrapped",
        "a view of a certificate the authority made: '' is shown as none",
    ),
    (
        "bins/sts-runtime/src/family_kerberos/tokens.rs|decode",
        "the next statement refuses an empty token",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/issuer.rs|body",
        "the header of a request already decrypted, for the console's row",
    ),
    (
        "bins/sts-runtime/src/family_oid4vc/issuer.rs|token",
        "what an unverified token says, asked after the checks on it; a \
         token that does not read says nothing",
    ),
    (
        "crates/sts-core/src/secrets/forms.rs|node_base64",
        "node's own reading; what it is given was cleaned above",
    ),
    (
        "crates/sts-crypto/src/dkim.rs|dkim_verify",
        "a signature's value: no signature is empty",
    ),
    (
        "crates/sts-crypto/src/secrets.rs|lenient_b64",
        "node's own reading; what it is given was cleaned above",
    ),
    (
        "crates/sts-crypto/src/xmldsig.rs|verify_query_string",
        "a signature's value: no signature is empty",
    ),
    (
        "crates/sts-crypto/src/xmldsig.rs|verify_xml_signature",
        "a signature's value: no signature is empty",
    ),
    (
        "crates/sts-crypto/src/xmldsig/wssec.rs|engine_verify",
        "a signature's value: no signature is empty",
    ),
    (
        "crates/sts-enroll/src/core/credentials.rs|entry_of_credential_id",
        "an id that does not read names no entry",
    ),
    (
        "crates/sts-enroll/src/scep/mod.rs|describe_ra",
        "a view: '' is a key algorithm that cannot be shown",
    ),
    (
        "crates/sts-http/src/cors.rs|named_clients",
        "the client a preflight names: '' is no client, and allows nothing",
    ),
    (
        "crates/sts-kdc/src/preauth/pkinit/signed_data.rs|key_kind",
        "'' is an unreadable key, which its caller refuses by that name",
    ),
    (
        "crates/sts-oauth/src/dpop_reservation.rs|unverified_jti_of",
        "a proof without a readable jti reserves nothing and is refused \
         when it is verified",
    ),
    (
        "crates/sts-pki/src/x509/names.rs|der_from_base64",
        "the next statement reads it as DER, and empty is none",
    ),
];

/// The end of the group opened just before `at`.
fn after_group(code: &[u8], mut at: usize) -> usize {
    let mut depth = 1;
    while depth > 0 && at < code.len() {
        match code[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        at += 1;
    }
    at
}

/// Where a decoder's error becomes a value, by offset.
fn defaulted(code: &str) -> Vec<usize> {
    let decoder = Regex::new(
        r"\b(?:decode|decode_(?:loose|strict|base64|jws|spki)|pem_to_der|unhex|der_of_pem)\s*\(",
    )
    .unwrap();
    let link =
        Regex::new(r"^\s*(\?|\.\s*(\w+)\s*(?:::<[^>]*>)?\s*(\()?)").unwrap();
    let declared = Regex::new(r"\bfn\s+$").unwrap();
    let mut out = Vec::new();
    for m in decoder.find_iter(code) {
        if declared.is_match(&code[..m.start()]) {
            continue;
        }
        let mut at = after_group(code.as_bytes(), m.end());
        while let Some(next) = link.captures(&code[at..]) {
            // Handed on: what follows is about the value.
            if next.get(1).unwrap().as_str() == "?" {
                break;
            }
            at += next.get(0).unwrap().end();
            if next.get(3).is_some() {
                at = after_group(code.as_bytes(), at);
            }
            let name = next.get(2).unwrap().as_str();
            if name.starts_with("unwrap_or") {
                out.push(m.start());
                break;
            }
        }
    }
    out
}

#[test]
fn what_does_not_decode_is_refused() {
    let mut found = Vec::new();
    let mut lines = Vec::new();
    for f in Workspace::here().sources().unwrap() {
        if !is_service_code(&f.rel) || f.rel.ends_with("_tests.rs") {
            continue;
        }
        for at in defaulted(&f.code) {
            let name = f.function_at(at).map(|one| one.name);
            found.push(format!("{}|{}", f.rel, name.unwrap_or_default()));
            lines.push(format!("{}:{}", f.rel, f.line_of(at)));
        }
    }
    let (new, stale) = ratchet(found, PLACES.iter().map(|(at, _)| *at));
    assert!(
        new.is_empty(),
        "what does not decode is refused, never made empty: {}\nof {}",
        listed(&new),
        listed(&lines)
    );
    assert!(stale.is_empty(), "no longer there: {}", listed(&stale));
}

#[test]
fn what_is_found_and_what_is_not() {
    for wrong in [
        "let k = URL_SAFE_NO_PAD.decode(s).unwrap_or_default();",
        "let d = pem_to_der(pem).unwrap_or_default();",
        "let d = b64::decode_loose(x)\n    .ok()\n    .unwrap_or(vec![]);",
        "let d = pem_to_der(a).map(|d| f(&d)).unwrap_or_else(|_| b());",
    ] {
        assert_eq!(defaulted(wrong).len(), 1, "{wrong}");
    }
    for right in [
        "let k = URL_SAFE_NO_PAD.decode(s)?;",
        "let k = engine.decode(s)?.first().copied().unwrap_or(0);",
        "let k = percent_decode(s).unwrap_or_default();",
        "fn decode(s: &str) -> Vec<u8> { x.unwrap_or_default() }",
    ] {
        assert!(defaulted(right).is_empty(), "{right}");
    }
}
