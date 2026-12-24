// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD. AN ACCESS TOKEN'S CLAIMS ARE READ AFTER ITS BINDING (RFC 8705
//! section 3, RFC 9449 section 7).
//!
//! `sts_oauth::presented` gives a door the claims of a token only once the
//! certificate and the key it is bound to have been answered. The compiler
//! holds that for whoever goes through it. This holds that a door does: each
//! function that verifies one of this service's own tokens itself is listed
//! here with what it verifies and why no binding is lost, and so is each
//! that compares a certificate itself.
//!
//! **A protected resource is never on this list.** It hands its verifier to
//! `AccessToken::verified`, which is what the check recognizes.

#![allow(clippy::unwrap_used)] // tests

use regex::Regex;
use sts_guards::{is_service_code, listed, ratchet, SourceFile, Workspace};

/// `file|function`, once for each call, and what is verified there.
const VERIFIES: &[(&str, &str)] = &[
    (
        "bins/sts-runtime/src/family_ws_trust/ports.rs|claims_of",
        "a JWT inside a WS-Trust message; as the requester's own credential \
         its binding is asked next, inside ActAs or OnBehalfOf it is evidence \
         from an authenticated requester (the token exchange's case)",
    ),
    (
        "bins/sts-runtime/src/family_gnap/service.rs|verify_own_id_token",
        "an ID Token a client presents as an assertion",
    ),
    (
        "bins/sts-runtime/src/family_gnap/tokens.rs|own_jws",
        "the port itself: its callers are here",
    ),
    (
        "bins/sts-runtime/src/family_gnap/tokens.rs|verify_own_jws",
        "the port of sts-gnap's verify_jwt, which is here",
    ),
    (
        "bins/sts-runtime/src/oauth.rs|verify_own",
        "the port itself: its callers are here",
    ),
    (
        "bins/sts-runtime/src/oauth.rs|verify_own_signature",
        "the port itself: its callers are here",
    ),
    (
        "crates/sts-gnap/src/tokens.rs|verify_jwt",
        "a GNAP token, whose key access.rs compares (RFC 9635 section 7.2)",
    ),
    (
        "crates/sts-oauth/src/authorize.rs|verify_id_token_hint",
        "an ID Token",
    ),
    (
        "crates/sts-oauth/src/introspection.rs|introspection_of",
        "asked about by a resource server, which is told the binding",
    ),
    (
        "crates/sts-oauth/src/introspection.rs|revoke_request",
        "revoked, and opens nothing",
    ),
    (
        "crates/sts-oauth/src/software_statement.rs|describe",
        "whether a stored statement still verifies: yes or no is used, and \
         no claim",
    ),
    (
        "crates/sts-oauth/src/software_statement.rs|own",
        "a software statement, whose `typ` is asked before its signature, \
         and then nbf and exp",
    ),
    (
        "crates/sts-oauth/src/token_endpoint.rs|refresh_grant",
        "a refresh token, whose binding the grant checks",
    ),
    (
        "crates/sts-oauth/src/token_endpoint.rs|verify_own",
        "the port itself: its callers are here",
    ),
    (
        "crates/sts-oauth/src/token_endpoint.rs|verify_own_signature",
        "the port itself: its callers are here",
    ),
    (
        "crates/sts-oauth/src/token_endpoint.rs|verify_own_signature",
        "the port itself: its callers are here",
    ),
    (
        "crates/sts-oauth/src/token_endpoint/ciba_grant.rs|ciba_hint_person",
        "a hint about a person",
    ),
    (
        "crates/sts-oauth/src/token_endpoint/ciba_grant.rs|ciba_hint_person",
        "a hint about a person",
    ),
    (
        "crates/sts-oauth/src/token_endpoint/exchange.rs|token_exchange",
        "the subject, from an authenticated client, as Node reads it",
    ),
    (
        "crates/sts-oauth/src/token_endpoint/exchange.rs|token_exchange",
        "the actor, the same",
    ),
    (
        "crates/sts-oauth/src/token_endpoint/native_sso.rs|native_sso_exchange",
        "the subject, its binding held to the request's own proof",
    ),
    (
        "crates/sts-oauth/src/userinfo.rs|answer",
        "the reason of a refusal already made",
    ),
    (
        "bins/sts-runtime/src/family_authzen/requests.rs|signed_here",
        "no access token: a denial's binding token, which bound_by() holds \
         to this issuer and to the endpoint as its audience and mismatch() \
         to its caller and the hash of its question; or an approval's state, \
         which approval() holds to its task's row, where it can be revoked",
    ),
    (
        "bins/sts-runtime/src/family_uma/claims.rs|named_by",
        "an ID Token a client pushes to say who its requesting party is",
    ),
    (
        "bins/sts-runtime/src/family_uma/grant.rs|upgradable",
        "a requesting party token to add to, held to the authenticated \
         client by its own row, and opening nothing itself",
    ),
];

/// Who compares a token's certificate.
const COMPARES: &[(&str, &str)] = &[
    (
        "crates/sts-oauth/src/presented.rs|certificate",
        "the one check of an access token",
    ),
    (
        "crates/sts-oauth/src/token_endpoint.rs|refresh_grant",
        "a refresh token, which no resource is shown",
    ),
];

fn sources() -> Vec<SourceFile> {
    let read: Vec<SourceFile> = Workspace::here()
        .sources()
        .unwrap()
        .into_iter()
        .filter(|f| is_service_code(&f.rel))
        .filter(|f| !f.rel.starts_with("bins/xacml-pep/"))
        .filter(|f| !f.rel.ends_with("_tests.rs"))
        .collect();
    assert!(read.len() > 50, "the walk found the source files it checks");
    read
}

fn site(f: &SourceFile, at: usize) -> String {
    let within = f.function_at(at).map(|g| g.name).unwrap_or_default();
    format!("{}|{within}", f.rel)
}

fn compare(found: Vec<String>, allowed: &[(&str, &str)], rule: &str) {
    let (new, stale) = ratchet(found, allowed.iter().map(|(at, _)| *at));
    assert!(
        new.is_empty() && stale.is_empty(),
        "{rule}\n  not on the list: {}\n  on the list and gone (delete the \
         line): {}",
        listed(&new),
        listed(&stale)
    );
}

#[test]
fn a_door_reads_a_token_through_the_one_check_of_its_binding() {
    // GNAP's port is a function, so it is called with no receiver.
    let verifies = Regex::new(
        r"\.\s*verify_own(?:_jws|_signature|_compact)?\s*\(|\bown_jws\s*\(",
    )
    .unwrap();
    let door = Regex::new(r"AccessToken::verified\s*\(").unwrap();
    let mut found = Vec::new();
    for f in sources() {
        // The key set, and the port over it, are what is called.
        if f.rel == "crates/sts-store/src/key_sets.rs" {
            continue;
        }
        for m in verifies.find_iter(&f.code) {
            if f.code[..m.start()].ends_with("fn ") {
                continue;
            }
            // Inside the closure a door hands over: opened before the call,
            // and closed after it.
            let handed = door
                .find_iter(&f.code[..m.start()])
                .last()
                .is_some_and(|d| {
                    let between = &f.code[d.end()..m.start()];
                    let depth = between.chars().fold(1i32, |n, c| match c {
                        '(' if n > 0 => n + 1,
                        ')' if n > 0 => n - 1,
                        _ => n,
                    });
                    depth > 0
                });
            if !handed {
                found.push(site(&f, m.start()));
            }
        }
    }
    compare(
        found,
        VERIFIES,
        "a token of this service's own is verified through \
         sts_oauth::presented::AccessToken, which answers its binding before \
         it gives up the claims.",
    );
}

#[test]
fn one_place_compares_an_access_tokens_certificate() {
    let compares = Regex::new(r"\bcheck_binding\s*\(").unwrap();
    let mut found = Vec::new();
    for f in sources() {
        // A GNAP token is bound to a key of its own kind (RFC 9635 section
        // 7.2), a Kerberos and a credential proof to neither: each has a
        // `check_binding` of its own.
        if !f.code.contains("mtls::") && f.rel != "crates/sts-oauth/src/mtls.rs"
        {
            continue;
        }
        for m in compares.find_iter(&f.code) {
            if f.code[..m.start()].ends_with("fn ") {
                continue;
            }
            found.push(site(&f, m.start()));
        }
    }
    compare(
        found,
        COMPARES,
        "an access token's certificate is compared in sts_oauth::presented.",
    );
}
