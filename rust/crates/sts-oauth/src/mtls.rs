// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RFC 8705 section 3.1, the RESOURCE server's half (`mtls.js`'s
//! `checkBinding()`): a certificate-bound token is usable only on a TLS
//! connection made with that certificate.
//!
//! * **The two failures are told apart**, because they send a client to
//!   different places: NO certificate is usually a client that configured
//!   none or a proxy that terminated TLS (STS-OAUTH-0091); a DIFFERENT one
//!   is the case the binding exists to catch (STS-OAUTH-0092).
//! * **A token this service did not issue is not checked**: its `cnf` is a
//!   claim anybody could have written, and enforcing it would be theatre
//!   performed on an unverified string — the same judgement the DPoP check
//!   makes about `cnf.jkt`.
//!
//! The certificate is the connection's, handed in as DER by whatever
//! accepted the connection (the resumed-session chain is that layer's
//! business, `tls/CLAUDE.md`).
//!
//! And what a CLIENT declared ([`declared_refusal`], `declaredRefusal()`),
//! which is held to in every mode.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_crypto::jws_alg::Hash;

use crate::bcp::Observation;
use crate::jwt_access_token::Refusal;

/// The confirmation member RFC 8705 section 3.1 defines.
pub const CONFIRMATION_MEMBER: &str = "x5t#S256";

/// `certificateThumbprint()`: SHA-256 over the certificate's DER,
/// base64url without padding — `x5t#S256`'s form.
pub fn certificate_thumbprint(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(der))
}

/// `boundThumbprintOf()`: the token's `cnf["x5t#S256"]`, or `""`.
pub fn bound_thumbprint_of(claims: &Json) -> String {
    match claims.get("cnf").and_then(|c| c.get(CONFIRMATION_MEMBER)) {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// `checkBinding()`: `None` when there is nothing to say. `presented` is
/// the connection's client certificate as DER; `verified` whether this
/// service verified the token; `noun` what to call it in a refusal (the
/// refresh grant checks a refresh token with this same function).
pub fn check_binding(
    claims: &Json,
    presented: Option<&[u8]>,
    verified: bool,
    noun: Option<&str>,
) -> Option<Refusal> {
    let what = noun.unwrap_or("access token");
    let bound = bound_thumbprint_of(claims);
    if bound.is_empty() {
        return None;
    }
    if !verified {
        tracing::warn!(
            "RFC 8705: this access token carries a {} confirmation and was NOT issued by this service, so \
             the binding is a claim anybody could have written and is not enforced. The same is true of \
             cnf.jkt on a foreign token.",
            CONFIRMATION_MEMBER
        );
        return None;
    }
    let Some(der) = presented.filter(|d| !d.is_empty()) else {
        return Some(Refusal {
            error: "invalid_token",
            code: codes::STS_OAUTH_0091,
            description: format!(
                "RFC 8705 section 3.1: this {} is bound to a client certificate (cnf[\"{}\"]), so it may \
                 only be used on a TLS connection made with that certificate. This request arrived with no \
                 client certificate at all — either none was configured, or something terminated TLS in \
                 front of this service.",
                what, CONFIRMATION_MEMBER
            ),
        });
    };
    let presented = certificate_thumbprint(der);
    if presented == bound {
        return None;
    }
    Some(Refusal {
        error: "invalid_token",
        code: codes::STS_OAUTH_0092,
        description: format!(
            "RFC 8705 section 3.1: this {} is bound to the client certificate whose SHA-256 thumbprint is \
             {}, and this connection was made with the one whose thumbprint is {}. A certificate-bound \
             token is usable only by the holder of that certificate's private key, which is the whole of \
             what sender-constraining buys.",
            what, bound, presented
        ),
    })
}

/// `declaredRefusal()`: a certificate method, or certificate-bound tokens,
/// that the client's own entry declares and this request does not meet.
///
/// NOT LEFT TO A MODE, where every other refusal is: the CLIENT asked for
/// these, and one that declared `tls_client_auth` and was given a token
/// without its certificate would be told its mutual TLS works when it does
/// not. It is held to the method it USED: a client that may present a secret
/// too, and did, is not refused here.
///
/// A token is not bound to a certificate by this endpoint yet, so a client
/// that declared bound tokens is refused with a certificate as without one:
/// an unbound token would be presented as if it were bound.
#[tracing::instrument(level = "debug", skip_all)]
pub fn declared_refusal(
    registered: &Json,
    observed: &Observation,
    certificate: bool,
) -> Option<Refusal> {
    let yes =
        |name: &str| registered.get(name).and_then(Json::as_bool) == Some(true);
    if !yes("known") {
        return None;
    }
    let method = if observed.method.is_empty() {
        registered
            .get("token_endpoint_auth_method")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .trim()
    } else {
        observed.method.as_str()
    };
    if matches!(method, "tls_client_auth" | "self_signed_tls_client_auth")
        && !observed.authenticated
    {
        return Some(Refusal {
            error: "invalid_client",
            code: observed.code.unwrap_or(codes::STS_OAUTH_0488),
            description: format!(
                "RFC 8705 section 2: this client's entry declares \
                 token_endpoint_auth_method={}, so its TLS client \
                 certificate is its credential, and it did not \
                 authenticate: {}",
                method,
                if observed.why.is_empty() {
                    "nothing was verified."
                } else {
                    &observed.why
                }
            ),
        });
    }
    if !yes("tls_client_certificate_bound_access_tokens") {
        return None;
    }
    let why = if certificate {
        "this authorization server cannot bind a token to a certificate yet. \
         It is refused"
    } else {
        "this request arrived on a connection with no client certificate, so \
         there is nothing to bind a token to. It is refused"
    };
    Some(Refusal {
        error: "invalid_request",
        code: codes::STS_OAUTH_0487,
        description: format!(
            "RFC 8705 section 3.4: this client registered \
             tls_client_certificate_bound_access_tokens=true, and {} rather \
             than answered with an unbound token, which the client would \
             present as if it were bound.",
            why
        ),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use serde_json::json;

    #[test]
    fn a_client_is_held_to_the_certificate_it_declared() {
        let code = |registered: Json, observed: &Observation, cert| {
            declared_refusal(&registered, observed, cert).map(|r| r.code)
        };
        let entry = |method: &str, bound: bool| {
            json!({ "known": true, "token_endpoint_auth_method": method,
                    "tls_client_certificate_bound_access_tokens": bound })
        };
        let seen = |method: &str, authenticated: bool, code| Observation {
            method: method.to_string(),
            authenticated,
            code,
            ..Observation::default()
        };
        let wrong = seen("tls_client_auth", false, Some(codes::STS_OAUTH_0484));
        assert_eq!(
            code(entry("tls_client_auth", false), &wrong, true),
            Some(codes::STS_OAUTH_0484)
        );
        // Nothing said of the method used: the one declared.
        for method in ["tls_client_auth", "self_signed_tls_client_auth"] {
            assert_eq!(
                code(entry(method, false), &Observation::default(), true),
                Some(codes::STS_OAUTH_0488)
            );
        }
        let right = seen("tls_client_auth", true, None);
        assert_eq!(code(entry("tls_client_auth", false), &right, true), None);
        // The secret it used instead of the certificate it may present.
        let secret = seen("client_secret_basic", false, None);
        let both = entry("tls_client_auth", false);
        assert_eq!(code(both, &secret, false), None);
        for cert in [true, false] {
            assert_eq!(
                code(entry("tls_client_auth", true), &right, cert),
                Some(codes::STS_OAUTH_0487)
            );
        }
        assert_eq!(code(json!({ "known": false }), &wrong, false), None);
    }
}
