// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ACCESS TOKEN AT A DOOR, which gives up its claims only once what it is
//! bound to has been answered (RFC 8705 section 3, RFC 9449 section 7).
//!
//! `presentedAccessToken()` in `dpop.ts`, `/admin-api`, `/account-api`,
//! `/report-api` and the AuthZEN and PEP doors each verify a token and then
//! have to remember two more questions: is this connection made with the
//! certificate the token names, and was the key it names proved. A door
//! that forgets one works, for the client and for the thief alike. So the
//! two questions are the TYPE here:
//!
//! ```text
//! AccessToken --certificate()--> OnItsConnection --proof()--> Bound
//! ```
//!
//! and only [`Bound`] has claims. A door asks its own rules (the audience,
//! a revocation) on the way through [`AccessToken::refused`], which lends the
//! claims to a rule that may refuse and answers nothing else, so each door
//! keeps the order and the codes Node has. `sts-guards`
//! (`token_binding.rs`) holds the other half: who may verify one of this
//! service's own tokens without coming through here.

use serde_json::Value as Json;
use sts_cluster::scheduler::Claims;

use crate::dpop::{Failure, ProofContext, ProofRequest};
use crate::jwt_access_token::Refusal;
use crate::mtls::{bound_thumbprint_of, certificate_thumbprint, check_binding};
use crate::sender_constraints::Presented;

/// A token somebody presented, and nothing yet of what it is bound to.
pub struct AccessToken {
    token: String,
    claims: Json,
    verified: bool,
}

/// The same, on the connection it is bound to or bound to none.
pub struct OnItsConnection {
    token: AccessToken,
    binding: Binding,
}

/// What a token is bound to, and what of it the connection showed.
#[derive(Clone, Debug, Default)]
pub struct Binding {
    jkt: String,
    thumbprint: String,
    certificate: bool,
    matches: bool,
}

/// A token whose bindings were answered: what a door may read.
#[derive(Clone, Debug)]
pub struct Bound {
    pub claims: Json,
    pub verified: bool,
    pub binding: Binding,
    /// The key a proof was verified for, `""` where none was.
    pub jkt: String,
}

/// How the request showed the key.
#[derive(Clone, Copy, Debug)]
pub struct Shown<'a> {
    /// The Authorization scheme, in lower case.
    pub scheme: &'a str,
    /// The DPoP header.
    pub dpop: Option<&'a str>,
    pub htm: &'a str,
    pub htu: &'a str,
    pub now: i64,
    /// A proof sent with a token that is bound to no key is checked all the
    /// same, as `presentedAccessToken()` does and `/admin-api` does not.
    pub unbound_proof_too: bool,
}

/// Why the key was not proved.
#[derive(Clone, Debug, PartialEq)]
pub enum Unproved {
    /// A token bound to a key, sent as a bearer token.
    Scheme,
    Proof(Failure),
}

impl AccessToken {
    /// The token, where `verify` answers its claims: this service signed it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(
        token: &str,
        verify: impl FnOnce(&str) -> Option<Json>,
    ) -> Option<AccessToken> {
        verify(token).map(|claims| AccessToken {
            token: token.to_string(),
            claims,
            verified: true,
        })
    }

    /// A token another authorization server issued. Its `cnf` is a claim
    /// anybody could have written, so the certificate is not asked for it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn foreign(token: &str, unverified: Json) -> AccessToken {
        AccessToken {
            token: token.to_string(),
            claims: unverified,
            verified: false,
        }
    }

    /// Asks one of the door's own rules, which may refuse.
    // Hot path: a call of the rule given, several for each request.
    pub fn refused<R>(
        &self,
        rule: impl FnOnce(&Json) -> Option<R>,
    ) -> Option<R> {
        rule(&self.claims)
    }

    /// RFC 8705 section 3: a token bound to a certificate is used on a
    /// connection made with it. `presented` is the connection's, as DER.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn certificate(
        self,
        presented: Option<&[u8]>,
    ) -> Result<OnItsConnection, Refusal> {
        if let Some(refused) =
            check_binding(&self.claims, presented, self.verified, None)
        {
            return Err(refused);
        }
        let jkt = self
            .claims
            .pointer("/cnf/jkt")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string();
        let presented = presented.filter(|der| !der.is_empty());
        let thumbprint = bound_thumbprint_of(&self.claims);
        let binding = Binding {
            matches: !thumbprint.is_empty()
                && presented.map(certificate_thumbprint).as_ref()
                    == Some(&thumbprint),
            thumbprint,
            certificate: presented.is_some(),
            jkt,
        };
        Ok(OnItsConnection {
            token: self,
            binding,
        })
    }
}

impl Binding {
    /// What the door's settings are asked with
    /// ([`crate::sender_constraints::access_token_refusal`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn constraints<'a>(
        &'a self,
        door: &'a str,
        proof_ok: bool,
        mtls_available: bool,
        client_bound: bool,
    ) -> Presented<'a> {
        Presented {
            where_: door,
            bound_jkt: &self.jkt,
            proof_ok,
            bound_thumbprint: &self.thumbprint,
            certificate: self.certificate,
            certificate_matches: self.matches,
            mtls_available,
            client_bound,
        }
    }
}

impl OnItsConnection {
    /// [`AccessToken::refused`], with the certificate answered.
    // Hot path: a call of the rule given, several for each request.
    pub fn refused<R>(
        &self,
        rule: impl FnOnce(&Json) -> Option<R>,
    ) -> Option<R> {
        self.token.refused(rule)
    }

    /// Whether it is bound to a certificate.
    // Hot path: a field.
    pub fn is_on_a_certificate(&self) -> bool {
        !self.binding.thumbprint.is_empty()
    }

    /// The client it was issued to: some rules are that client's own
    /// (`certificate_declaration()`).
    // Hot path: one claim.
    pub fn client_id(&self) -> &str {
        self.token
            .claims
            .get("client_id")
            .and_then(Json::as_str)
            .unwrap_or_default()
    }

    // Hot path: a field.
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// Whether it is bound to a key and `scheme` is not DPoP's.
    // Hot path: a comparison.
    pub fn wants_dpop(&self, scheme: &str) -> bool {
        !self.binding.jkt.is_empty() && scheme != "dpop"
    }

    // The proof asked for, or `None` where there is nothing to prove.
    fn asked<'a>(
        &'a self,
        shown: &Shown<'a>,
    ) -> Result<Option<ProofRequest<'a>>, Unproved> {
        if self.wants_dpop(shown.scheme) {
            return Err(Unproved::Scheme);
        }
        let sent = shown.unbound_proof_too && shown.dpop.is_some();
        if self.binding.jkt.is_empty() && !sent {
            return Ok(None);
        }
        Ok(Some(ProofRequest {
            htm: shown.htm,
            htu: shown.htu,
            access_token: Some(&self.token.token),
            expected_jkt: (!self.binding.jkt.is_empty())
                .then_some(&self.binding.jkt),
            now: shown.now,
        }))
    }

    fn bound(self, jkt: String) -> Bound {
        Bound {
            claims: self.token.claims,
            verified: self.token.verified,
            binding: self.binding,
            jkt,
        }
    }

    /// RFC 9449 section 7: the key the token is bound to was proved for this
    /// request, against stores that are this process's or already reserved.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn proof(
        self,
        shown: &Shown<'_>,
        stores: &dyn ProofContext,
    ) -> Result<Bound, Unproved> {
        let jkt = match self.asked(shown)? {
            None => String::new(),
            Some(asked) => {
                crate::dpop::verify_proof(shown.dpop, &asked, stores)
                    .map_err(Unproved::Proof)?
                    .jkt
            }
        };
        Ok(self.bound(jkt))
    }

    /// The same, with the proof's `jti` reserved across the cluster first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn proof_reserved(
        self,
        shown: &Shown<'_>,
        claims: &dyn Claims,
        stores: &(dyn ProofContext + Sync),
    ) -> Result<Bound, Unproved> {
        let jkt = match self.asked(shown)? {
            None => String::new(),
            Some(asked) => {
                crate::dpop_reservation::verify_reserved(
                    claims, stores, shown.dpop, &asked,
                )
                .await
                .map_err(Unproved::Proof)?
                .jkt
            }
        };
        Ok(self.bound(jkt))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use crate::dpop::Seen;
    use serde_json::json;
    use sts_core::errors::codes;

    struct Stores;
    impl ProofContext for Stores {
        fn trust_proxy(&self) -> bool {
            false
        }
        fn nonce_required(&self) -> bool {
            false
        }
        fn nonce_is_current(&self, _: &Json) -> bool {
            true
        }
        fn seen(&self, _: &str) -> Seen {
            Seen::No
        }
        fn remember(&self, _: &str, _: i64) -> bool {
            true
        }
    }

    fn token(cnf: Json) -> AccessToken {
        AccessToken::verified("a.b.c", |_| Some(json!({ "cnf": cnf }))).unwrap()
    }

    fn shown(scheme: &'static str) -> Shown<'static> {
        Shown {
            scheme,
            dpop: None,
            htm: "GET",
            htu: "https://h/r",
            now: 0,
            unbound_proof_too: false,
        }
    }

    #[test]
    fn a_bound_token_is_read_only_with_what_it_is_bound_to() {
        let mine = b"one".as_slice();
        let cnf = json!({ "x5t#S256":
            crate::mtls::certificate_thumbprint(mine) });
        let code =
            |der| token(cnf.clone()).certificate(der).err().unwrap().code;
        assert_eq!(code(None), codes::STS_OAUTH_0091);
        assert_eq!(code(Some(b"".as_slice())), codes::STS_OAUTH_0091);
        assert_eq!(code(Some(b"two".as_slice())), codes::STS_OAUTH_0092);
        let held = token(cnf).certificate(Some(mine)).ok().unwrap();
        assert!(
            held.binding()
                .constraints("x", false, true, false)
                .certificate_matches
        );
        assert_eq!(held.proof(&shown("bearer"), &Stores).unwrap().jkt, "");

        let keyed = || token(json!({ "jkt": "k" })).certificate(None);
        let bearer = keyed().ok().unwrap().proof(&shown("bearer"), &Stores);
        assert_eq!(bearer.unwrap_err(), Unproved::Scheme);
        // With the scheme right and no proof, it is the proof that is missing.
        match keyed().ok().unwrap().proof(&shown("dpop"), &Stores) {
            Err(Unproved::Proof(f)) => assert!(f.missing),
            other => panic!("no proof was accepted: {other:?}"),
        }
    }

    #[test]
    fn a_foreign_tokens_certificate_is_a_claim_and_no_match() {
        let foreign =
            AccessToken::foreign("a.b.c", json!({ "cnf": { "x5t#S256": "x" }}));
        let held = foreign.certificate(None).ok().unwrap();
        assert!(
            !held
                .binding()
                .constraints("x", false, true, false)
                .certificate_matches
        );
        assert!(!held.proof(&shown("bearer"), &Stores).unwrap().verified);
    }
}
