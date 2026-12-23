// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS ASKING (`callerIdentity()`, `pepIdentity()`, `xacmlAccess()` and
//! `pepAccess()` of `xacml/xacml.ts`, and `xacml/xacml_pep_token.ts`).
//!
//! **A certificate is only an identity**: a verified one names one entry,
//! and that entry's membership of a group is what grants the role. One this
//! realm issued names the person it was issued to, while it is still held;
//! one from outside names the one person whose entry stores it. A
//! certificate that names nobody is asked about under no name, so nothing
//! is granted to it.

use std::sync::PoisonError;

use serde_json::json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::Directory;
use sts_oauth::client_auth::PeerCertificate;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::presented::{AccessToken, Shown, Unproved};
use sts_registers::roles::Who;
use tokio::runtime::Handle;

use super::{with, Arrived, Refused, Speaks, Xacml};
use crate::family::Shared;
use crate::trust::{common_name_of, Unknown};

pub(super) const XACML_USER: &str = "XACML_USER";
pub(crate) const REMOTE_PEPS: &str = "REMOTE_PEPS";
/// Where an issuing authority is trusted.
pub(super) const ANCHOR_DOOR: &str = "POST /admin-api/tls/trust/add";

pub(crate) const PEP_CLIENT: &str = "sts-remote-pep";
const TOKEN_PATH: &str = "/xacml/pep";
const TOKEN_SCOPE: &str = "xacml:pep";

/// Why a certificate that verified names no entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unmapped {
    Nowhere,
    Twice,
}

/// What a caller showed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Credential {
    #[default]
    None,
    Certificate,
    Token,
}

/// A credential that was not accepted at all: a 401.
#[derive(Debug, Clone)]
pub(crate) struct NotTaken {
    pub code: ErrorCode,
    error: &'static str,
    pub description: String,
    pub needs_nonce: bool,
}

impl NotTaken {
    fn invalid(code: ErrorCode, description: impl Into<String>) -> NotTaken {
        NotTaken {
            code,
            error: "invalid_token",
            description: description.into(),
            needs_nonce: false,
        }
    }
}

/// `CallerIdentity`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Caller {
    /// A certificate was presented, or a token was accepted.
    pub is_authenticated: bool,
    verified: bool,
    /// The code a revocation refused the certificate under.
    pub revoked: Option<ErrorCode>,
    pub why: String,
    pub subject: String,
    pub thumbprint: String,
    pub dn: String,
    pub common_name: String,
    unmapped: Option<Unmapped>,
    pub credential: Credential,
    refusal: Option<NotTaken>,
}

impl Caller {
    /// `callerIdentity()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn certified(shared: &Shared, sent: &Arrived) -> Caller {
        match &sent.certificate {
            Some(peer) => Caller::holding(shared, peer),
            None => Caller {
                why: "No client certificate was presented.".to_string(),
                ..Caller::default()
            },
        }
    }

    /// Who a certificate is, by what the entries here say.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn holding(shared: &Shared, peer: &PeerCertificate) -> Caller {
        let mut out = Caller {
            is_authenticated: true,
            verified: peer.verified,
            revoked: peer.revocation_refused.as_ref().map(|r| r.0),
            why: verified_why(peer),
            subject: peer.subject.clone(),
            thumbprint: peer.thumbprint(),
            common_name: common_name_of(&peer.der),
            credential: Credential::Certificate,
            ..Caller::default()
        };
        // One that did not verify is a name somebody wrote.
        if peer.verified {
            out.name(shared, peer);
        }
        out
    }

    fn name(&mut self, shared: &Shared, peer: &PeerCertificate) {
        let issued = peer.issued.as_ref().filter(|i| i.issued_here);
        if let Some(issued) = issued {
            if issued.accepted && issued.held && issued.kind == "person" {
                self.dn = shared
                    .door
                    .read(|t, r| {
                        t.existing_user_entry(r, &issued.username)
                            .map(|e| e.dn.clone())
                    })
                    .flatten()
                    .unwrap_or_default();
            }
            return;
        }
        let (unmapped, why) = match shared.deps.trust.stored_on(&peer.der) {
            Ok(held) if held.kind == "person" => {
                self.dn = held.dn;
                self.common_name = held.name;
                return;
            }
            Ok(held) => (
                Unmapped::Nowhere,
                format!(
                    "the certificate is stored on {}, which is no \
                         person's entry",
                    held.dn
                ),
            ),
            Err(Unknown::Twice(_)) => (
                Unmapped::Twice,
                "the certificate is from an outside certificate \
                     authority and is stored on more than one entry here, so \
                     it names nobody"
                    .to_string(),
            ),
            Err(Unknown::Nowhere(why)) => {
                tracing::debug!("xacml: a certificate names nobody: {why}");
                (
                    Unmapped::Nowhere,
                    "the certificate is from an outside certificate \
                         authority and is not stored in userCertificate on \
                         any entry here (an outside certificate names only \
                         the entry it is stored on; a renewed one is stored \
                         again)"
                        .to_string(),
                )
            }
        };
        self.unmapped = Some(unmapped);
        self.common_name.clear();
        self.why = why;
    }

    /// Whether what it showed verified.
    // A hot path, a field: no span.
    pub fn is_verified(&self) -> bool {
        self.verified
    }

    fn refused(refusal: NotTaken) -> Caller {
        Caller {
            why: refusal.description.clone(),
            refusal: Some(refusal),
            ..Caller::default()
        }
    }

    /// The name a point goes by: its credential's, or the one it `gave`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn raw_name(&self, gave: &str) -> String {
        match (self.is_authenticated, self.common_name.as_str()) {
            (false, _) => gave.to_string(),
            (true, "") => self.dn.clone(),
            (true, name) => name.to_string(),
        }
    }
}

/// What the doors of one role are called, and refuse with.
struct Doors {
    resource: &'static str,
    role: &'static str,
    none: ErrorCode,
    unverified: ErrorCode,
    nowhere: ErrorCode,
    twice: ErrorCode,
    no_role: ErrorCode,
    refused: ErrorCode,
}

const USER_DOORS: Doors = Doors {
    resource: sts_pdp::access::resource::XACML_API,
    role: XACML_USER,
    none: codes::STS_XACML_0003,
    unverified: codes::STS_XACML_0004,
    nowhere: codes::STS_XACML_0177,
    twice: codes::STS_XACML_0178,
    no_role: codes::STS_XACML_0005,
    refused: codes::STS_XACML_0006,
};

const POINT_DOORS: Doors = Doors {
    resource: sts_pdp::access::resource::XACML_PEP_API,
    role: REMOTE_PEPS,
    none: codes::STS_XACML_0007,
    unverified: codes::STS_XACML_0008,
    nowhere: codes::STS_XACML_0179,
    twice: codes::STS_XACML_0180,
    no_role: codes::STS_XACML_0009,
    refused: codes::STS_XACML_0010,
};

/// `peerVerified()`'s sentence.
fn verified_why(peer: &PeerCertificate) -> String {
    if let Some((_, policy, why)) = &peer.revocation_refused {
        return format!(
            "The chain built to an anchor in this service's client \
             truststore and was REFUSED ON REVOCATION (pki.revocationCheck \
             is {policy}): {why}"
        );
    }
    let issued = peer.issued.as_ref();
    if let Some(one) = issued.filter(|i| i.issued_here && !i.accepted) {
        return format!(
            "The chain built to this service's own Root and is NOT accepted \
             as an identity: {}.",
            one.why
        );
    }
    if peer.verified {
        return "The chain built from what was presented to an anchor in \
                this service's client truststore, and its revocation was \
                consulted as pki.revocationCheck asks."
            .to_string();
    }
    let error = match peer.error.as_str() {
        "" => String::new(),
        error => format!(" ({error})"),
    };
    format!(
        "A client certificate was presented and it did NOT verify{error}. \
         The commonest cause is that nothing in the truststore issued it — \
         add the issuing CA through /admin/tls/trust or {ANCHOR_DOOR} — and \
         the next commonest is a chain sent without its intermediate."
    )
}

fn held_as(held: &[String]) -> String {
    if held.is_empty() {
        "no role".to_string()
    } else {
        held.join(", ")
    }
}

/// A remote point's access token, at one of the doors that take one.
pub(crate) struct PepToken<'a> {
    shared: &'a Shared,
    /// The door its audience must be, and the scope it must carry.
    path: &'static str,
    scope: &'static str,
}

impl<'a> PepToken<'a> {
    /// A hot path, three fields: no span.
    pub(crate) fn of(
        shared: &'a Shared,
        path: &'static str,
        scope: &'static str,
    ) -> PepToken<'a> {
        PepToken {
            shared,
            path,
            scope,
        }
    }

    /// `PepToken.verify()`: every rule in Node's order, the proof last but
    /// one, so a token refused by a rule spends no proof.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn identity(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Result<Caller, NotTaken> {
        let invalid = |why: &str| NotTaken::invalid(codes::STS_XACML_0291, why);
        let (token, scheme) = sts_mgmt_api::gate::presented_token_of(Some(
            sent.header("authorization"),
        ));
        if token.is_empty() {
            return Err(invalid("No access token was presented."));
        }
        let oauth = &self.shared.deps.oauth.tokens;
        let now = oauth.clock.now_s();
        let held = AccessToken::verified(&token, |jws| {
            oauth.signer.verify_own(jws, now).ok()
        })
        .ok_or_else(|| {
            invalid(
                "That access token was not issued by this realm, or its \
                 signature does not verify.",
            )
        })?;
        if let Some(refused) =
            held.refused(|claims| self.token_problem(&token, claims, sent, now))
        {
            return Err(refused);
        }
        let not_bound = held.refused(|claims| {
            let jkt = claims.pointer("/cnf/jkt").and_then(|v| v.as_str());
            match jkt.filter(|jkt| !jkt.is_empty()) {
                None => Some(
                    "A remote PEP's access token must be DPoP-bound (RFC \
                     9449, cnf.jkt), and this one is not.",
                ),
                Some(_) if scheme != "dpop" => Some(
                    "That access token is DPoP-bound, so it must be sent as \
                     Authorization: DPoP with a DPoP proof.",
                ),
                Some(_) => None,
            }
        });
        if let Some(why) = not_bound {
            return Err(NotTaken::invalid(codes::STS_XACML_0292, why));
        }
        let der = sent.certificate.as_ref().map(|peer| peer.der.as_slice());
        let held = held
            .certificate(der)
            .map_err(|refused| invalid(&refused.description))?;
        let shown = Shown {
            scheme: &scheme,
            dpop: sent.headers.get("dpop").and_then(|v| v.to_str().ok()),
            htm: &sent.method,
            htu: &format!("{}{}", sent.base, sent.path),
            now,
            unbound_proof_too: false,
        };
        let proved = rt.block_on(held.proof_reserved(
            &shown,
            oauth.claims.as_ref(),
            oauth.dpop.as_ref(),
        ));
        let bound = proved.map_err(|unproved| match unproved {
            Unproved::Scheme => invalid("The DPoP proof was refused."),
            Unproved::Proof(failure) => NotTaken {
                error: if failure.need_nonce {
                    "use_dpop_nonce"
                } else {
                    "invalid_token"
                },
                needs_nonce: failure.need_nonce,
                ..NotTaken::invalid(codes::STS_XACML_0296, failure.description)
            },
        })?;
        let sub = bound.claims["sub"].as_str().unwrap_or("").to_string();
        let named = self.person_of(&sub).ok_or_else(|| {
            let said = if sub.is_empty() { "none" } else { &sub };
            NotTaken::invalid(
                codes::STS_XACML_0297,
                format!(
                    "That access token's subject ({said}) names no entry \
                     under this realm's ou=users. A remote PEP's token is \
                     its own self-assertion, so its subject is the PEP's own \
                     entry."
                ),
            )
        })?;
        Ok(Caller {
            is_authenticated: true,
            verified: true,
            why: "a DPoP-bound access token from sts-remote-pep".to_string(),
            thumbprint: bound.jkt,
            dn: named.0,
            common_name: named.1,
            credential: Credential::Token,
            ..Caller::default()
        })
    }

    fn token_problem(
        &self,
        token: &str,
        claims: &serde_json::Value,
        sent: &Arrived,
        now: i64,
    ) -> Option<NotTaken> {
        let (path, scope) = (self.path, self.scope);
        let invalid =
            |why: &str| Some(NotTaken::invalid(codes::STS_XACML_0291, why));
        let d = &self.shared.deps;
        let said = |name: &str| claims[name].as_str().unwrap_or("");
        if claims["exp"].as_f64().is_some_and(|exp| exp <= now as f64) {
            return invalid("That access token has expired.");
        }
        let kind = JwtAccessTokens::typ_of(token);
        if !JwtAccessTokens::is_access_token_type(&kind) {
            return invalid("That token is not an access token.");
        }
        let tokens = JwtAccessTokens::new(d.settings.clone());
        if !tokens.is_hosted_issuer(said("iss"), &sent.base) {
            return invalid(
                "That access token was issued by another authorization \
                 server than this realm's.",
            );
        }
        let jti = said("jti");
        if !jti.is_empty() && d.oauth.tokens.register.is_revoked(jti) {
            return invalid("That access token has been revoked.");
        }
        let client = said("client_id");
        if client != PEP_CLIENT {
            return Some(NotTaken::invalid(
                codes::STS_XACML_0294,
                format!(
                    "That access token was issued to \"{client}\"; a remote \
                     PEP's is issued to {PEP_CLIENT}."
                ),
            ));
        }
        let wanted = format!("{}{path}", sent.base);
        let is_ours = |one: &serde_json::Value| {
            one.as_str().is_some_and(|one| {
                one.strip_suffix('/').unwrap_or(one) == wanted
            })
        };
        let is_for_us = match &claims["aud"] {
            serde_json::Value::Array(all) => all.iter().any(is_ours),
            one => is_ours(one),
        };
        if !is_for_us {
            return Some(NotTaken::invalid(
                codes::STS_XACML_0293,
                format!(
                    "That access token is not for this API: its audience \
                     must be this realm's {path}."
                ),
            ));
        }
        let carried = said("scope").split_whitespace();
        if !carried.into_iter().any(|one| one == scope)
            || !self.shared.declares(client, scope)
        {
            return Some(NotTaken {
                error: "insufficient_scope",
                ..NotTaken::invalid(
                    codes::STS_XACML_0295,
                    format!(
                        "That access token does not carry {scope}, or \
                         {PEP_CLIENT} no longer holds the delegated \
                         permission grant of it."
                    ),
                )
            });
        }
        None
    }

    // The entry directly under `ou=users` a `urn:uuid:` subject names, and
    // its name.
    fn person_of(&self, sub: &str) -> Option<(String, String)> {
        if !sub.to_lowercase().starts_with("urn:uuid:") {
            return None;
        }
        self.shared
            .door
            .read(|t, r| {
                let entry = t.locate(r, sub)?;
                let (_, above) = entry.dn.split_once(',')?;
                let name = Directory::person_name_of(entry);
                (above.eq_ignore_ascii_case(&t.users_dn(r)) && !name.is_empty())
                    .then(|| (entry.dn.clone(), name))
            })
            .flatten()
    }
}

impl Xacml {
    /// `callerIdentity()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn certified(&self, sent: &Arrived) -> Caller {
        Caller::certified(&self.shared, sent)
    }

    /// `pepIdentity()`: by what `xacml.pepAuthentication` accepts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pep_identity(&self, rt: &Handle, sent: &Arrived) -> Caller {
        let accepts = self.text("xacml.pepAuthentication");
        let (takes_token, takes_certificate) = match accepts.as_str() {
            "certificate" => (false, true),
            "either" => (true, true),
            _ => (true, false),
        };
        let has_token = {
            let said = sent.header("authorization");
            let scheme = said.split(char::is_whitespace).next().unwrap_or("");
            (scheme.eq_ignore_ascii_case("bearer")
                || scheme.eq_ignore_ascii_case("dpop"))
                && !said[scheme.len()..].trim().is_empty()
        };
        if has_token && takes_token {
            return PepToken::of(&self.shared, TOKEN_PATH, TOKEN_SCOPE)
                .identity(rt, sent)
                .unwrap_or_else(|refusal| {
                    tracing::info!(
                        "xacml: a remote PEP's access token was refused: {}",
                        refusal.description
                    );
                    Caller {
                        credential: Credential::Token,
                        ..Caller::refused(refusal)
                    }
                });
        }
        let mut certified = self.certified(sent);
        if takes_certificate {
            if has_token && !certified.is_authenticated {
                certified.refusal = Some(NotTaken::invalid(
                    codes::STS_XACML_0290,
                    "This realm accepts a remote PEP only by its client \
                     certificate (xacml.pepAuthentication is certificate), \
                     and this request carried an access token and no \
                     certificate.",
                ));
            }
            return certified;
        }
        if certified.verified {
            self.warn_of_certificates();
        }
        let more = if certified.verified {
            " This PEP presented a client certificate that verifies, which \
             the realm accepts under either: set xacml.pepAuthentication to \
             either while it moves to its assertion key (PEP_ASSERTION_KEY, \
             issued by issue-pep-credential)."
        } else {
            ""
        };
        Caller::refused(NotTaken {
            error: "invalid_request",
            ..NotTaken::invalid(
                codes::STS_XACML_0289,
                format!(
                    "This realm accepts a remote PEP only on a DPoP-bound \
                     access token from sts-remote-pep \
                     (xacml.pepAuthentication is token, the default since \
                     1.1.0), and this request carried none. A client \
                     certificate alone is not accepted here.{more}"
                ),
            )
        })
    }

    fn warn_of_certificates(&self) {
        let here = realm::current_id();
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        if !said.insert(here.clone()) {
            return;
        }
        tracing::warn!(
            "{}xacml: a remote PEP presented only a client certificate in \
             realm \"{here}\", and xacml.pepAuthentication is token there \
             (the default since 1.1.0), so it was refused. Set \
             xacml.pepAuthentication to either while the realm's PEPs move \
             to their assertion key (PEP_ASSERTION_KEY, issued by \
             issue-pep-credential); docs/v1.2.x/remote-pep.md says how.",
            tag(codes::STS_XACML_0289)
        );
    }

    /// `xacmlAccess()`: a certificate whose entry holds `XACML_USER`.
    #[tracing::instrument(level = "debug", skip(self, sent))]
    pub(super) fn xacml_access(
        &self,
        sent: &Arrived,
        action: &str,
        what: &str,
    ) -> Result<(), Refused> {
        let who = self.certified(sent);
        let Err((code, why, held)) =
            self.permitted(sent, &who, action, what, &USER_DOORS)
        else {
            return Ok(());
        };
        let group = self.text("roles.xacmlUserGroup");
        let told = format!(
            "The access policy refused this request. {why} The XACML \
             endpoints are reached by presenting a client certificate this \
             service VERIFIES — the issuing CA goes in with {ANCHOR_DOOR} — \
             and that is STORED, byte for byte, in userCertificate on the \
             caller's directory entry (one this service issued names its \
             person instead), an entry that is a member of the group named \
             by roles.xacmlUserGroup (\"{group}\"), which is what grants the \
             built-in {XACML_USER} role. That is a DIFFERENT group from the \
             one /xacml/pep/* requires (roles.remotePepGroup), on purpose: \
             those endpoints hand out the documents this service enforces \
             its own access with. This caller {} xacml.enforceAccess turns \
             this layer off.",
            said_of(&who, &held)
        );
        let out = Speaks::Json.refuse(403, code, "access_denied", &told);
        Err(Box::new(out))
    }

    /// `pepAccess()`: a point whose entry holds `REMOTE_PEPS`.
    #[tracing::instrument(level = "debug", skip(self, sent, who, speaks))]
    pub(super) fn pep_access(
        &self,
        sent: &Arrived,
        who: &Caller,
        action: &str,
        what: &str,
        speaks: Speaks,
    ) -> Result<(), Refused> {
        if let Some(refusal) = &who.refusal {
            return Err(Box::new(self.not_taken(refusal, speaks)));
        }
        let Err((code, why, held)) =
            self.permitted(sent, who, action, what, &POINT_DOORS)
        else {
            return Ok(());
        };
        let group = self.text("roles.remotePepGroup");
        let told = format!(
            "The access policy refused this request. {why} A remote Policy \
             Enforcement Point reaches these endpoints by presenting a \
             DPoP-bound access token from sts-remote-pep (where \
             xacml.pepAuthentication allows one) or a client certificate \
             this service VERIFIES — the issuing CA goes in with \
             {ANCHOR_DOOR} — and that is STORED, byte for byte, in \
             userCertificate on the PEP's directory entry, an entry that is \
             a member of the group named by roles.remotePepGroup \
             (\"{group}\"), which is what grants the built-in {REMOTE_PEPS} \
             role. This caller {} xacml.enforceAccess turns this layer off.",
            said_of(who, &held)
        );
        Err(Box::new(speaks.refuse(403, code, "access_denied", &told)))
    }

    // `pepCredentialRefused()`.
    fn not_taken(
        &self,
        refusal: &NotTaken,
        speaks: Speaks,
    ) -> axum::response::Response {
        let mut out = speaks.refuse(
            401,
            refusal.code,
            refusal.error,
            &refusal.description,
        );
        if refusal.needs_nonce {
            match self.shared.deps.oauth.tokens.dpop.issue_nonce() {
                Ok(nonce) => out = with(out, "dpop-nonce", &nonce),
                Err(why) => {
                    tracing::error!("xacml: no DPoP nonce was made: {why}");
                }
            }
        }
        let scope = match refusal.error {
            "insufficient_scope" => format!(", scope=\"{TOKEN_SCOPE}\""),
            _ => String::new(),
        };
        let challenge = format!(
            "DPoP error=\"{}\"{scope}, algs=\"ES256 RS256\"",
            refusal.error
        );
        with(out, "www-authenticate", &challenge)
    }

    // The access policy asked; the code, its sentence and the roles held
    // where it refuses.
    fn permitted(
        &self,
        sent: &Arrived,
        who: &Caller,
        action: &str,
        what: &str,
        doors: &Doors,
    ) -> Result<(), (ErrorCode, String, Vec<String>)> {
        let name = if who.verified { who.dn.as_str() } else { "" };
        let held = if name.is_empty() {
            Vec::new()
        } else {
            let roles = &self.shared.registers.roles;
            roles.roles_of(&Who::subject(false, name, true))
        };
        let answer = self.shared.access.check(&json!({
            "resource": doors.resource,
            "action": action,
            "requiredRoles": [doors.role],
            "subject": { "name": name, "authenticated": who.verified,
                         "roles": held },
            "context": { "method": sent.method, "path": sent.target() },
        }));
        if answer.allowed {
            return Ok(());
        }
        let why = answer.why.text();
        let named = if name.is_empty() {
            "an unidentified caller"
        } else {
            name
        };
        tracing::info!(
            "xacml: the access policy refused {what} for {named}. {why}"
        );
        let code = if !who.is_authenticated {
            doors.none
        } else if let Some(code) = who.revoked {
            code
        } else if !who.verified {
            doors.unverified
        } else if let Some(unmapped) = who.unmapped {
            match unmapped {
                Unmapped::Nowhere => doors.nowhere,
                Unmapped::Twice => doors.twice,
            }
        } else if !held.iter().any(|one| one == doors.role) {
            doors.no_role
        } else {
            doors.refused
        };
        Err((code, why, held))
    }
}

// What the caller showed and what it came to.
fn said_of(who: &Caller, held: &[String]) -> String {
    let (dn, held) = (&who.dn, held_as(held));
    if !who.is_authenticated {
        "presented no client certificate at all.".to_string()
    } else if !who.verified {
        format!("presented a certificate that did NOT verify: {}", who.why)
    } else if who.unmapped.is_some() {
        format!(
            "presented a certificate that VERIFIED and resolved to no entry: \
             {}.",
            who.why
        )
    } else if who.credential == Credential::Token {
        format!(
            "presented a DPoP-bound access token that VERIFIED, naming \
             \"{dn}\", which holds {held}."
        )
    } else {
        format!(
            "presented a certificate that VERIFIED, resolved to \"{dn}\", \
             and holds {held}."
        )
    }
}
