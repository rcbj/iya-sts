// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS ASKING, AND WHETHER THEY MAY (`authzen/authzen_caller.ts`): by a
//! client certificate, by an access token of `client_credentials`, or by
//! both, as `authzen.callerAuthentication` says; and a remote PEP by its own
//! token, whatever it says.
//!
//! The certificate is judged by the same rule the XACML doors have
//! ([`Certified::certified`]), and a remote PEP's token by the same reader,
//! with this door's audience and scope. **Neither is a grant**: the realm's
//! access policy is asked for the role `AUTHZEN_PEPS`, and what a caller may
//! ask about is what its entry names.
//!
//! An opaque access token is refused as one that is not ours: this runtime
//! issues none.

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_authzen::caller::{
    self, Caller, Door, Who, AUTHZEN_ROLE, AUTHZEN_SCOPE,
};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::EntryExt;
use sts_oauth::delegation_policy::values_of;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::presented::{AccessToken, Shown, Unproved};
use sts_oauth::sender_constraints::{
    access_token_refusal, dpop_bound_public_client,
};
use sts_registers::roles;
use tokio::runtime::Handle;

use super::{headed, refuse, Authzen, Refused};
use crate::family_xacml::caller::{
    Caller as Certified, NotTaken, PepToken, PEP_CLIENT, REMOTE_PEPS,
};
use crate::family_xacml::Arrived;

/// The door a remote PEP's token is for.
const PEP_PATH: &str = "/access/v1";
const CHALLENGE: &str = "www-authenticate";

/// `callerIdentity()`'s sentence, as much of it as a refusal quotes.
fn quoted(why: &str) -> String {
    sts_xacml::js::js_slice(why, 300)
}

impl Authzen {
    fn door(&self) -> Door {
        Door::of(&self.text("authzen.callerAuthentication"))
    }

    fn unauthenticated(
        &self,
        sent: &Arrived,
        code: ErrorCode,
        error: &str,
        message: &str,
    ) -> Refused {
        let out = *refuse(401, code, message);
        Box::new(match self.door() {
            Door::Mtls => out,
            _ => headed(out, CHALLENGE, &caller::challenge(&sent.base, error)),
        })
    }

    /// `authenticate()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn authenticate(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Result<Caller, Refused> {
        if self.is_pep_token(sent) {
            return self.by_pep_token(rt, sent);
        }
        let door = self.door();
        let mut caller = match door {
            Door::Mtls => self.by_certificate(sent)?,
            Door::Bearer => self.by_token(rt, sent, false)?,
            Door::MtlsAndBearer => {
                self.by_certificate(sent)?;
                self.by_token(rt, sent, true)?
            }
        };
        caller.door = door.name();
        Ok(caller)
    }

    /// Whether the request brings a token this realm issued to the remote
    /// PEPs' client: which door it is asked at, and nothing more.
    fn is_pep_token(&self, sent: &Arrived) -> bool {
        let oauth = &self.shared.deps.oauth.tokens;
        let now = oauth.clock.now_s();
        caller::presented(sent.header("authorization")).is_some_and(
            |(_, token)| {
                AccessToken::verified(&token, |jws| {
                    oauth.signer.verify_own(jws, now).ok()
                })
                .and_then(|held| {
                    held.refused(|c| {
                        (c["client_id"] == PEP_CLIENT).then_some(())
                    })
                })
                .is_some()
            },
        )
    }

    fn pep_refused(&self, not: &NotTaken) -> Refused {
        let (status, code, error) = match not.code {
            codes::STS_XACML_0295 => {
                (403, codes::STS_AUTHZEN_0119, "insufficient_scope")
            }
            codes::STS_XACML_0297 => {
                (401, codes::STS_AUTHZEN_0120, "invalid_token")
            }
            _ if not.needs_nonce => {
                (401, codes::STS_AUTHZEN_0118, "use_dpop_nonce")
            }
            _ => (401, codes::STS_AUTHZEN_0118, "invalid_token"),
        };
        if code == codes::STS_AUTHZEN_0118 {
            tracing::info!(
                "authzen: a remote PEP's access token was refused ({}): {}",
                not.code,
                not.description
            );
        }
        let mut out = *refuse(status, code, &not.description);
        if not.needs_nonce {
            out = self.with_nonce(out);
        }
        Box::new(headed(out, CHALLENGE, &pep_challenge(error)))
    }

    fn with_nonce(&self, out: Response) -> Response {
        match self.shared.deps.oauth.tokens.dpop.issue_nonce() {
            Ok(nonce) => headed(out, "dpop-nonce", &nonce),
            Err(why) => {
                tracing::error!("authzen: no DPoP nonce was made: {why}");
                out
            }
        }
    }

    // `byPepToken()`.
    fn by_pep_token(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Result<Caller, Refused> {
        if self.text("xacml.pepAuthentication") == "certificate" {
            let out = *refuse(
                401,
                codes::STS_AUTHZEN_0121,
                "This realm accepts a remote PEP only by its client \
                 certificate (xacml.pepAuthentication is certificate), and \
                 this request carried a remote PEP's access token.",
            );
            let challenge = pep_challenge("invalid_token");
            return Err(Box::new(headed(out, CHALLENGE, &challenge)));
        }
        let read = PepToken::of(&self.shared, PEP_PATH, AUTHZEN_SCOPE)
            .identity(rt, sent)
            .map_err(|not| self.pep_refused(&not))?;
        let who = roles::Who::subject(false, &read.dn, true);
        let held = self.shared.registers.roles.roles_of(&who);
        if !held.iter().any(|one| one == REMOTE_PEPS) {
            return Err(refuse(
                403,
                codes::STS_AUTHZEN_0120,
                &format!(
                    "That access token was issued through sts-remote-pep to \
                     \"{}\", which is not a remote PEP: it is not in the \
                     group roles.remotePepGroup names (REMOTE_PEPS).",
                    read.common_name
                ),
            ));
        }
        let binding = &self.points.certificates.binding;
        let bound = binding
            .of(&realm::current_id(), &read.common_name)
            .map_err(|fault| {
                tracing::error!(
                    "{}authzen: what a remote PEP is bound to could not be \
                     read: {fault}",
                    tag(codes::STS_XACML_0351)
                );
                refuse(
                    500,
                    codes::STS_XACML_0351,
                    "The caller's entry could not be read.",
                )
            })?;
        Ok(Caller {
            who: Who::Entry { dn: read.dn },
            door: "pep-token",
            iss: String::new(),
            act: None,
            embedded_in: Some(bound).filter(|one| !one.is_empty()),
        })
    }

    // `byCertificate()`.
    fn by_certificate(&self, sent: &Arrived) -> Result<Caller, Refused> {
        let who = Certified::certified(&self.shared, sent);
        let refused = |code, message: String| {
            Err(self.unauthenticated(sent, code, "", &message))
        };
        if !who.is_authenticated {
            return refused(
                codes::STS_AUTHZEN_0015,
                format!(
                    "This AuthZEN API authenticates its caller by a client \
                     certificate (authzen.callerAuthentication is {}), and \
                     none was presented.",
                    self.door().name()
                ),
            );
        }
        if !who.is_verified() {
            return refused(
                who.revoked.unwrap_or(codes::STS_AUTHZEN_0016),
                format!(
                    "The client certificate did not verify against this \
                     service's client truststore: {}",
                    quoted(&who.why)
                ),
            );
        }
        if who.dn.is_empty() {
            return refused(
                codes::STS_AUTHZEN_0017,
                format!(
                    "The client certificate verified and names no entry in \
                     this realm: {}.",
                    quoted(&who.why)
                ),
            );
        }
        Ok(Caller {
            who: Who::Entry { dn: who.dn },
            door: "mtls",
            iss: String::new(),
            act: None,
            embedded_in: None,
        })
    }

    // `byToken()`, every rule in Node's order. `bound` asks that the token
    // be bound to the certificate that was presented.
    fn by_token(
        &self,
        rt: &Handle,
        sent: &Arrived,
        bound: bool,
    ) -> Result<Caller, Refused> {
        let Some((scheme, token)) =
            caller::presented(sent.header("authorization"))
        else {
            return Err(self.unauthenticated(
                sent,
                codes::STS_AUTHZEN_0018,
                "",
                "This AuthZEN API takes an OAuth 2.0 access token from \
                 client_credentials, audienced to this realm's /access/v1 \
                 and carrying authzen:evaluate, sent as Authorization: \
                 Bearer (or DPoP).",
            ));
        };
        let refused = |code, why: &str| {
            self.unauthenticated(sent, code, "invalid_token", why)
        };
        let invalid = |why: &str| refused(codes::STS_AUTHZEN_0019, why);
        let d = &self.shared.deps;
        let oauth = &d.oauth.tokens;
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
        let problem = held.refused(|claims| {
            let said = |name: &str| claims[name].as_str().unwrap_or("");
            if claims["exp"].as_f64().is_some_and(|exp| exp <= now as f64) {
                return Some(invalid("That access token has expired."));
            }
            let kind = JwtAccessTokens::typ_of(&token);
            if !JwtAccessTokens::is_access_token_type(&kind) {
                return Some(invalid("That token is not an access token."));
            }
            let tokens = JwtAccessTokens::new(d.settings.clone());
            if !tokens.is_hosted_issuer(said("iss"), &sent.base) {
                return Some(invalid(
                    "That access token was issued by another authorization \
                     server.",
                ));
            }
            if !caller::audience_ok(&claims["aud"], &sent.base) {
                return Some(refused(
                    codes::STS_AUTHZEN_0020,
                    "That access token is not for this API: its audience \
                     must be this realm's /access/v1.",
                ));
            }
            let jti = said("jti");
            (!jti.is_empty() && oauth.register.is_revoked(jti))
                .then(|| invalid("That access token has been revoked."))
        });
        if let Some(refused) = problem {
            return Err(refused);
        }
        let peer = sent.certificate.as_ref();
        let der = peer.map(|peer| peer.der.as_slice());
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
        let held = proved.map_err(|unproved| match unproved {
            Unproved::Scheme => invalid(
                "That access token is DPoP-bound, so it must be sent as DPoP.",
            ),
            Unproved::Proof(failure) => {
                let out = invalid(&failure.description);
                if failure.need_nonce {
                    Box::new(self.with_nonce(*out))
                } else {
                    out
                }
            }
        })?;
        let claims = &held.claims;
        let said = |name: &str| claims[name].as_str().unwrap_or("");
        let client_id = said("client_id");
        let config = self.shared.registers.clients.client_config_of(client_id);
        let method = config["token_endpoint_auth_method"].as_str();
        let constraints = held.binding.constraints(
            "the AuthZEN API",
            !held.jkt.is_empty(),
            d.settings.value_of("global.https").as_bool(),
            dpop_bound_public_client(client_id, method.unwrap_or("")),
        );
        if let Some(refusal) = access_token_refusal(&d.settings, &constraints) {
            return Err(invalid(&refusal.description));
        }
        let is_on_it = constraints.certificate_matches
            && peer.is_some_and(|peer| peer.verified);
        if bound && !is_on_it {
            return Err(refused(
                codes::STS_AUTHZEN_0023,
                "authzen.callerAuthentication is mtls+bearer, so the access \
                 token must be bound to the client certificate presented \
                 (RFC 8705, cnf x5t#S256), and this one is not.",
            ));
        }
        let sub = said("sub");
        let is_itself = sub == client_id
            || sub.strip_prefix("urn:sts:client:") == Some(client_id);
        if client_id.is_empty() || !is_itself {
            return Err(refuse(
                403,
                codes::STS_AUTHZEN_0022,
                "That access token was issued to a person. An AuthZEN caller \
                 is the client itself, on client_credentials.",
            ));
        }
        let mut carried = said("scope").split_whitespace();
        if !carried.any(|one| one == AUTHZEN_SCOPE)
            || !self.shared.declares(client_id, AUTHZEN_SCOPE)
        {
            let out = *refuse(
                403,
                codes::STS_AUTHZEN_0021,
                "That access token does not carry authzen:evaluate, or its \
                 client no longer holds a delegated permission grant of \
                 urn:sts:authzen-api:authzen:evaluate on sts-authzen-api.",
            );
            let challenge = caller::challenge(&sent.base, "insufficient_scope");
            return Err(Box::new(headed(out, CHALLENGE, &challenge)));
        }
        let registered = self.shared.registers.apps.for_client_id(client_id);
        let identifier = registered
            .and_then(|row| row["identifier"].as_str().map(str::to_string));
        Ok(Caller {
            who: Who::Application {
                client_id: client_id.to_string(),
                identifier: identifier.unwrap_or_default(),
            },
            door: "bearer",
            iss: said("iss").to_string(),
            act: Some(claims["act"].clone()).filter(Json::is_object),
            embedded_in: None,
        })
    }

    /// `rolesOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn roles_of(&self, caller: &Caller) -> Vec<String> {
        let registers = &self.shared.registers;
        let is_application = matches!(caller.who, Who::Application { .. });
        let mut who = roles::Who::subject(is_application, caller.name(), true);
        if let Who::Application { identifier, .. } = &caller.who {
            let entry = registers.apps.get(identifier);
            let dn = entry.as_ref().and_then(|one| one["dn"].as_str());
            who.groups = Some(
                dn.filter(|dn| !dn.is_empty())
                    .map(|dn| registers.roles.groups_of(dn))
                    .unwrap_or_default(),
            );
        }
        let mut held = registers.roles.roles_of(&who);
        let has_it = held.iter().any(|one| one == AUTHZEN_ROLE);
        if caller.embedded_in.is_some() && !has_it {
            held.push(AUTHZEN_ROLE.to_string());
        }
        held
    }

    /// `admission()`: the realm's access policy, asked for a caller holding
    /// those roles. The error is its sentence.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn admission(
        &self,
        caller: &Caller,
        held: &[String],
        method: &str,
        path: &str,
    ) -> Result<(), String> {
        let answer = self.shared.access.check(&json!({
            "resource": sts_pdp::access::resource::AUTHZEN_API,
            "action": "write",
            "requiredRoles": [AUTHZEN_ROLE],
            "subject": { "name": caller.name(), "kind": caller.kind(),
                         "authenticated": true, "roles": held },
            "context": { "method": method, "path": path },
        }));
        if answer.allowed {
            Ok(())
        } else {
            Err(answer.why.text().to_string())
        }
    }

    /// `mayAsk()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn may_ask(
        &self,
        sent: &Arrived,
        caller: &Caller,
    ) -> Result<(), Refused> {
        let held = self.roles_of(caller);
        let path = sent.target();
        let Err(why) = self.admission(caller, &held, &sent.method, &path)
        else {
            return Ok(());
        };
        tracing::info!(
            "authzen: the access policy refused {}. {why}",
            caller.name()
        );
        let roles = if held.is_empty() {
            "no role".to_string()
        } else {
            held.join(", ")
        };
        Err(refuse(
            403,
            codes::STS_AUTHZEN_0024,
            &format!(
                "The access policy refused this caller. {why} The AuthZEN \
                 API requires the built-in {AUTHZEN_ROLE} role, held by \
                 membership of the group named by roles.authzenPepGroup \
                 (\"{}\"). This caller is {} and holds {roles}.",
                self.text("roles.authzenPepGroup"),
                caller.name()
            ),
        ))
    }

    /// `scopeOf()`: the applications the caller may ask about. An embedded
    /// PEP asks about the application it was enrolled for and no other.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn scope_of(&self, caller: &Caller) -> Vec<String> {
        if let Some(one) = &caller.embedded_in {
            return vec![one.clone()];
        }
        let apps = &self.shared.registers.apps;
        let named_on = |identifier: &str| -> Vec<String> {
            apps.get(identifier).map_or_else(Vec::new, |one| {
                values_of(one["fields"].get("appAuthzenApplication"))
            })
        };
        let mut found = Vec::new();
        match &caller.who {
            Who::Entry { dn } => {
                let read = self.shared.door.read(|t, r| {
                    t.locate(r, dn).map(|entry| {
                        let ident = entry.first("appidentifier");
                        (
                            entry.values("stsauthzenapplication").to_vec(),
                            ident.unwrap_or("").trim().to_string(),
                        )
                    })
                });
                let (named, ident) = read.flatten().unwrap_or_default();
                found.extend(named);
                if !ident.is_empty() {
                    let more = named_on(&ident);
                    found.push(ident);
                    found.extend(more);
                }
            }
            Who::Application {
                client_id,
                identifier,
            } => {
                found.push(identifier.clone());
                found.push(client_id.clone());
                if !identifier.is_empty() {
                    found.extend(named_on(identifier));
                }
            }
        }
        let mut out: Vec<String> = Vec::new();
        for one in found {
            let one = one.trim().to_string();
            if !one.is_empty() && !out.contains(&one) {
                out.push(one);
            }
        }
        out
    }
}

fn pep_challenge(error: &str) -> String {
    let scope = if error == "insufficient_scope" {
        format!(", scope=\"{AUTHZEN_SCOPE}\"")
    } else {
        String::new()
    };
    format!("DPoP error=\"{error}\"{scope}, algs=\"ES256 RS256\"")
}
