// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS ASKING (`ssf/ssf_auth.ts`'s verifiers): `sts-ssf`'s
//! [`Credentials`] over the authorization server, the passwords, the
//! console's roster and the register of applications.
//!
//! A GNAP access token is judged by the GNAP family (`family_gnap::Seam`).
//! One credential has no verifier in this runtime, and is refused: a client
//! certificate is not an identity here, so a request that shows one is a
//! request that shows none.

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_credentials::credentials::VerifyOptions;
use sts_credentials::limits::Limit;
use sts_oauth::answer::Body;
use sts_oauth::userinfo::UserinfoAsk;
use sts_ssf::auth::{
    principal_of_claims, AuthMode, AuthRefusal, Caller, CertificateAnswer,
    CertificateHolder, Credentials, Gate, GnapAnswer, GnapToken, Need,
    PasswordAnswer, Request, TokenAnswer,
};
use sts_ssf::ports::People as _;
use tokio::runtime::Handle;

use crate::family_gnap::Carrying;

use super::here::Here;
use super::stores::{field, object, Object};
use super::wire::Arrived;

/// The door guesses at a password are counted at.
const BASIC_DOOR: &str = "ssf-basic";

/// One request's credentials.
struct Asking<'a> {
    here: &'a Here,
    sent: &'a Arrived,
}

impl Here {
    // A predicate that cannot be told is answered as product's is.
    // A hot path, so it carries no span.
    pub fn auth_mode(&self) -> AuthMode {
        AuthMode {
            gates_shared_signals: self.mode("gatesSharedSignals", true),
            verifies_credentials: self.mode("verifiesCredentials", true),
            restricts_unscoped_people: self
                .mode("restrictsUnscopedPeople", true),
        }
    }

    /// `authenticate(req, need)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn authenticate(
        &self,
        runtime: &Handle,
        sent: &Arrived,
        need: Need,
    ) -> Result<Caller, AuthRefusal> {
        let asking = Asking { here: self, sent };
        let gate = Gate {
            world: self.world(),
            mode: self.auth_mode(),
            credentials: &asking,
        };
        let request = Request {
            authorization: sent.header("authorization").to_string(),
            base_url: sent.base.clone(),
            target: sent.path.clone(),
        };
        runtime.block_on(gate.authenticate(&request, need))
    }
}

impl Asking<'_> {
    fn limit(&self) -> Limit {
        if self.sent.address.is_empty() {
            return Limit::IDENTITY_ONLY;
        }
        Limit {
            identity: None,
            address: None,
        }
    }
    /// THE ROLE CHECK, here until a token is issued with only the scopes its
    /// roles authorize (`narrowScope()` and its `ssfRoleCheck()`); this
    /// function and its one call go then. A Shared Signals permission stands
    /// while the application is a member of the role that authorizes it and,
    /// where the token is a person's, the person is in one of the role's
    /// groups.
    fn keep_authorized(&self, claims: &mut Object) {
        let roles = &self.here.shared.registers.roles;
        let client = field(claims, "client_id").to_lowercase();
        let person = Some(principal_of_claims(claims))
            .filter(|who| who.to_lowercase() != client)
            .map(|sub| {
                let name = self.here.name_for_subject(&sub);
                let name = if name.is_empty() { sub } else { name };
                roles.groups_of(&name)
            });
        let has = |all: &[String], one: &str| {
            all.iter().any(|held| held.eq_ignore_ascii_case(one))
        };
        let stands = |scope: &str| {
            let role = match scope {
                "ssf.read" => "SSF_READ",
                "ssf.manage" => "SSF_MANAGE",
                _ => return true,
            };
            roles.read(role).is_some_and(|row| {
                !client.is_empty()
                    && has(&row.applications, &client)
                    && person.as_ref().is_none_or(|groups| {
                        groups.iter().any(|one| has(&row.groups, one))
                    })
            })
        };
        let scope = field(claims, "scope");
        let kept: Vec<&str> =
            scope.split_whitespace().filter(|one| stands(one)).collect();
        claims.insert("scope".to_string(), json!(kept.join(" ")));
    }
    fn counts(&self) -> bool {
        self.here.mode("verifiesCredentials", true)
    }
}

impl Credentials for Asking<'_> {
    // `dpop.presentedAccessToken(req, null, 'the SSF endpoints')`.
    async fn access_token(&self) -> TokenAnswer {
        let sent = self.sent;
        let ask = UserinfoAsk {
            base: sent.base.clone(),
            method: sent.method.clone(),
            htu: format!("{}{}", sent.base, sent.path),
            authorization: sent.header("authorization").to_string(),
            dpop: sent.maybe("dpop"),
            content_type: String::new(),
            body: String::new(),
            token_in_query: sent
                .query
                .iter()
                .any(|(k, _)| k == "access_token" || k == "token"),
            // No certificate reaches here, so a token bound to one is
            // refused.
            peer_der: None,
        };
        let oauth = &self.here.shared.deps.oauth;
        match oauth.userinfo.presented(&ask, "the SSF endpoints").await {
            Ok(token) if token.verified => {
                let mut claims = object(token.claims);
                let jti = field(&claims, "jti");
                if !jti.is_empty() && oauth.tokens.register.is_revoked(&jti) {
                    return TokenAnswer::Unverified;
                }
                self.keep_authorized(&mut claims);
                TokenAnswer::Verified {
                    claims,
                    dpop: token.scheme == "dpop",
                }
            }
            Ok(_) => TokenAnswer::Unverified,
            Err(no) => TokenAnswer::Refused {
                code: no.code,
                status: no.status,
                description: match &no.body {
                    Body::Json(body) => body["error_description"]
                        .as_str()
                        .unwrap_or("")
                        .to_string(),
                    _ => String::new(),
                },
                headers: no
                    .headers
                    .iter()
                    .filter(|(k, _)| {
                        k.eq_ignore_ascii_case("www-authenticate")
                            || k.eq_ignore_ascii_case("dpop-nonce")
                    })
                    .cloned()
                    .collect(),
            },
        }
    }

    async fn gnap_token(&self) -> GnapAnswer {
        let sent = self.sent;
        // No certificate reaches here, so a token bound to one is refused.
        let asked = Carrying {
            method: &sent.method,
            base: &sent.base,
            target: &sent.target,
            headers: &sent.headers,
            body: sent.body.as_bytes(),
            peer: None,
        };
        let gnap = &self.here.shared.deps.oauth.gnap;
        match gnap.authenticate(&asked).await {
            None => GnapAnswer::Unjudged,
            Some(Err(no)) => GnapAnswer::Refused {
                code: Some(no.code),
                why: no.why,
                err: no.gnap_error.to_string(),
            },
            Some(Ok(token)) => {
                let said =
                    |name: &str| field(&object(token.record.clone()), name);
                GnapAnswer::Accepted(GnapToken {
                    instance_id: said("instanceId"),
                    format: said("format"),
                    method: token.method.to_string(),
                    rs_identifiers: token.record["rsIdentifiers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|one| one.as_str().unwrap_or("?").to_string())
                        .collect(),
                    access: token.record["access"].clone(),
                })
            }
        }
    }

    fn gnap_covers(&self, access: &Json, wanted: &Json) -> bool {
        let access = access.as_array().map(Vec::as_slice).unwrap_or(&[]);
        sts_gnap::access::covers(access, std::slice::from_ref(wanted))
    }

    async fn door_blocked(&self, user: &str) -> bool {
        let limits = &self.here.shared.deps.limits;
        self.counts()
            && limits
                .blocked(BASIC_DOOR, &self.sent.address, user, &self.limit())
                .is_some()
    }

    async fn password(&self, user: &str, password: &str) -> PasswordAnswer {
        let credentials = self.here.shared.deps.credentials.clone();
        let (who, secret) = (user.to_string(), password.to_string());
        let options = VerifyOptions {
            via: Some("SSF HTTP Basic".to_string()),
            door: Some("ssf".to_string()),
            ..Default::default()
        };
        // scrypt belongs on a crypto thread.
        let crypto = &self.here.shared.deps.threads.crypto;
        let work =
            crypto.run(move || credentials.verify(&who, &secret, &options));
        let verdict = match work.await {
            Ok(verdict) => verdict.value,
            Err(e) => {
                tracing::error!("ssf: a password was not checked: {e}");
                return PasswordAnswer::Refused;
            }
        };
        let reason = verdict["reason"].as_str().unwrap_or("");
        if verdict["ok"] == json!(true) {
            let app = verdict["appPassword"]["name"].as_str();
            return PasswordAnswer::Accepted {
                app_password: app
                    .filter(|_| reason == "app-password")
                    .map(str::to_string),
            };
        }
        match reason {
            "reserved-refusal" => PasswordAnswer::Reserved,
            "second-factor-required" => PasswordAnswer::SecondFactor,
            _ => PasswordAnswer::Refused,
        }
    }

    async fn door_result(&self, user: &str, accepted: bool) {
        if !self.counts() {
            return;
        }
        let limits = &self.here.shared.deps.limits;
        let from = &self.sent.address;
        if accepted {
            limits.succeeded(BASIC_DOOR, from, user, true);
        } else {
            let counted = limits.attempt(BASIC_DOOR, from, user, &self.limit());
            tracing::debug!(ok = %counted.value["ok"], "ssf: a guess counted");
        }
    }

    async fn admin_write(&self, user: &str) -> bool {
        let roster = &self.here.shared.registers.roster;
        let held = roster.rbac(&realm::current_id()).roles_of(user);
        held["groups"]
            .as_array()
            .is_some_and(|all| all.iter().any(|g| g["role"] == json!("write")))
    }

    async fn certificate(&self) -> CertificateAnswer {
        CertificateAnswer::Absent
    }

    async fn still_held(&self, _: &CertificateHolder) -> bool {
        false
    }

    async fn declared_scopes(&self, client: &str) -> Option<Vec<String>> {
        let scopes = &self.here.shared.registers.scopes;
        scopes.declared_scopes(client)
    }

    // Asked of a certificate's holder alone, and there is none.
    async fn narrow_scope(&self, _: &[String], _: &str) -> Vec<String> {
        Vec::new()
    }
}
