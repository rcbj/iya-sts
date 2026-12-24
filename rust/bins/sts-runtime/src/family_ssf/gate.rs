// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO IS ASKING (`ssf/ssf_auth.ts`'s verifiers): `sts-ssf`'s
//! [`Credentials`] over the authorization server, the passwords, the
//! console's roster and the register of applications.
//!
//! A GNAP access token is judged by the GNAP family (`family_gnap::Seam`),
//! and a client certificate by the realm's certificate authority
//! (`trust::clients`) or, for another authority's, by the one entry that
//! stores it (`trust::signers`).

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_credentials::credentials::VerifyOptions;
use sts_credentials::limits::Limit;
use sts_crypto::jws_alg::Hash;
use sts_oauth::answer::Body;
use sts_oauth::authorize::IssuanceSubject;
use sts_oauth::userinfo::UserinfoAsk;
use sts_ssf::auth::{
    AuthMode, AuthRefusal, Caller, CertificateAnswer, CertificateHolder,
    Credentials, Gate, GnapAnswer, GnapToken, Need, PasswordAnswer, Request,
    TokenAnswer,
};
use tokio::runtime::Handle;

use crate::family_gnap::Carrying;
use crate::trust::{hex_of, Unknown};

use super::here::Here;
use super::stores::{field, object};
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
    fn counts(&self) -> bool {
        self.here.mode("verifiesCredentials", true)
    }
}

impl Credentials for Asking<'_> {
    // `dpop.presentedAccessToken(req, null, 'the SSF endpoints')`.
    async fn access_token(&self) -> TokenAnswer {
        let sent = self.sent;
        let ask = UserinfoAsk {
            any_audience: false,
            query: String::new(),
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
            peer_der: sent.certificate.clone(),
        };
        let oauth = &self.here.shared.deps.oauth;
        match oauth.userinfo.presented(&ask, "the SSF endpoints").await {
            Ok(token) if token.verified => {
                let claims = object(token.claims);
                let jti = field(&claims, "jti");
                if !jti.is_empty() && oauth.tokens.register.is_revoked(&jti) {
                    return TokenAnswer::Unverified;
                }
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

    // `tlsClientCertificates.checkSocket(socket, { stored: true })`.
    async fn certificate(&self) -> CertificateAnswer {
        let trust = &self.here.shared.deps.trust;
        let connection = self.sent.connection.clone();
        let Some(peer) = trust.client_of(connection.clone()).await else {
            return CertificateAnswer::Absent;
        };
        let authorized = connection
            .and_then(|one| one.tls)
            .is_some_and(|tls| tls.authorized);
        if !authorized {
            return CertificateAnswer::Absent;
        }
        if let Some((code, _, why)) = peer.revocation_refused {
            return CertificateAnswer::Revoked {
                code: Some(code),
                why,
            };
        }
        let issued = peer.issued.unwrap_or_default();
        if issued.issued_here {
            if !issued.accepted {
                return CertificateAnswer::Refused { why: issued.why };
            }
            return CertificateAnswer::Held(CertificateHolder {
                kind: issued.kind,
                name: issued.username,
                serial_hex: issued.serial_hex,
                still_held: issued.held,
                ..CertificateHolder::default()
            });
        }
        match trust.stored_on(&peer.der) {
            Ok(held) => CertificateAnswer::Held(CertificateHolder {
                kind: held.kind.to_string(),
                name: held.name,
                serial_hex: held.serial,
                fingerprint: hex_of(Hash::Sha256, &peer.der),
                stored: true,
                still_held: true,
                why: format!(
                    "an outside certificate authority's certificate, stored \
                     in userCertificate on {} in the \"{}\" realm",
                    held.dn,
                    realm::current_id()
                ),
            }),
            Err(Unknown::Nowhere(why)) => {
                tracing::debug!("ssf: {why}");
                CertificateAnswer::NotStored
            }
            Err(Unknown::Twice(why)) => {
                tracing::debug!("ssf: {why}");
                CertificateAnswer::StoredTwice
            }
        }
    }

    async fn still_held(&self, holder: &CertificateHolder) -> bool {
        holder.still_held
    }

    async fn declared_scopes(&self, client: &str) -> Option<Vec<String>> {
        let scopes = &self.here.shared.registers.scopes;
        scopes.declared_scopes(client)
    }

    async fn narrow_scope(
        &self,
        scopes: &[String],
        application: &str,
    ) -> Vec<String> {
        let subject = IssuanceSubject {
            application: true,
            name: application.to_string(),
            authenticated: true,
        };
        let narrowed = self.here.shared.deps.oauth.tokens.gated.narrow(
            &scopes.join(" "),
            &subject,
            application,
            "tls_client_certificate",
            // Such a caller has no session, so it chose no roles.
            "",
        );
        narrowed["scope"]
            .as_str()
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_string)
            .collect()
    }
}
