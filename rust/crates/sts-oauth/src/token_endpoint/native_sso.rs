// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OPENID CONNECT NATIVE SSO FOR MOBILE APPS 1.0 (#130), and the
//! registered device behind a token request
//! ([`crate::registered_devices`]).
//!
//! * THE FIRST APPLICATION (section 3.3): an authorization code redeemed
//!   for `openid device_sso` on a sign-on session is answered with a
//!   `device_secret`, and its ID Token with the secret's `ds_hash` and the
//!   `sid` it is good for. The secret is a registered device's; one
//!   presented with the code, for the same person, is kept.
//! * THE SECOND (section 4, `nativeSsoExchange()`): the ID Token as the
//!   subject and the secret as the actor, for tokens of its own on the
//!   same session. An expired ID Token is taken, because what decides is
//!   the session; the secret comes back as it went in.
//! * REVOKED (RFC 7009): cleared from its device, which stays.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

use super::exchange::{own_token_kind, ACCESS_TOKEN_TYPE};
use super::{s, Issuing, Mint, TokenEndpoint};
use crate::answer::Answer;
use crate::registered_devices::{Evidence, SecretAsk};

fn has_scope(scope: &str, wanted: &str) -> bool {
    scope.split_whitespace().any(|one| one == wanted)
}

impl TokenEndpoint {
    /// `recognizedDeviceFor(opts)`: `minted` is a secret this request was
    /// just given.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn device_of(
        &self,
        issuing: &Issuing<'_>,
        opts: &Mint,
        minted: &str,
    ) -> Json {
        let Some(devices) = &self.registered else {
            return Json::Null;
        };
        let presented = if opts.grant == CODE {
            s(issuing.body.get("device_secret"))
        } else {
            String::new()
        };
        let secret = [minted, &opts.device_secret, &presented]
            .into_iter()
            .find(|one| !one.is_empty())
            .unwrap_or("");
        devices.recognised(&Evidence {
            certificate: issuing.ask.peer.as_ref(),
            dpop_jkt: &issuing.dpop_jkt,
            device_secret: secret,
            client_id: &opts.client_id,
            subject: &opts.username,
        })
    }

    /// `deviceIdClaimFor(opts)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn device_claim(&self, opts: &Mint) -> String {
        self.registered
            .as_ref()
            .map_or_else(String::new, |devices| {
                devices.claim_for(
                    &opts.client_id,
                    &opts.device,
                    &opts.session_id,
                    &opts.issuance_subject(),
                )
            })
    }

    /// The `device_secret` of a token response, `""` for none, and the
    /// device the ID Token beside it is minted with. One that could not be
    /// made leaves the rest of the response standing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn device_secret_for(
        &self,
        opts: &Mint,
        issuing: &Issuing<'_>,
    ) -> (String, Json) {
        let as_it_is = (opts.device_secret.clone(), opts.device.clone());
        let Some(devices) = &self.registered else {
            return as_it_is;
        };
        if !opts.device_secret.is_empty()
            || opts.grant != CODE
            || opts.session_id.is_empty()
            || !has_scope(&opts.scope, "device_sso")
            || !has_scope(&opts.scope, "openid")
        {
            return as_it_is;
        }
        let made = devices.register.issue_secret(SecretAsk {
            username: opts.username.clone(),
            client_id: opts.client_id.clone(),
            session_id: opts.session_id.clone(),
            presented: s(issuing.body.get("device_secret")),
        });
        match made.await {
            Ok(secret) => {
                let device = if opts.device.is_null() {
                    self.device_of(issuing, opts, &secret)
                } else {
                    opts.device.clone()
                };
                (secret, device)
            }
            Err(why) => {
                tracing::error!(
                    "{}oauth2: no device_secret was issued to \"{}\" for \
                     {}: {why}. The rest of the token response stands.",
                    tag(codes::STS_OAUTH_0625),
                    opts.client_id,
                    opts.username
                );
                as_it_is
            }
        }
    }

    /// `nativeSsoExchange(ctx)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn native_sso_exchange(
        &self,
        issuing: &Issuing<'_>,
        issuer: &str,
    ) -> Answer {
        let body = issuing.body;
        let client_id = &issuing.client.client_id;
        let no = |code: sts_core::errors::ErrorCode, error, why: &str| {
            tracing::info!(
                "{}oauth2: a Native SSO exchange by \"{client_id}\" was \
                 refused: {why}",
                tag(code)
            );
            self.refusal(code, 400, error, why)
        };
        let group = self.clients.native_sso_group(client_id);
        let devices = match &self.registered {
            Some(devices) if !group.is_empty() => devices,
            _ => {
                return no(
                    codes::STS_OAUTH_0629,
                    "unauthorized_client",
                    "this client is not enabled for Native SSO \
                     (oauthNativeSso and an oauthNativeSsoGroup on its \
                     application entry).",
                )
            }
        };
        if s(body.get("audience")).trim() != issuer {
            return no(
                codes::STS_OAUTH_0630,
                "invalid_request",
                &format!(
                    "audience must be this authorization server's issuer, \
                     \"{issuer}\" (Native SSO section 4.1)."
                ),
            );
        }
        let token = s(body.get("subject_token"));
        let read = self
            .signer
            .verify_own_signature(&token, self.clock.now_s())
            .ok()
            .filter(|claims| {
                let jti = s(claims.get("jti"));
                claims["iss"] == *issuer
                    && own_token_kind(&token, claims) == "id_token"
                    && (jti.is_empty() || !self.register.is_revoked(&jti))
            });
        let Some(claims) = read else {
            return no(
                codes::STS_OAUTH_0631,
                "invalid_request",
                "the subject_token is not an ID Token this authorization \
                 server issued and still stands by.",
            );
        };
        if let Some(refused) = self.unproved_binding(&claims, issuing) {
            return refused;
        }
        let secret = s(body.get("actor_token"));
        let alg = crate::js::header_member(&token, "alg");
        let hash = sts_crypto::jws_alg::id_token_half_hash(&secret, &alg);
        let said = s(claims.get("ds_hash"));
        let held = devices
            .register
            .by_secret(&secret)
            .filter(|_| !said.is_empty() && said == hash);
        let Some(held) = held else {
            return no(
                codes::STS_OAUTH_0632,
                "invalid_request",
                "the actor_token is not the device secret this ID Token was \
                 issued with (ds_hash, Native SSO section 3.4).",
            );
        };
        let first = [
            s(claims.get("azp")),
            s(claims.pointer("/aud/0")),
            s(claims.get("aud").filter(|aud| aud.is_string())),
        ];
        let first = first
            .into_iter()
            .find(|one| !one.is_empty())
            .unwrap_or_default();
        if self.clients.native_sso_group(&first) != group {
            return no(
                codes::STS_OAUTH_0629,
                "unauthorized_client",
                &format!(
                    "the ID Token was issued to \"{first}\", which is not \
                     in this client's Native SSO group."
                ),
            );
        }
        let sid = s(claims.get("sid"));
        let session = held
            .session
            .as_ref()
            .filter(|_| !sid.is_empty() && sid == held.session_id);
        let Some(session) = session else {
            return no(
                codes::STS_OAUTH_0633,
                "invalid_request",
                "the sign-on session this device secret was issued for has \
                 ended, or is not the ID Token's sid.",
            );
        };
        // The session's own sign-in, which is what the ID Token asserts.
        let view = sts_authn::record::view(session.as_object());
        let view = serde_json::to_value(view).unwrap_or(Json::Null);
        let user = session.get("user").cloned().unwrap_or(Json::Null);
        let scope = match s(body.get("scope")) {
            none if none.is_empty() => "openid".to_string(),
            scope => scope,
        };
        let owner = s(user.get("username"));
        let issued = self.issue(
            issuing,
            Mint {
                sub: s(user.get("sub")),
                username: owner.clone(),
                user,
                client_id: client_id.clone(),
                scope,
                session_id: held.session_id.clone(),
                auth_time: view["authTime"].as_f64().unwrap_or(0.0),
                amr: view["methods"].clone(),
                acr: view["assuranceLevel"].clone(),
                grant: "native sso exchange".into(),
                jkt: issuing.dpop_jkt.clone(),
                with_refresh: true,
                device_secret: secret,
                ..Mint::default()
            },
        );
        let mut issued = match issued.await {
            Ok(issued) => issued,
            Err(refused) => return refused,
        };
        issued["issued_token_type"] = json!(ACCESS_TOKEN_TYPE);
        devices.register.presented(&held, client_id).await;
        tracing::info!(
            "oauth2: Native SSO — \"{client_id}\" was issued tokens for \
             {owner} on device {}, from the ID Token \"{first}\" holds.",
            held.device
        );
        self.respond(Ok(issued))
    }

    /// The device secret at the revocation endpoint (`revokeRequest()`):
    /// `None` where the token is no device's. `caller` is the client, `""`
    /// for one that is not identified.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn device_secret_revoked(
        &self,
        token: &str,
        caller: &str,
    ) -> Option<Result<(), Answer>> {
        let register = &self.registered.as_ref()?.register;
        let held = register.by_secret(token)?;
        if !caller.is_empty()
            && self.clients.native_sso_group(caller).is_empty()
        {
            return Some(Err(self.refusal(
                codes::STS_OAUTH_0634,
                400,
                "invalid_grant",
                "RFC 7009 section 2.1: this is a Native SSO device secret, \
                 and this client is not enabled for Native SSO. Nothing was \
                 revoked.",
            )));
        }
        let done = register.revoke_secret(token).await;
        let detail = format!(
            "the Native SSO device secret of device {} {}",
            held.device,
            if done {
                "was revoked"
            } else {
                "could not be revoked"
            }
        );
        if !sts_http::call_log::audit(&json!({
            "action": "oauth.device-secret.revoke", "actor": caller,
            "target": held.device, "protocol": "OAuth 2.0 / OIDC",
            "channel": "http",
            "outcome": if done { "success" } else { "failure" },
            "detail": detail,
        })) {
            tracing::info!("audit: oauth.device-secret.revoke {detail}");
        }
        Some(Ok(()))
    }
}

const CODE: &str = "authorization_code";
