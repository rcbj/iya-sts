// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register as the authorization server asks it
//! ([`sts_oauth::registered_devices`]): the device behind a token request,
//! and the secrets of OpenID Connect Native SSO.
//!
//! A write waits on the blocking pool with the request's unit of work
//! around it ([`Shared::waiting`]), so a secret is answered only with the
//! device that holds it.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_devices::recognition::{Certificate, Evidence};
use sts_devices::register::{By, Refused, Session};
use sts_oauth::registered_devices as asked;
use sts_oauth::token_endpoint::Awaited;

use super::Register;
use crate::family::Shared;

/// The register, as the authorization server holds it.
pub(crate) struct Authorizing {
    pub register: Arc<Register>,
    pub sessions: Arc<sts_authn::Sessions>,
}

impl Authorizing {
    async fn waited<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Register) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let shared: Arc<Shared> = self
            .register
            .shared()
            .ok_or("the register of devices has not started")?;
        let register = self.register.clone();
        shared
            .waiting(String::new(), move || work(&register))
            .await?
    }
}

impl asked::DeviceRegister for Authorizing {
    fn recognise(&self, e: &asked::Evidence<'_>) -> Json {
        let certificate = e.certificate.map(|one| Certificate {
            der: one.der.clone(),
            verified: one.verified,
        });
        let found = self.register.recognise(&Evidence {
            certificate: certificate.as_ref(),
            dpop_jkt: e.dpop_jkt,
            device_secret: e.device_secret,
            subject: Some(e.subject),
            client_id: e.client_id,
            ..Evidence::default()
        });
        found.map_or(Json::Null, |found| found.fact)
    }

    fn current(&self, fact: &Json) -> Json {
        self.register.current(fact).unwrap_or(Json::Null)
    }

    fn of_session(&self, session_id: &str) -> Json {
        self.sessions
            .session_by_id(session_id)
            .and_then(|held| {
                let last = held["events"].as_array()?.last()?;
                last.get("registeredDevice").cloned()
            })
            .unwrap_or(Json::Null)
    }

    fn issue_secret(
        &self,
        ask: asked::SecretAsk,
    ) -> Awaited<'_, Result<String, String>> {
        let sessions = self.sessions.clone();
        Box::pin(self.waited(move |register| {
            let label = format!("first signed in through {}", ask.client_id);
            let spec = Session {
                username: &ask.username,
                id: &ask.session_id,
                client_id: &ask.client_id,
                label: &label,
                presented: &ask.presented,
            };
            let made = register.act(false, |acting| {
                let issued = acting.issue_for_session(&spec, |sid| {
                    sessions.session_is_live(sid, Some(&ask.username))
                });
                // The reason is the caller's to log, under its own code.
                issued.map_err(|why| Refused {
                    code: sts_core::errors::codes::STS_OAUTH_0625,
                    why,
                })
            });
            let issued = made.map_err(|no| no.why)?;
            register.follow(&issued.steps);
            tracing::info!(
                "oauth2: Native SSO — device {} {} for {} through \"{}\".",
                issued.device.id,
                if issued.reused { "re-bound" } else { "made" },
                ask.username,
                ask.client_id
            );
            Ok(issued.secret)
        }))
    }

    fn by_secret(&self, secret: &str) -> Option<asked::SecretHeld> {
        let (device, owner) = self.register.read(|reader| {
            let device = reader.by_secret(secret)?;
            let owner = reader.owner(&device.owner)?.name;
            Some((device, owner))
        })?;
        let lasts = device.owner_kind == "person"
            && !owner.is_empty()
            && self.sessions.session_is_live(&device.session, Some(&owner));
        let session = if lasts {
            self.sessions.session_by_id(&device.session)
        } else {
            None
        };
        Some(asked::SecretHeld {
            device: device.id,
            session_id: device.session,
            session,
        })
    }

    fn revoke_secret<'a>(&'a self, secret: &'a str) -> Awaited<'a, bool> {
        let secret = secret.to_string();
        let done = self.waited(move |register| {
            let done = register.act(false, |acting| {
                Ok(acting.revoke_secret(&secret, &By::default()))
            });
            let steps = done.map_err(|no| no.why)?;
            if let Some(steps) = &steps {
                register.follow(steps);
            }
            Ok(steps.is_some())
        });
        Box::pin(async move {
            done.await.unwrap_or_else(|why| {
                tracing::warn!("devices: a secret was not revoked: {why}");
                false
            })
        })
    }

    fn presented<'a>(
        &'a self,
        held: &'a asked::SecretHeld,
        client_id: &'a str,
    ) -> Awaited<'a, ()> {
        let (device, client) = (held.device.clone(), client_id.to_string());
        let noted = self.waited(move |register| {
            let noted = register
                .act(false, |acting| Ok(acting.note_use(&device, &client)));
            noted.map_err(|no| no.why)
        });
        Box::pin(async move {
            // When it was last used is a note; the tokens are issued.
            if let Err(why) = noted.await {
                tracing::debug!("devices: a use: {why}");
            }
            let told = self.sessions.note_presented(
                &held.session_id,
                "OpenID Connect Native SSO",
                None,
                client_id,
            );
            tracing::debug!("oauth2: a presentation was reported: {told}");
        })
    }
}
