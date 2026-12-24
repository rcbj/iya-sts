// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLIENT REGISTERED THROUGH AN OPENID FEDERATION, WRITTEN (#134):
//! `applications.register(clientId, registration, {federation})` and
//! the registrations that have ended. What a registration writes is
//! [`super::registration`]'s, whoever registered.

use serde_json::{json, Map, Value};
use sts_core::errors::codes;

use super::checks::Coded;
use super::record::{first_of, values_of, Record};
use super::write::{add_to, note_description, How};
use super::ApplicationRegistry;

/// What a federation says of a registration beside the client's metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct Federation {
    /// `automatic` or `explicit`.
    pub manner: String,
    /// When it ends, in seconds.
    pub expires_s: i64,
    pub trust_anchor: String,
}

impl ApplicationRegistry {
    /// `register(clientId, registration, {federation})`: the client's entry
    /// written, over an earlier registration of the same client.
    #[tracing::instrument(level = "debug", skip(self, registration))]
    pub fn register_federated(
        &self,
        client_id: &str,
        registration: &Map<String, Value>,
        federation: &Federation,
    ) -> Result<(), Coded> {
        if let Some(no) = self.registration_backstop(registration) {
            return Err(Coded::new(no.code, no.description));
        }
        let loaded = self.load(client_id);
        let mut record = loaded.record;
        // An entry only a sighting made says nobody registered it.
        let sighted = loaded.known
            && !record.registered
            && first_of(&record.fields, "appRegisteredBy").is_empty();
        let now = self.env.now_ms();
        record.registered = true;
        let manner = &federation.manner;
        let expires = federation.expires_s.to_string();
        for (name, value) in [
            ("appRegisteredBy", format!("oidfed-{manner}")),
            ("appFederationRegistration", manner.clone()),
            ("appFederationExpiresAt", expires),
            ("appFederationTrustAnchor", federation.trust_anchor.clone()),
        ] {
            self.set_field(&mut record, name, &json!(value))?;
        }
        if record.first_at == 0 {
            record.first_at = now;
        }
        record.last_at = now;
        add_to(&mut record.kinds, "oauth2-client");
        add_to(&mut record.protocols, "OAuth 2.0");
        note_description(
            &mut record,
            &format!(
                "registered through an OpenID Federation Trust Chain \
                 ({manner})"
            ),
        );
        Self::name_from(&mut record, registration);
        let created = !loaded.known || sighted;
        self.apply_registration(&mut record, registration, None, created)?;
        if !self.save(&mut record, &How::default()) {
            let code = if self.directory.is_none() {
                codes::STS_REG_0002
            } else {
                codes::STS_REG_0020
            };
            return Err(Coded::new(
                code,
                format!(
                    "client \"{client_id}\" could not be stored: there is \
                     no directory, or it is full"
                ),
            ));
        }
        let action = if loaded.known { "update" } else { "create" };
        let redirects = values_of(registration.get("redirect_uris")).len();
        self.effects.audit(&json!({
            "action": format!("application.{action}"), "actor": "",
            "protocol": "OAuth 2.0", "channel": "internal",
            "target": client_id,
            "summary": format!(
                "Client \"{client_id}\" registered through OpenID \
                 Federation ({manner})"),
            "detail": { "identifier": client_id, "registered": true,
                        "redirectUris": redirects,
                        "storedInDirectory": true },
        }));
        Ok(())
    }

    /// `federatedRegistrations()` that have ended, by identifier. One whose
    /// end cannot be read has.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ended_federated_registrations(&self) -> Vec<String> {
        let now_s = self.env.now_ms().div_euclid(1000) as f64;
        let all = self.all_applications().into_iter();
        all.map(|entry| Record::from_attributes(&entry.attributes))
            .filter(|record| {
                let held = |name: &str| first_of(&record.fields, name);
                let ends = held("appFederationExpiresAt").parse::<f64>();
                !held("appFederationRegistration").is_empty()
                    && !ends.is_ok_and(|at| at > now_s)
            })
            .map(|record| record.identifier)
            .collect()
    }
}
