// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CLIENTS THAT REGISTER THROUGH A TRUST CHAIN, WRITTEN
//! (`oidfed_registration.ts`): automatically, at the authorization and the
//! pushed request endpoints, and explicitly at the registration endpoint;
//! and the ones whose registration has ended, removed.
//!
//! Everything a registration asks other servers — the chain, the keys, the
//! sector's addresses — is asked before anything is written, outside the
//! request's unit of work. The entry is then written in one act.

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_oauth::federated_registration::{
    client_record, keys_wanted, sector_problem, sector_uri, Declined,
    FederatedRegistration, Proof as Presented, Registering, RegistrationRules,
};
use sts_oidfed::entity::{Bounds, Entity};
use sts_oidfed::refused::Denied;
use sts_oidfed::registration::{Proof, Registration, Unregistered};
use sts_registers::applications::federated::Federation;
use sts_registers::applications::MetadataRefusal;

use super::host::Here;
use super::{dialling, failed, signed, Arrived, Oidfed, Outcome};

/// How often a registration is written again.
const TRIES: usize = 3;
const KEYS: &str = "application/jwk-set+json, application/json";

/// The federation, as the OAuth endpoints register a client through it.
pub(crate) struct FederatedClients(pub Weak<Oidfed>);

impl FederatedRegistration for FederatedClients {
    fn wants(&self, client_id: &str) -> bool {
        let Some(family) = self.0.upgrade() else {
            return false;
        };
        let entity = Entity::of(family.job_host(), &realm::current_id());
        let known = |id: &str| {
            let clients = &family.shared.deps.oauth.authorize.clients;
            clients.client_config_of(id)["known"] == json!(true)
        };
        entity.registers_automatically(client_id) && !known(client_id)
    }

    fn automatic<'a>(
        &'a self,
        client_id: &'a str,
        root: &'a str,
        address: &'a str,
        proof: Option<Presented<'a>>,
    ) -> Registering<'a> {
        Box::pin(async move {
            let done = match self.0.upgrade() {
                Some(family) => {
                    family.automatic(client_id, root, address, proof).await
                }
                None => Err(failed("registration", "the service is stopping")),
            };
            done.map_err(|e| {
                tracing::info!(
                    "oauth2: automatic registration of \"{client_id}\" was \
                     refused ({}): {}",
                    e.error,
                    e.why
                );
                Declined {
                    code: e.code,
                    status: e.status,
                    error: e.error,
                    description: e.why,
                }
            })
        })
    }
}

impl Oidfed {
    async fn automatic(
        self: &Arc<Self>,
        client_id: &str,
        root: &str,
        address: &str,
        proof: Option<Presented<'_>>,
    ) -> Result<(), Denied> {
        let here = Here::new(self.clone(), root.to_string());
        let entity = Entity::of(here.clone(), &realm::current_id());
        let proof = proof.map(|proof| match proof {
            Presented::Request(jwt) => (Proof::Request, jwt),
            Presented::Assertion(jwt) => (Proof::Assertion, jwt),
        });
        let made = dialling(entity.automatic(client_id, proof)).await;
        let made = made.map_err(|e| self.unregistered(e))?;
        self.stored(&here, &made, address).await?;
        self.said_of(client_id, &made.summary(), None);
        Ok(())
    }

    /// `POST /oidfed/register`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn registered(self: &Arc<Self>, of: &Arrived) -> Outcome {
        const TYPE: &str = "explicit-registration-response+jwt";
        let entity = &of.entity;
        let asked = entity.explicit(&of.content_type, &of.body);
        let made = dialling(asked).await.map_err(|e| self.unregistered(e))?;
        let registration = &made.registration;
        let record = self.stored(&of.here, registration, &of.address).await?;
        let answer = entity.explicit_response(&made, record).await?;
        let summary = registration.summary();
        self.said_of(&registration.client_id, &summary, None);
        signed(TYPE, Ok(answer))
    }

    fn unregistered(&self, e: Unregistered) -> Denied {
        if let Some(client_id) = &e.recorded_of {
            let why = e.summary.unwrap_or(&e.denied.why);
            self.said_of(client_id, why, Some(&e.denied));
        }
        e.denied
    }

    /// `audited()`.
    fn said_of(&self, client_id: &str, summary: &str, no: Option<&Denied>) {
        let (action, outcome) = match no {
            Some(_) => ("oidfed.registration-refused", "refused"),
            None => ("oidfed.registered", "success"),
        };
        let code = no.map(|e| e.code.to_string()).unwrap_or_default();
        self.shared.deps.audit.audit(&json!({
            "category": "application", "action": action, "actor": client_id,
            "target": client_id, "outcome": outcome, "errorCode": code,
            "summary": summary,
        }));
    }

    /// What a client's metadata names, fetched as a client's own address is.
    async fn published(
        &self,
        here: &Here,
        url: &str,
        accept: &'static str,
    ) -> Result<String, String> {
        let bounds = Bounds {
            timeout_ms: here.number("federation.outboundTimeoutMs") as u64,
            max_bytes: here.number("federation.maxResponseBytes") as usize,
        };
        let id = realm::current_id();
        let got = here.fetched(&id, url, accept, bounds).await;
        got.ok.then_some(got.body).ok_or(got.why)
    }

    /// `registerFederatedClient()`: held to every check a registration is
    /// held to, written, and as the client is told it.
    async fn stored(
        self: &Arc<Self>,
        here: &Here,
        made: &Registration,
        address: &str,
    ) -> Result<sts_credentials::js::Object, Denied> {
        let client_id = made.client_id.clone();
        let refused = |no: MetadataRefusal| {
            let denied = Denied::new(no.code, no.description, no.error, 400);
            self.said_of(&made.client_id, &denied.why, Some(&denied));
            denied
        };
        let deps = &self.shared.deps;
        let meta = &made.document;
        let uris = (keys_wanted(meta), sector_uri(meta));
        let keys = match uris.0 {
            None => None,
            Some(uri) => {
                let got = self.published(here, uri, KEYS);
                let got = dialling(async { Ok::<_, Denied>(got.await) });
                let got = got.await?.map_err(|why| {
                    tracing::warn!(
                        "{}oauth2: a client's jwks_uri {uri} could not be \
                         read: {why}",
                        sts_core::log::tag(codes::STS_OAUTH_0599)
                    );
                });
                got.ok().and_then(|body| serde_json::from_str(&body).ok())
            }
        };
        let rules = RegistrationRules {
            registry: &self.shared.registers.apps,
            settings: &deps.settings,
            mode: &deps.mode,
        };
        if let Some(no) = rules.problem(meta, keys.as_ref()) {
            return Err(refused(no));
        }
        if let Some(uri) = uris.1 {
            let got = self.published(here, uri, "application/json");
            let got = dialling(async { Ok::<_, Denied>(got.await) }).await?;
            let got = got.as_deref().map_err(String::as_str);
            if let Some(no) = sector_problem(meta, uri, got) {
                return Err(refused(no));
            }
        }
        if let Some(no) = rules.security_problem(meta) {
            return Err(refused(no));
        }
        let ends = made.expires_s as i64;
        let secret = if made.secret {
            let bits = here.number("oauth2.registeredSecretBytes") * 8.0;
            let drawn = sts_crypto::random::random_token(Some(bits as u32));
            let drawn =
                drawn.map_err(|e| failed("registration", &e.to_string()))?;
            Some((drawn, ends))
        } else {
            None
        };
        let now_s = (sts_core::time::now_ms_f64() / 1000.0) as i64;
        let record = client_record(meta, &client_id, now_s, secret);
        let federation = Federation {
            manner: made.manner.name().to_string(),
            expires_s: ends,
            trust_anchor: made.trust_anchor.clone(),
        };
        if !self
            .written(&client_id, &record, &federation, address)
            .await?
        {
            return Err(refused(MetadataRefusal {
                code: codes::STS_OIDFED_0052,
                error: "invalid_client_metadata",
                description: "the registration could not be stored."
                    .to_string(),
            }));
        }
        Ok(record)
    }

    /// The client's entry written and COMMITTED: what reads a client reads
    /// what is committed, and the request that registered this one goes on
    /// to. Written again where another node wrote the entry meanwhile, as
    /// one asked by the same client at the same time does.
    async fn written(
        &self,
        client_id: &str,
        record: &sts_credentials::js::Object,
        federation: &Federation,
        address: &str,
    ) -> Result<bool, Denied> {
        for _ in 0..TRIES {
            let (shared, client_id) =
                (self.shared.clone(), client_id.to_string());
            let (record, federation) = (record.clone(), federation.clone());
            let work = move || {
                let apps = &shared.registers.apps;
                let written = shared.door.act(
                    |_| {
                        apps.register_federated(
                            &client_id,
                            &record,
                            &federation,
                        )
                        .map_err(|e| (Some(e.code), e.message))
                    },
                    || (None, "the registers never held still".to_string()),
                );
                if let Err((code, why)) = &written {
                    let code = code.map(sts_core::log::tag);
                    let code = code.unwrap_or_default();
                    tracing::warn!("{code}oidfed: {why}");
                }
                written.is_ok()
            };
            let done = self.shared.waiting(address.to_string(), work).await;
            if !done.map_err(|why| failed("registration", &why))? {
                return Ok(false);
            }
            match sts_core::unit::step().await {
                Ok(()) => {
                    self.shared.deps.oauth.reload_directory();
                    return Ok(true);
                }
                Err(refusal) => {
                    tracing::info!(
                        "{}oidfed: a registration was not stored: {}",
                        sts_core::log::tag(refusal.code),
                        refusal.why
                    );
                    if refusal.permanent {
                        break;
                    }
                }
            }
        }
        Ok(false)
    }

    /// `expireRegistrations()`, each removed in an act of its own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn expired(self: &Arc<Self>) -> Result<Json, String> {
        let shared = self.shared.clone();
        let ended =
            move || shared.registers.apps.ended_federated_registrations();
        let mut removed = 0;
        for id in self.shared.waiting(String::new(), ended).await? {
            let shared = self.shared.clone();
            let remove = move || {
                shared.door.act(
                    |_| {
                        let apps = &shared.registers.apps;
                        // One registered again meanwhile stays.
                        let all = apps.ended_federated_registrations();
                        if !all.contains(&id) {
                            return Ok(false);
                        }
                        let by = json!({ "actor": "oidfed" });
                        let gone = apps.delete_application(&id, &by);
                        Ok::<_, String>(gone.answer["ok"] == json!(true))
                    },
                    || "the registers never held still".to_string(),
                )
            };
            if self.shared.waiting(String::new(), remove).await?? {
                removed += 1;
            }
        }
        if removed > 0 {
            self.shared.deps.oauth.reload_directory();
        }
        Ok(json!({ "removed": removed }))
    }
}
