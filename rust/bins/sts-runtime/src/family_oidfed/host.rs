// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What `sts-oidfed` asks of this service ([`Host`]), for one operation:
//! the registers of the realms as they were first read, the settings, the
//! keys, the documents the other protocols publish, and the way out.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hyper::Method;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, Realm};
use sts_core::settings::SettingValue;
use sts_credentials::js::Object;
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::signature_policy;
use sts_crypto::signer::SoftwareKey;
use sts_oauth::authorization_servers::DEFAULT_ID;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::metadata::{as_metadata, oidc_metadata, MetadataInputs};
use sts_oid4vc::ports::JosePolicy as _;
use sts_oidfed::entity::{BoundAnchors, Bounds, Documents, Host, RealmRow};
use sts_oidfed::entity_statement::Signer;
use sts_oidfed::federation_keys::{self as keys, Table};
use sts_oidfed::resolving::Resolution;
use sts_oidfed::store::Snapshot;
use sts_oidfed::trust_chain::{Fetched, Step};
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;

use super::Oidfed;
use crate::family_oid4vc::RealmJose;
use crate::outbound::{Ask, Effect, How};

/// The use case and the party kind an anchor's keys are bound with.
const ANCHORS: &str = "oidfed-anchor";
/// The lists that say what this service signs with, which the realm's
/// accept lists do not narrow.
const SIGNS_WITH: [&str; 4] = [
    "id_token_signing_alg_values_supported",
    "userinfo_signing_alg_values_supported",
    "introspection_signing_alg_values_supported",
    "authorization_signing_alg_values_supported",
];

/// The service, as one operation finds it.
pub struct Here {
    pub family: Arc<Oidfed>,
    /// The base URL the request came to, with no realm's segment.
    root: String,
    // realm: for the one operation this was made for.
    read: Mutex<HashMap<String, Arc<Snapshot>>>,
}

fn json_of(value: SettingValue) -> Json {
    match value {
        SettingValue::Text(text) => json!(text),
        SettingValue::Int(n) => json!(n),
        SettingValue::Bool(on) => json!(on),
        SettingValue::List(list) => json!(list),
    }
}

/// `/(?:^|_)alg_values(?:_supported)?$/`.
fn lists_algorithms(name: &str) -> bool {
    let name = name.strip_suffix("_supported").unwrap_or(name);
    name == "alg_values" || name.ends_with("_alg_values")
}

fn is_post_quantum(alg: &Json) -> bool {
    let row = alg.as_str().and_then(|alg| Registry::get().by_id(alg));
    row.is_some_and(|row| row.is_post_quantum())
}

fn is_accepted(alg: &Json) -> bool {
    let policy = signature_policy::installed();
    let refused = match alg {
        Json::Number(id) => policy.accept_cause(Surface::Cose, &id.to_string()),
        Json::String(alg) if alg != "none" => {
            policy.accept_cause(Surface::Jose, alg)
        }
        _ => None,
    };
    refused.is_none()
}

/// `withoutPqSigningAlgs()`: a list that has none left is left out.
fn without_post_quantum(node: &mut Json) {
    match node {
        Json::Array(all) => all.iter_mut().for_each(without_post_quantum),
        Json::Object(held) => held.retain(|name, value| match value {
            Json::Array(algs) if lists_algorithms(name) => {
                let any = !algs.is_empty();
                algs.retain(|alg| !is_post_quantum(alg));
                !any || !algs.is_empty()
            }
            other => {
                without_post_quantum(other);
                true
            }
        }),
        _ => {}
    }
}

/// `narrowAcceptedLists()`.
fn only_accepted(node: &mut Json) {
    match node {
        Json::Array(all) => all.iter_mut().for_each(only_accepted),
        Json::Object(held) => {
            for (name, value) in held.iter_mut() {
                match value {
                    Json::Array(algs)
                        if lists_algorithms(name)
                            && !name.contains("encryption")
                            && !SIGNS_WITH.contains(&name.as_str()) =>
                    {
                        algs.retain(is_accepted);
                    }
                    other => only_accepted(other),
                }
            }
        }
        _ => {}
    }
}

impl Here {
    #[tracing::instrument(level = "debug", skip(family))]
    pub fn new(family: Arc<Oidfed>, root: String) -> Arc<Here> {
        Arc::new(Here {
            family,
            root,
            read: Mutex::default(),
        })
    }

    /// Work in a realm: the ambient one where it is that already, and the
    /// default realm's settings for one that is gone.
    // A hot path, asked for every setting; no span.
    fn within<T>(&self, id: &str, work: impl FnOnce() -> T) -> T {
        if realm::current_id() == id {
            return work();
        }
        let registry = &self.family.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(|| registry.default_realm());
        realm::run_sync(one, work)
    }

    /// The registers are read again when next asked for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn read_again(&self) {
        self.read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// `usableSigningAlg(oidfed.signingAlg)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signing_alg(&self, id: &str) -> String {
        self.within(id, || self.family.signing_alg())
    }

    fn oauth_documents(&self, id: &str) -> Object {
        let deps = &self.family.shared.deps;
        let base = self.base_url(id);
        let inputs = MetadataInputs {
            settings: &deps.settings,
            mode: &deps.mode,
            base: &base,
            ui_locales: deps
                .oauth
                .catalogs
                .offered()
                .iter()
                .filter_map(|one| one["tag"].as_str().map(str::to_string))
                .collect(),
            grant_types: deps.oauth.tokens.grant_types_supported(),
            details_types: deps.oauth.tokens.rich().types_supported(),
            mtls_available: deps.settings.value_of("global.https").as_bool(),
            realm_base: &base,
        };
        // The realm is an entity by its own server, never by a named one.
        let published = |document| {
            deps.oauth
                .servers
                .capabilities_of(DEFAULT_ID, document, "oauth")
        };
        let languages = deps.oauth.claim_languages(id);
        let provider = published(oidc_metadata(&inputs, None, &languages));
        let server = published(as_metadata(&inputs));
        let mut out = Object::new();
        out.insert("openid_provider".to_string(), provider);
        out.insert("oauth_authorization_server".to_string(), server);
        out
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn fetched(
        &self,
        id: &str,
        url: &str,
        accept: &'static str,
        bounds: Bounds,
    ) -> Fetched {
        let none = |why: String| Fetched {
            ok: false,
            status: 0,
            body: String::new(),
            content_type: String::new(),
            why,
        };
        let asked = Ask {
            family: &FEDERATION,
            effect: Effect::Asks,
            url,
            method: Method::GET,
            headers: vec![("accept", accept.to_string())],
            body: Vec::new(),
            agent: "federation",
            timeout: Duration::from_millis(bounds.timeout_ms),
            cap: bounds.max_bytes,
            ca: Vec::new(),
            identity: None,
            exemption: Exemption::default(),
            signed_artifact: false,
        };
        let door = self.family.shared.deps.trust.outbound.clone();
        let registry = &self.family.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(realm::current);
        // Boxed: what a dial awaits is large.
        let sent = Box::pin(realm::run(one, door.send(asked))).await;
        match sent {
            Ok(got) => {
                let ok = (200..300).contains(&got.status);
                Fetched {
                    ok,
                    status: got.status,
                    content_type: got.header("content-type").to_string(),
                    why: match got.status {
                        _ if ok => String::new(),
                        300..=399 => format!(
                            "it answered {} redirecting to \"{}\", and a \
                             redirect is not followed",
                            got.status,
                            match got.header("location") {
                                "" => "(no Location)",
                                to => to,
                            }
                        ),
                        status => format!("it answered {status}"),
                    },
                    body: String::from_utf8_lossy(&got.body).into_owned(),
                }
            }
            Err(e) if e.how == How::Off => none(
                "federation.outbound is off, so this service makes no \
                 outbound request at all"
                    .to_string(),
            ),
            Err(e) if e.how == How::Url => {
                none(format!("the URL cannot be dialled: {}", e.why))
            }
            Err(e) => none(e.why),
        }
    }

    async fn signs(&self, id: &str) -> Option<Signer> {
        let register = self.register(id);
        let mut table = Table::of(register.key_rows());
        if table.current().is_none() {
            table = self.family.keys.first(&self.family, id).await?;
            self.read_again();
        }
        self.family
            .keys
            .signer(&self.family, table.current()?)
            .await
    }
}

impl Host for Here {
    fn realms(&self) -> Vec<RealmRow> {
        let all = self.family.shared.deps.registry.list();
        all.iter()
            .map(|one| RealmRow {
                id: one.id.clone(),
                created_ms: one.created_at.unwrap_or(0) as f64,
            })
            .collect()
    }

    fn entity_id(&self, id: &str) -> String {
        let base = self.base_url(id);
        let settings = self.family.shared.deps.settings.clone();
        self.within(id, || JwtAccessTokens::new(settings).issuer_for(&base))
    }

    fn base_url(&self, id: &str) -> String {
        let registry = &self.family.shared.deps.registry;
        let one = registry.get(id).unwrap_or_else(|| {
            Arc::new(Realm {
                id: id.to_string(),
                builtin: false,
                ..Realm::default_realm()
            })
        });
        format!("{}{}", self.root, registry.prefix_of(&one))
    }

    fn register(&self, id: &str) -> Arc<Snapshot> {
        let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        read.entry(id.to_string())
            .or_insert_with(|| Arc::new(self.family.register.read(id)))
            .clone()
    }

    fn setting(&self, id: &str, key: &str) -> Json {
        let settings = &self.family.shared.deps.settings;
        json_of(self.within(id, || settings.value_of(key)))
    }

    fn has_pinned_base(&self, id: &str) -> bool {
        let pinned = self.setting(id, "global.publicBaseUrl");
        pinned.as_str().is_some_and(|url| !url.trim().is_empty())
    }

    fn now_ms(&self) -> f64 {
        sts_core::time::now_ms_f64().floor()
    }

    fn bound_anchors(&self, id: &str) -> BoundAnchors {
        let stores = &self.family.shared.deps.trust.truststores;
        let bound = stores.bound_key_sets(ANCHORS, ANCHORS, Some(id));
        match bound {
            Ok(found) => BoundAnchors {
                registered: found.registered,
                sets: found
                    .sets
                    .into_iter()
                    .filter_map(|set| Some((set.party?, set.keys?)))
                    .collect(),
            },
            Err(e) => {
                tracing::error!(
                    "{}oidfed: the Trust Anchors of the \"{id}\" realm could \
                     not be read, so it trusts none: {e}",
                    tag(codes::STS_OIDFED_0050)
                );
                BoundAnchors::default()
            }
        }
    }

    fn page_secrets(&self) -> Result<Vec<String>, String> {
        let secrets = self.family.shared.deps.persistence.cluster_secrets();
        Ok(vec![secrets.text("oidfed-page")?])
    }

    fn signer<'a>(&'a self, id: &'a str) -> Step<'a, Option<Signer>> {
        Box::pin(self.signs(id))
    }

    fn documents<'a>(
        &'a self,
        id: &'a str,
    ) -> Step<'a, Result<Documents, String>> {
        Box::pin(async move {
            let shared = &self.family.shared;
            let one = shared.deps.registry.get(id);
            let one = one.ok_or_else(|| format!("no realm \"{id}\""))?;
            let work = async {
                shared.deps.oauth.ensure_keys().await;
                Documents {
                    oauth: self.oauth_documents(id),
                    relying_party: self
                        .family
                        .relying_party(&self.base_url(id)),
                    verifier: shared
                        .verifier
                        .get()
                        .and_then(|made| made(&self.base_url(id))),
                }
            };
            Ok(Box::pin(realm::run(one, work)).await)
        })
    }

    fn narrow(&self, id: &str, metadata: &mut Object) {
        let deps = &self.family.shared.deps;
        self.within(id, || {
            let mut whole = Json::Object(std::mem::take(metadata));
            if !RealmJose(deps.settings.clone()).post_quantum_on() {
                without_post_quantum(&mut whole);
            }
            let listed = |key: &str| {
                !matches!(json_of(deps.settings.value_of(key)),
                    Json::Array(list) if list.is_empty())
            };
            if listed("keys.acceptedSigningAlgorithms")
                || listed("cose.acceptedAlgorithms")
                || deps.mode.omits_unapproved_signing_curves()
            {
                only_accepted(&mut whole);
            }
            if let Json::Object(narrowed) = whole {
                *metadata = narrowed;
            }
        });
    }

    fn fetch(
        &self,
        id: &str,
        url: String,
        accept: &'static str,
        bounds: Bounds,
    ) -> Step<'_, Fetched> {
        let id = id.to_string();
        Box::pin(async move { self.fetched(&id, &url, accept, bounds).await })
    }

    fn work(
        &self,
        job: Box<dyn FnOnce() + Send>,
    ) -> Step<'_, Result<(), String>> {
        let done = self.family.shared.deps.threads.crypto.run(job);
        Box::pin(async move { done.await.map_err(|e| e.to_string()) })
    }

    fn generation(&self, id: &str) -> String {
        self.family.generation(id)
    }

    fn remembered(&self, id: &str, key: &str) -> Option<Arc<Resolution>> {
        let of = self.family.generation(id);
        let kept = &self.family.caches.resolutions;
        kept.get(id, key, &of, self.now_ms())
    }

    fn remember(
        &self,
        id: &str,
        key: &str,
        kept: Arc<Resolution>,
        expires_ms: f64,
        generation: &str,
    ) {
        let resolutions = &self.family.caches.resolutions;
        resolutions.keep(id, key, kept, expires_ms, generation);
    }

    fn forget(&self, id: &str, entity_id: &str) {
        self.family.forget(id, Some(entity_id));
    }
}

/// The signer of a key, its operations on the crypto threads.
// A hot path, a constructor; no span.
pub fn signer_of(
    key: sts_crypto::keys::JwsKey,
    row: &Json,
    threads: &crate::threads::Threads,
) -> Signer {
    let text = |name: &str| row[name].as_str().unwrap_or("").to_string();
    Signer {
        key: Arc::new(SoftwareKey::new(key, threads.crypto.clone())),
        alg: text("alg"),
        kid: text("kid"),
    }
}

/// The algorithm a new key of the ambient realm is made for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_algorithm(family: &Oidfed) -> String {
    keys::algorithm(&family.signing_alg()).to_string()
}
