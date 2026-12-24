// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM AS A FEDERATION ENTITY (`oidfed/oidfed.ts`): its identifier, its
//! superiors and subordinates, the anchors it trusts, its Entity
//! Configuration and the statements and answers it signs (OpenID Federation
//! 1.1, sections 3 and 8).
//!
//! An [`Entity`] is a realm over a [`Host`], which is everything the family
//! asks of the service: the realm's register, settings and keys, and what
//! may wait. Nothing here writes.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm::DEFAULT_ID;
use sts_credentials::js::{self, Object};
use sts_crypto::error::CryptoResult;
use sts_crypto::jws_alg::asymmetric_algs;

use crate::entity_statement::{sign, typ, Signer};
use crate::federation_keys::Table;
use crate::refused::Denied;
use crate::resolving::Resolution;
use crate::store::{Change, Kind, Snapshot};
use crate::subordinate_events::{
    self as events, realm_key, realm_of_key, Event,
};
use crate::text::{as_object, count, field, strings_of};
use crate::trust_chain::{Fetched, Step, TrustAnchor};

/// The paths of the federation endpoints under a realm's base.
pub mod paths {
    pub const CONFIGURATION: &str = "/.well-known/openid-federation";
    pub const FETCH: &str = "/oidfed/fetch";
    pub const LIST: &str = "/oidfed/list";
    pub const RESOLVE: &str = "/oidfed/resolve";
    pub const TRUST_MARK: &str = "/oidfed/trust-mark";
    pub const TRUST_MARK_STATUS: &str = "/oidfed/trust-mark-status";
    pub const TRUST_MARK_LIST: &str = "/oidfed/trust-mark-list";
    pub const HISTORICAL_KEYS: &str = "/oidfed/historical-keys";
    pub const REGISTER: &str = "/oidfed/register";
    pub const EXTENDED_LIST: &str = "/oidfed/extended-list";
    pub const COLLECTION: &str = "/oidfed/collection";
    pub const SUBORDINATE_EVENTS: &str = "/oidfed/subordinate-events";

    /// Every endpoint beside the configuration, by the name the view has.
    pub const NAMED: [(&str, &str); 11] = [
        ("fetch", FETCH),
        ("list", LIST),
        ("resolve", RESOLVE),
        ("trustMark", TRUST_MARK),
        ("trustMarkStatus", TRUST_MARK_STATUS),
        ("trustMarkList", TRUST_MARK_LIST),
        ("historicalKeys", HISTORICAL_KEYS),
        ("register", REGISTER),
        ("extendedList", EXTENDED_LIST),
        ("collection", COLLECTION),
        ("subordinateEvents", SUBORDINATE_EVENTS),
    ];
}

/// A realm of this service.
#[derive(Clone, Debug, PartialEq)]
pub struct RealmRow {
    pub id: String,
    pub created_ms: f64,
}

/// The keys the trust configuration binds to federation parties
/// (`truststores.boundKeySets('oidfed-anchor', 'oidfed-anchor')`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BoundAnchors {
    /// Whether the feature is one the realm trusts anybody for.
    pub registered: bool,
    pub sets: Vec<(String, Vec<Json>)>,
}

/// The metadata a realm's other protocols publish about it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Documents {
    /// By entity type: `openid_provider` and `oauth_authorization_server`.
    pub oauth: Object,
    pub relying_party: Option<Json>,
    pub verifier: Option<Json>,
}

/// A document at a URL somebody else chose, and what is taken of it.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    pub timeout_ms: u64,
    pub max_bytes: usize,
}

/// Everything the family asks of the service it runs in. A realm is named
/// by its id in each question, so that an answer never depends on which one
/// is ambient.
pub trait Host: Send + Sync {
    /// The realms of this service, the default one among them.
    fn realms(&self) -> Vec<RealmRow>;
    /// A realm's Entity Identifier: its issuer.
    fn entity_id(&self, realm: &str) -> String;
    /// The base URL of a realm, live or deleted.
    fn base_url(&self, realm: &str) -> String;
    fn register(&self, realm: &str) -> Arc<Snapshot>;
    fn setting(&self, realm: &str, key: &str) -> Json;
    /// Whether the realm's base URL is set rather than read off a request.
    fn has_pinned_base(&self, realm: &str) -> bool;
    fn now_ms(&self) -> f64;
    fn bound_anchors(&self, realm: &str) -> BoundAnchors;
    /// The values of the cluster secret a page pointer is made with, the
    /// current one first.
    fn page_secrets(&self) -> Result<Vec<String>, String>;
    /// The realm's current key, minted where there is none yet. `None`
    /// where the realm has none it can sign with.
    fn signer<'a>(&'a self, realm: &'a str) -> Step<'a, Option<Signer>>;
    fn documents<'a>(
        &'a self,
        realm: &'a str,
    ) -> Step<'a, Result<Documents, String>>;
    /// Takes out of the metadata what the realm's signature policy does not
    /// accept.
    fn narrow(&self, realm: &str, metadata: &mut Object);
    fn fetch(
        &self,
        realm: &str,
        url: String,
        accept: &'static str,
        bounds: Bounds,
    ) -> Step<'_, Fetched>;
    /// Runs CPU work off the thread that awaits it.
    fn work(
        &self,
        job: Box<dyn FnOnce() + Send>,
    ) -> Step<'_, Result<(), String>>;
    /// Which state of the realm's register a kept resolution is of.
    fn generation(&self, realm: &str) -> String;
    fn remembered(&self, realm: &str, key: &str) -> Option<Arc<Resolution>>;
    fn remember(
        &self,
        realm: &str,
        key: &str,
        kept: Arc<Resolution>,
        expires_ms: f64,
        generation: &str,
    );
    /// Lets go of what was resolved about one entity, and begins another
    /// generation: what is kept under an earlier one is no answer.
    fn forget(&self, realm: &str, entity_id: &str);
}

/// A statement this entity made.
#[derive(Clone, Debug, PartialEq)]
pub struct Signed {
    pub jwt: String,
    pub claims: Object,
}

/// Why a subordinate is suspended.
#[derive(Clone, Debug, PartialEq)]
pub struct Suspension {
    pub at_ms: f64,
    pub reason: String,
    pub information_uri: String,
}

/// An entity this one vouches for: one it registered, or a realm of this
/// service in the default topology.
#[derive(Clone, Debug, PartialEq)]
pub struct Subordinate {
    pub entity_id: String,
    /// The realm of this service it is.
    pub local_realm: Option<String>,
    /// What was registered; empty for a realm.
    pub record: Object,
    pub created_ms: f64,
    pub updated_ms: f64,
    /// What its history is recorded under.
    pub key: String,
    pub suspended: Option<Suspension>,
}

impl Subordinate {
    fn held(&self, name: &str) -> Option<&Json> {
        self.record.get(name).filter(|one| !one.is_null())
    }
}

/// A subordinate, and what the listings filter it by.
#[derive(Clone, Debug, PartialEq)]
pub struct Fact {
    pub subordinate: Subordinate,
    pub entity_types: Vec<String>,
    pub intermediate: bool,
    /// The claims of the configuration of a realm of this service.
    pub configuration: Option<Object>,
}

/// An anchor the realm trusts.
#[derive(Clone, Debug, PartialEq)]
pub struct Anchor {
    pub trusted: TrustAnchor,
    pub local_realm: Option<String>,
}

/// A Trust Mark's state (8.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkStatus {
    Active,
    Expired,
    Revoked,
}

impl MarkStatus {
    // A hot path, a constant; no span.
    pub fn name(self) -> &'static str {
        match self {
            MarkStatus::Active => "active",
            MarkStatus::Expired => "expired",
            MarkStatus::Revoked => "revoked",
        }
    }
}

/// A realm of this service as a federation entity.
#[derive(Clone)]
pub struct Entity {
    pub(crate) host: Arc<dyn Host>,
    pub(crate) realm: String,
}

impl Entity {
    // A hot path, a constructor; no span.
    pub fn of(host: Arc<dyn Host>, realm: &str) -> Entity {
        Entity {
            host,
            realm: realm.to_string(),
        }
    }

    // A hot path, a field; no span.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    // A hot path, read many times to an answer; no span.
    pub(crate) fn elsewhere(&self, realm: &str) -> Entity {
        Entity::of(self.host.clone(), realm)
    }

    // A hot path, read many times to an answer; no span.
    pub(crate) fn register(&self) -> Arc<Snapshot> {
        self.host.register(&self.realm)
    }

    // A hot path, read many times to an answer; no span.
    pub(crate) fn now_ms(&self) -> f64 {
        self.host.now_ms()
    }

    // A hot path, read many times to an answer; no span.
    pub(crate) fn now_s(&self) -> f64 {
        (self.host.now_ms() / 1000.0).floor()
    }

    /// `Number(config.value(key))`, never under a floor.
    // A hot path, read many times to an answer; no span.
    pub(crate) fn number(&self, key: &str, floor: f64) -> f64 {
        js::number(&self.host.setting(&self.realm, key)).max(floor)
    }

    // A hot path, read many times to an answer; no span.
    pub(crate) fn whole(&self, key: &str, floor: usize) -> usize {
        self.number(key, floor as f64) as usize
    }

    fn texts(&self, key: &str) -> Vec<String> {
        strings_of(Some(&self.host.setting(&self.realm, key)))
            .iter()
            .map(|one| js::trim(one).to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }

    /// The bounds on a fetch of somebody else's document.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn bounds(&self) -> Bounds {
        Bounds {
            timeout_ms: self.number("oidfed.fetchTimeoutMs", 100.0) as u64,
            max_bytes: self.whole("oidfed.fetchMaxBytes", 1024),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn fetch(
        &self,
        url: String,
        accept: &'static str,
    ) -> Fetched {
        let bounds = self.bounds();
        self.host.fetch(&self.realm, url, accept, bounds).await
    }

    /// The realm's Entity Identifier.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn entity_id(&self) -> String {
        self.host.entity_id(&self.realm)
    }

    /// The realm's base URL.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn base_url(&self) -> String {
        self.host.base_url(&self.realm)
    }

    fn is_default(&self) -> bool {
        self.realm == DEFAULT_ID
    }

    /// Whether every realm is a subordinate of the default one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn realms_are_subordinates(&self) -> bool {
        self.host
            .setting(&self.realm, "oidfed.realmsAreSubordinates")
            != Json::Bool(false)
    }

    /// The realm of this service whose Entity Identifier this is.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn local(&self, entity_id: &str) -> Option<Entity> {
        self.host
            .realms()
            .iter()
            .find(|realm| self.host.entity_id(&realm.id) == entity_id)
            .map(|realm| self.elsewhere(&realm.id))
    }

    /// What became of this realm, as the change to the default realm's
    /// register that records it: none for the default realm, nor where the
    /// realms are nobody's subordinates.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn realm_change(
        &self,
        what: events::RealmEvent<'_>,
    ) -> CryptoResult<Option<Change>> {
        let recorded = !self.is_default()
            && self.elsewhere(DEFAULT_ID).realms_are_subordinates();
        if !recorded {
            return Ok(None);
        }
        events::realm_event(&self.realm, what, self.now_ms()).map(Some)
    }

    /// The realm's superiors (`authority_hints`, 3.1.2); none makes it a
    /// Trust Anchor.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn authority_hints(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.realms_are_subordinates() && !self.is_default() {
            out.push(self.host.entity_id(DEFAULT_ID));
        }
        for hint in self.texts("oidfed.authorityHints") {
            if !out.contains(&hint) {
                out.push(hint);
            }
        }
        out
    }

    /// The realm's subordinates, the suspended included.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn subordinates(&self) -> Vec<Subordinate> {
        let register = self.register();
        let mut out: Vec<Subordinate> = register
            .entries(Kind::Subordinate)
            .map(|entry| Subordinate {
                entity_id: entry.entity_id.clone(),
                local_realm: None,
                record: as_object(entry.data.clone()),
                created_ms: entry.created_ms,
                updated_ms: entry.updated_ms,
                key: entry.entity_id.clone(),
                suspended: None,
            })
            .collect();
        if self.realms_are_subordinates() && self.is_default() {
            let named: std::collections::HashSet<String> =
                out.iter().map(|one| one.entity_id.clone()).collect();
            for realm in self.host.realms() {
                let id = self.host.entity_id(&realm.id);
                if realm.id == DEFAULT_ID || named.contains(&id) {
                    continue;
                }
                out.push(Subordinate {
                    entity_id: id,
                    record: Object::new(),
                    created_ms: realm.created_ms,
                    updated_ms: 0.0,
                    key: realm_key(&realm.id),
                    local_realm: Some(realm.id),
                    suspended: None,
                });
            }
        }
        for one in &mut out {
            one.suspended =
                register.get(Kind::Suspension, &one.key).map(|entry| {
                    Suspension {
                        at_ms: count(&entry.data, "at"),
                        reason: field(&entry.data, "reason"),
                        information_uri: field(&entry.data, "informationUri"),
                    }
                });
        }
        out
    }

    /// The subordinates the realm issues statements about.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn active_subordinates(&self) -> Vec<Subordinate> {
        let mut out = self.subordinates();
        out.retain(|one| one.suspended.is_none());
        out
    }

    /// What the listings filter a subordinate by. For a realm of this
    /// service that is what its Entity Configuration says.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn described(&self, subordinate: Subordinate) -> Fact {
        let Some(realm) = &subordinate.local_realm else {
            let types = subordinate.held("entityTypes");
            return Fact {
                entity_types: strings_of(types),
                intermediate: js::truthy_opt(subordinate.held("intermediate")),
                configuration: None,
                subordinate,
            };
        };
        let made = self.elsewhere(realm).configuration().await;
        let claims = made.ok().map(|signed| signed.claims);
        let metadata = claims
            .as_ref()
            .and_then(|claims| claims.get("metadata"))
            .and_then(Json::as_object);
        Fact {
            entity_types: metadata
                .map(|types| types.keys().cloned().collect())
                .unwrap_or_default(),
            intermediate: metadata
                .and_then(|types| types.get("federation_entity"))
                .is_some_and(|fe| {
                    js::truthy_opt(fe.get("federation_fetch_endpoint"))
                }),
            configuration: claims,
            subordinate,
        }
    }

    /// The key table of the realm, as it is stored.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn keys(&self) -> Table {
        Table::of(self.register().key_rows())
    }

    fn jwks(&self) -> Json {
        self.keys().jwks(self.now_ms())
    }

    /// The Trust Anchors the realm trusts: each registered one with its
    /// pinned keys, the parties the trust configuration binds keys to, the
    /// default realm in the default topology, and the realm itself where it
    /// is a Trust Anchor.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn anchors(&self) -> Vec<Anchor> {
        let bound = self.host.bound_anchors(&self.realm);
        let mut out: Vec<Anchor> = Vec::new();
        let mut add = |entity_id: String, jwks: Json, realm: Option<&str>| {
            out.push(Anchor {
                trusted: TrustAnchor { entity_id, jwks },
                local_realm: realm.map(str::to_string),
            });
        };
        if bound.registered {
            for entry in self.register().entries(Kind::Anchor) {
                let jwks = entry.data.get("jwks").cloned();
                add(entry.entity_id.clone(), jwks.unwrap_or_default(), None);
            }
        }
        for (party, keys) in bound.sets {
            match out.iter_mut().find(|one| one.trusted.entity_id == party) {
                Some(held) => {
                    let mut jwks = as_object(held.trusted.jwks.take());
                    let mut all: Vec<Json> = jwks
                        .get("keys")
                        .and_then(Json::as_array)
                        .cloned()
                        .unwrap_or_default();
                    all.extend(keys);
                    jwks.insert("keys".to_string(), Json::Array(all));
                    held.trusted.jwks = Json::Object(jwks);
                }
                None => out.push(Anchor {
                    trusted: TrustAnchor {
                        entity_id: party,
                        jwks: json!({ "keys": keys }),
                    },
                    local_realm: None,
                }),
            }
        }
        if !bound.registered {
            return out;
        }
        let mut own = Vec::new();
        if self.realms_are_subordinates() && !self.is_default() {
            own.push(self.elsewhere(DEFAULT_ID));
        }
        if self.authority_hints().is_empty() {
            own.push(self.clone());
        }
        for entity in own {
            let id = entity.entity_id();
            if !out.iter().any(|one| one.trusted.entity_id == id) {
                out.push(Anchor {
                    trusted: TrustAnchor {
                        entity_id: id,
                        jwks: entity.jwks(),
                    },
                    local_realm: Some(entity.realm),
                });
            }
        }
        out
    }

    /// [`Entity::anchors`], to hold a chain to: one that is a realm of this
    /// service has its first key made before its keys are read. The walk to
    /// it makes that key too, and would then be held to a set without it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) async fn anchors_with_keys(&self) -> Vec<Anchor> {
        let anchors = self.anchors();
        let has_none = |one: &&Anchor| {
            let keys = one.trusted.jwks["keys"].as_array();
            keys.is_none_or(Vec::is_empty)
        };
        let bare = anchors.iter().filter(has_none);
        let bare: Vec<String> =
            bare.filter_map(|one| one.local_realm.clone()).collect();
        if bare.is_empty() {
            return anchors;
        }
        for realm in &bare {
            if let Err(no) = self.elsewhere(realm).signer().await {
                // It is trusted with no key, so nothing resolves to it.
                tracing::debug!("oidfed: {realm} anchors nothing: {}", no.why);
            }
        }
        self.anchors()
    }

    /// `trust anchor`, `intermediate` or `leaf`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn role(&self) -> &'static str {
        if self.authority_hints().is_empty() {
            "trust anchor"
        } else if self.subordinates().is_empty() {
            "leaf"
        } else {
            "intermediate"
        }
    }

    /// The Trust Mark types the realm issues.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn mark_types(&self) -> Vec<Json> {
        self.register()
            .entries(Kind::MarkType)
            .map(|entry| entry.data.clone())
            .collect()
    }

    /// The client registration types the realm's OP accepts through the
    /// federation: `automatic`, `explicit`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn registration_types(&self) -> Vec<String> {
        let mut out = self.texts("oidfed.clientRegistrationTypes");
        out.retain(|one| one == "automatic" || one == "explicit");
        out
    }

    fn federation_entity(&self) -> Object {
        let base = self.base_url();
        let mut out = Object::new();
        let mut endpoint = |name: &str, path: &str| {
            out.insert(name.to_string(), json!(format!("{base}{path}")));
        };
        let register = self.register();
        let superior = !self.subordinates().is_empty();
        endpoint("federation_resolve_endpoint", paths::RESOLVE);
        endpoint(
            "federation_historical_keys_endpoint",
            paths::HISTORICAL_KEYS,
        );
        if superior {
            endpoint("federation_fetch_endpoint", paths::FETCH);
            endpoint("federation_list_endpoint", paths::LIST);
            endpoint("federation_extended_list_endpoint", paths::EXTENDED_LIST);
            endpoint("federation_collection_endpoint", paths::COLLECTION);
        }
        if superior || register.entries(Kind::Events).next().is_some() {
            endpoint(
                "federation_subordinate_events_endpoint",
                paths::SUBORDINATE_EVENTS,
            );
        }
        if register.entries(Kind::MarkType).next().is_some() {
            endpoint(
                "federation_trust_mark_status_endpoint",
                paths::TRUST_MARK_STATUS,
            );
            endpoint(
                "federation_trust_mark_list_endpoint",
                paths::TRUST_MARK_LIST,
            );
            endpoint("federation_trust_mark_endpoint", paths::TRUST_MARK);
        }
        for (name, key) in [
            ("organization_name", "oidfed.organizationName"),
            ("logo_uri", "oidfed.logoUri"),
            ("policy_uri", "oidfed.policyUri"),
            ("organization_uri", "oidfed.organizationUri"),
        ] {
            let text =
                js::string_or_empty(Some(&self.host.setting(&self.realm, key)));
            let text = js::trim(&text);
            if !text.is_empty() {
                out.insert(name.to_string(), json!(text));
            }
        }
        let contacts = self.texts("oidfed.contacts");
        if !contacts.is_empty() {
            out.insert("contacts".to_string(), json!(contacts));
        }
        out
    }

    fn provider_metadata(&self, provider: &mut Object) {
        let types = self.registration_types();
        let has = |name: &str| types.iter().any(|one| one == name);
        if has("explicit") {
            provider.insert(
                "federation_registration_endpoint".to_string(),
                json!(format!("{}{}", self.base_url(), paths::REGISTER)),
            );
        }
        if has("automatic") {
            provider.insert(
                "request_authentication_methods_supported".to_string(),
                json!({
                    "authorization_endpoint": ["request_object"],
                    "pushed_authorization_request_endpoint":
                        ["request_object", "private_key_jwt"],
                }),
            );
            provider.insert(
                "request_authentication_signing_alg_values_supported"
                    .to_string(),
                json!(asymmetric_algs()),
            );
        }
        provider.insert(
            "client_registration_types_supported".to_string(),
            json!(types),
        );
    }

    async fn metadata(&self) -> Result<Object, Denied> {
        let documents =
            self.host.documents(&self.realm).await.map_err(|why| {
                Denied::new(
                    codes::STS_OIDFED_0050,
                    format!("the realm's metadata could not be read: {why}"),
                    "server_error",
                    500,
                )
            })?;
        let mut protocols = Object::new();
        let mut add = |name: &str, document: Json| {
            let mut document = as_object(document);
            document.retain(|_, value| !value.is_null());
            protocols.insert(name.to_string(), Json::Object(document));
        };
        for (name, document) in documents.oauth {
            add(&name, document);
        }
        if let Some(document) = documents.relying_party {
            add("openid_relying_party", document);
        }
        if let Some(document) = documents.verifier {
            add("openid_credential_verifier", document);
        }
        if let Some(Json::Object(op)) = protocols.get_mut("openid_provider") {
            self.provider_metadata(op);
        }
        self.host.narrow(&self.realm, &mut protocols);
        let mut out = Object::new();
        out.insert(
            "federation_entity".to_string(),
            Json::Object(self.federation_entity()),
        );
        out.extend(protocols);
        Ok(out)
    }

    /// The Trust Marks issued to the realm that have not expired, with the
    /// name of the entry each is held in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn held_marks(&self) -> Vec<(String, Json)> {
        let now = self.now_s();
        self.register()
            .entries(Kind::HeldMark)
            .filter(|entry| !is_over(&entry.data, now))
            .map(|entry| (entry.cn.clone(), entry.data.clone()))
            .collect()
    }

    /// The Trust Marks the realm issued, with the name of each entry.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn issued_marks(&self) -> Vec<(String, Json)> {
        self.register()
            .entries(Kind::IssuedMark)
            .map(|entry| (entry.cn.clone(), entry.data.clone()))
            .collect()
    }

    /// A Trust Anchor's `trust_mark_issuers` and `trust_mark_owners`
    /// (3.1.2).
    fn mark_policy_claims(&self, id: &str) -> (Object, Object) {
        let (mut issuers, mut owners) = (Object::new(), Object::new());
        for entry in self.register().entries(Kind::MarkPolicy) {
            let policy = &entry.data;
            let kind = field(policy, "type");
            issuers.insert(
                kind.clone(),
                policy
                    .get("issuers")
                    .filter(|list| list.is_array())
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
            let owner = policy.get("owner").unwrap_or(&Json::Null);
            if js::truthy_opt(owner.get("sub"))
                && js::truthy_opt(owner.get("jwks"))
            {
                owners.insert(
                    kind,
                    json!({ "sub": owner["sub"], "jwks": owner["jwks"] }),
                );
            }
        }
        for one in self.mark_types() {
            issuers
                .entry(field(&one, "type"))
                .or_insert_with(|| json!([id]));
        }
        (issuers, owners)
    }

    /// `federationKeys.signer()`, or the refusal every signed answer makes
    /// without one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn signer(&self) -> Result<Signer, Denied> {
        self.host.signer(&self.realm).await.ok_or_else(|| {
            Denied::new(
                codes::STS_OIDFED_0043,
                "this realm holds no Federation Entity Key it can sign with \
                 yet.",
                "temporarily_unavailable",
                503,
            )
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn signed(
        &self,
        claims: Object,
        typ: &str,
        signer: &Signer,
    ) -> Result<Signed, Denied> {
        match sign(&claims, typ, signer).await {
            Ok(jwt) => Ok(Signed { jwt, claims }),
            Err(e) => Err(Denied::new(
                codes::STS_OIDFED_0050,
                format!("the answer could not be signed: {e}"),
                "server_error",
                500,
            )),
        }
    }

    fn lifetime_s(&self) -> f64 {
        self.number("oidfed.statementLifetimeS", 60.0)
    }

    /// The realm's Entity Configuration.
    #[tracing::instrument(level = "debug", skip(self), fields(r = self.realm))]
    pub async fn configuration(&self) -> Result<Signed, Denied> {
        let signer = self.signer().await?;
        let metadata = self.metadata().await?;
        let (id, now) = (self.entity_id(), self.now_s());
        let mut claims = as_object(json!({
            "iss": id, "sub": id, "iat": js::num(now),
            "exp": js::num(now + self.lifetime_s()), "jwks": self.jwks(),
            "metadata": metadata,
        }));
        let hints = self.authority_hints();
        if hints.is_empty() {
            let (issuers, owners) = self.mark_policy_claims(&id);
            for (name, claim) in [
                ("trust_mark_issuers", issuers),
                ("trust_mark_owners", owners),
            ] {
                if !claim.is_empty() {
                    claims.insert(name.to_string(), Json::Object(claim));
                }
            }
        } else {
            claims.insert("authority_hints".to_string(), json!(hints));
        }
        let marks: Vec<Json> = self
            .held_marks()
            .iter()
            .filter(|(_, mark)| mark["sub"] == json!(id))
            .map(|(_, mark)| {
                json!({ "trust_mark_type": mark["type"],
                        "trust_mark": mark["jwt"] })
            })
            .collect();
        if !marks.is_empty() {
            claims.insert("trust_marks".to_string(), Json::Array(marks));
        }
        self.signed(claims, typ::ENTITY_STATEMENT, &signer).await
    }

    /// The claims of the Subordinate Statement about an entity (3.1.3,
    /// 8.1.2).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn subordinate_claims(&self, sub: &str) -> Result<Object, Denied> {
        let id = self.entity_id();
        let bad = |why: &str| {
            Denied::new(codes::STS_OIDFED_0032, why, "invalid_request", 400)
        };
        if sub.is_empty() {
            return Err(bad("the sub parameter is required (8.1.1)."));
        }
        if sub == id {
            return Err(bad(
                "sub names this entity itself, which is no subordinate of \
                 its own (8.1.2).",
            ));
        }
        let held = self.subordinates();
        let Some(held) = held.iter().find(|one| one.entity_id == sub) else {
            return Err(Denied::new(
                codes::STS_OIDFED_0033,
                format!("{sub} is not a subordinate of this entity."),
                "not_found",
                404,
            ));
        };
        if held.suspended.is_some() {
            return Err(Denied::new(
                codes::STS_OIDFED_0057,
                format!(
                    "{sub} is suspended by this entity, which issues no \
                     statement about it until it is reinstated."
                ),
                "not_found",
                404,
            ));
        }
        let jwks = match &held.local_realm {
            Some(realm) => self.elsewhere(realm).jwks(),
            None => held
                .held("jwks")
                .cloned()
                .unwrap_or_else(|| json!({ "keys": [] })),
        };
        let now = self.now_s();
        let mut claims = as_object(json!({
            "iss": id, "sub": sub, "iat": js::num(now),
            "exp": js::num(now + self.lifetime_s()), "jwks": jwks,
            "source_endpoint": format!("{}{}", self.base_url(), paths::FETCH),
        }));
        for (name, member) in [
            ("metadata", "metadata"),
            ("metadata_policy", "metadataPolicy"),
            ("metadata_policy_crit", "metadataPolicyCrit"),
            ("constraints", "constraints"),
        ] {
            let said = held.held(member).filter(|one| match one {
                Json::Object(map) => !map.is_empty(),
                Json::Array(list) => !list.is_empty(),
                _ => true,
            });
            if let Some(said) = said {
                claims.insert(name.to_string(), said.clone());
            }
        }
        Ok(claims)
    }

    /// The Subordinate Statement about an entity.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn subordinate_statement(
        &self,
        sub: &str,
    ) -> Result<Signed, Denied> {
        // Refused before the realm is asked for a key.
        self.subordinate_claims(sub)?;
        let signer = self.signer().await?;
        let claims = self.subordinate_claims(sub)?;
        self.signed(claims, typ::ENTITY_STATEMENT, &signer).await
    }

    /// The state of a Trust Mark the realm issued; `None` where it did not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mark_status(&self, jwt: &str) -> Option<MarkStatus> {
        let register = self.register();
        let mark = &register.get(Kind::IssuedMark, jwt)?.data;
        if mark["jwt"] != json!(jwt) {
            return None;
        }
        Some(status_of(mark, self.now_s()))
    }

    /// The marks of a type — any where it is empty — that the realm issued,
    /// to one subject or to all, and that still hold.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn valid_issued(&self, kind: &str, sub: Option<&str>) -> Vec<Json> {
        let now = self.now_s();
        self.register()
            .entries(Kind::IssuedMark)
            .map(|entry| &entry.data)
            .filter(|mark| {
                (kind.is_empty() || mark["type"] == json!(kind))
                    && sub.is_none_or(|sub| mark["sub"] == json!(sub))
                    && status_of(mark, now) == MarkStatus::Active
            })
            .cloned()
            .collect()
    }

    /// The signed status of a Trust Mark (8.4.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn mark_status_response(
        &self,
        jwt: &str,
    ) -> Result<Signed, Denied> {
        if jwt.is_empty() {
            return Err(Denied::new(
                codes::STS_OIDFED_0037,
                "the trust_mark parameter is required (8.4.1).",
                "invalid_request",
                400,
            ));
        }
        let Some(status) = self.mark_status(jwt) else {
            return Err(Denied::new(
                codes::STS_OIDFED_0039,
                "this entity did not issue that Trust Mark (8.4.2).",
                "not_found",
                404,
            ));
        };
        let signer = self.signer().await?;
        let claims = as_object(json!({
            "iss": self.entity_id(), "iat": js::num(self.now_s()),
            "trust_mark": jwt, "status": status.name(),
        }));
        self.signed(claims, typ::TRUST_MARK_STATUS, &signer).await
    }

    /// The newest valid Trust Mark of a type a subject holds (8.6).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trust_mark(&self, kind: &str, sub: &str) -> Result<String, Denied> {
        if kind.is_empty() || sub.is_empty() {
            return Err(Denied::new(
                codes::STS_OIDFED_0037,
                "trust_mark_type and sub are required (8.6.1).",
                "invalid_request",
                400,
            ));
        }
        let mut held = self.valid_issued(kind, Some(sub));
        held.sort_by(|a, b| count(b, "iat").total_cmp(&count(a, "iat")));
        held.first().map(|mark| field(mark, "jwt")).ok_or_else(|| {
            Denied::new(
                codes::STS_OIDFED_0038,
                format!(
                    "{sub} holds no valid Trust Mark of that type from \
                         this entity (8.6.2)."
                ),
                "not_found",
                404,
            )
        })
    }

    /// Who holds a valid Trust Mark of a type (8.5).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trust_mark_list(
        &self,
        kind: &str,
        sub: Option<&str>,
    ) -> Result<Json, Denied> {
        if kind.is_empty() {
            return Err(Denied::new(
                codes::STS_OIDFED_0037,
                "trust_mark_type is required (8.5.1).",
                "invalid_request",
                400,
            ));
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for mark in self.valid_issued(kind, sub) {
            if seen.insert(field(&mark, "sub")) {
                out.push(mark["sub"].clone());
            }
        }
        Ok(Json::Array(out))
    }

    /// The signed historical keys (8.7.2).
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn historical_keys(&self) -> Result<Signed, Denied> {
        let signer = self.signer().await?;
        let claims = as_object(json!({
            "iss": self.entity_id(), "iat": js::num(self.now_s()),
            "keys": self.keys().historical(),
        }));
        self.signed(claims, typ::JWK_SET, &signer).await
    }

    /// What a subordinate's history is recorded under: a present one's key,
    /// or a former one's. `None` where the realm never had it.
    fn event_key_of(&self, held: &[Subordinate], sub: &str) -> Option<String> {
        if let Some(one) = held.iter().find(|one| one.entity_id == sub) {
            return Some(one.key.clone());
        }
        let register = self.register();
        if !register.event_values(sub).is_empty() {
            return Some(sub.to_string());
        }
        let live = self.host.realms();
        let former = register
            .entries(Kind::Events)
            .map(|entry| field(&entry.data, "key"))
            .find(|key| {
                realm_of_key(key).is_some_and(|realm| {
                    if live.iter().any(|one| one.id == realm) {
                        self.host.entity_id(realm) == sub
                    } else {
                        self.host.base_url(realm) == sub
                    }
                })
            });
        former
    }

    /// A subordinate's history as the events endpoint serves it, led by a
    /// `registration` where none was recorded.
    #[tracing::instrument(level = "debug", skip(self, created_ms))]
    pub fn events_of(&self, key: &str, created_ms: f64) -> Vec<Json> {
        let mut history = events::history(&self.register(), key);
        let registration = Event::Registration.name();
        let registered = history
            .iter()
            .any(|event| field(event, "event") == registration);
        if !registered && created_ms > 0.0 {
            let iat = js::num((created_ms / 1000.0).floor());
            history.insert(0, json!({ "iat": iat, "event": registration }));
        }
        history
            .iter()
            .map(|event| {
                let mut one = Object::new();
                one.insert("iat".to_string(), js::num(count(event, "iat")));
                one.insert("event".to_string(), json!(field(event, "event")));
                for name in ["event_description", "information_uri"] {
                    let text = field(event, name);
                    if !text.is_empty() {
                        one.insert(name.to_string(), json!(text));
                    }
                }
                Json::Object(one)
            })
            .collect()
    }

    /// The signed history of a subordinate (Subordinate Events, draft 01).
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn events_response(&self, sub: &str) -> Result<Signed, Denied> {
        if sub.is_empty() {
            return Err(Denied::new(
                codes::STS_OIDFED_0063,
                "the sub parameter is required.",
                "invalid_request",
                400,
            ));
        }
        let held = self.subordinates();
        let Some(key) = self.event_key_of(&held, sub) else {
            return Err(Denied::new(
                codes::STS_OIDFED_0064,
                format!(
                    "{sub} is not, and never was, a subordinate of this \
                     entity."
                ),
                "not_found",
                404,
            ));
        };
        let signer = self.signer().await?;
        let created = held
            .iter()
            .find(|one| one.key == key)
            .map_or(0.0, |one| one.created_ms);
        let now = self.now_s();
        let claims = as_object(json!({
            "iss": self.entity_id(), "sub": sub, "iat": js::num(now),
            "exp": js::num(now + self.lifetime_s()),
            "federation_registration_events": self.events_of(&key, created),
        }));
        self.signed(claims, typ::ENTITY_EVENTS_STATEMENT, &signer)
            .await
    }

    /// When a subordinate was registered and when its statement last
    /// changed, in seconds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn audit_times(&self, one: &Subordinate) -> (f64, f64) {
        let (mut registered, mut updated) = (0.0_f64, 0.0_f64);
        for event in self.events_of(&one.key, one.created_ms) {
            let (name, iat) = (field(&event, "event"), count(&event, "iat"));
            if name == Event::Registration.name() {
                registered = registered.max(iat);
            }
            if Event::changes_statement(&name) {
                updated = updated.max(iat);
            }
        }
        if registered == 0.0 {
            registered = (one.created_ms / 1000.0).floor();
        }
        let written = (one.updated_ms / 1000.0).floor();
        (registered, updated.max(registered).max(written))
    }
}

/// Whether a mark's own end has passed.
fn is_over(mark: &Json, now_s: f64) -> bool {
    let exp = count(mark, "exp");
    exp > 0.0 && exp <= now_s
}

fn status_of(mark: &Json, now_s: f64) -> MarkStatus {
    if js::truthy_opt(mark.get("revokedAt")) {
        MarkStatus::Revoked
    } else if is_over(mark, now_s) {
        MarkStatus::Expired
    } else {
        MarkStatus::Active
    }
}
