// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OPENID FEDERATION 1.1 IN THE RUNTIME (`oidfed/`): the Entity
//! Configuration, the federation endpoints, the clients that register
//! through a Trust Chain, the console's acts and the jobs, over `sts-oidfed`.
//!
//! Every request reads its realm's register once ([`host::Here`]) and
//! answers from what it read. What dials another entity does it outside the
//! unit of work and outside every lock, and decides afterwards.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use axum::extract::Request;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::cells::Reason;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmEvent as Changed;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_crypto::random::{or_stop, random_token};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oauth::js::form_decode;
use sts_oid4vc::ports::JosePolicy as _;
use sts_oidfed::entity::{paths, Entity, Host as _, Signed};
use sts_oidfed::entity_collection::Collected;
use sts_oidfed::extended_listing::Params;
use sts_oidfed::refused::Denied;
use sts_oidfed::subordinate_events::RealmEvent;

use crate::family::{Family, Shared};
use crate::family_oid4vc::{answer, refused, RealmJose};

mod admin;
mod caches;
mod clients;
#[cfg(test)]
mod fed_tests;
mod host;
mod jobs;
mod keys;
mod register;
mod relying;

pub(crate) use clients::FederatedClients;
use host::Here;

const JSON: &str = "application/json";
const NO_STORE: (&str, &str) = ("cache-control", "no-store");
const GENERATION: &str = "current";
/// What a resolution may take in all, however many entities it asks.
const RESOLVING: Duration = Duration::from_secs(60);

pub struct Oidfed {
    me: Weak<Oidfed>,
    pub(crate) shared: Arc<Shared>,
    register: register::Register,
    caches: caches::Caches,
    keys: keys::Keys,
    /// `oidfed.registerGeneration`: which state of the register what was
    /// resolved is of, for every node.
    generations: RealmMap<Json>,
    /// One act on the registers at a time, to the end of its unit. An act
    /// takes it once it has asked everybody it asks.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// The algorithms said once to be replaced, by realm.
    // realm: only which log lines were said.
    said: Mutex<HashSet<String>>,
}

/// What an endpoint sends.
enum Sent {
    /// `application/<type>`.
    Jwt(&'static str, String),
    Json(Json),
}

type Outcome = Result<Sent, Denied>;

fn signed(typ: &'static str, made: Result<Signed, Denied>) -> Outcome {
    made.map(|made| Sent::Jwt(typ, made.jwt))
}

/// A request, as an endpoint reads it.
struct Arrived {
    query: Params,
    content_type: String,
    body: String,
    address: String,
    here: Arc<Here>,
    entity: Entity,
}

impl Arrived {
    /// `formParams()`.
    fn form(&self) -> Params {
        let kind = self.content_type.to_lowercase();
        if kind.starts_with("application/x-www-form-urlencoded") {
            Params(form_decode(&self.body))
        } else {
            Params::default()
        }
    }
}

/// An endpoint that broke, and what became of the reason.
fn failed(name: &str, why: &str) -> Denied {
    tracing::error!(
        "{}oidfed: the {name} endpoint failed: {why}",
        tag(codes::STS_OIDFED_0050)
    );
    Denied::new(
        codes::STS_OIDFED_0050,
        format!("the {name} endpoint failed."),
        "server_error",
        500,
    )
}

/// What dials, bounded in time and outside the operation's unit of work.
async fn dialling<T, E: From<Denied>>(
    work: impl std::future::Future<Output = Result<T, E>> + Send,
) -> Result<T, E> {
    let bounded = tokio::time::timeout(RESOLVING, work);
    match Box::pin(sts_core::unit::outside(bounded)).await {
        Ok(Ok(done)) => done,
        Ok(Err(_)) => Err(Denied::new(
            codes::STS_OIDFED_0028,
            format!(
                "the federation did not answer within {} seconds.",
                RESOLVING.as_secs()
            ),
            "temporarily_unavailable",
            503,
        )
        .into()),
        Err(refusal) => Err(failed("registration", &refusal.why).into()),
    }
}

impl Oidfed {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<Oidfed> {
        let d = &shared.deps;
        let store = StoreSpec::persisted("oidfed.registerGeneration");
        let register = register::Register {
            live: d.live.clone(),
            index: sts_directory::LiveIndex::new(d.live.clone()),
            persistence: d.persistence.clone(),
            registry: d.registry.clone(),
            settings: d.settings.clone(),
        };
        let family = Arc::new_cyclic(|me| Oidfed {
            me: me.clone(),
            register,
            caches: caches::Caches::register(&d.settings, &d.caches),
            keys: keys::Keys::default(),
            generations: RealmMap::new(&d.lifecycle, &d.handles, store),
            turn: Arc::default(),
            said: Mutex::default(),
            shared: shared.clone(),
        });
        let watching = Arc::downgrade(&family);
        d.lifecycle.on_change(Arc::new(move |changed: &Changed| {
            if let Some(family) = watching.upgrade() {
                family.realm_changed(changed);
            }
        }));
        let hooks = FederatedClients(Arc::downgrade(&family));
        d.oauth.register_through_federation(Arc::new(hooks));
        family.offer_partners();
        family
    }

    /// `watchRealms()`, and what this process kept of a realm that is gone.
    fn realm_changed(self: &Arc<Self>, changed: &Changed) {
        let created_ms = changed.created_at.unwrap_or(0) as f64;
        let what = match changed.what {
            "create" if !changed.restored => RealmEvent::Created { created_ms },
            "remove" => {
                self.caches.drop_realm(&changed.id);
                let its = format!(":{}", changed.id);
                let mut said =
                    self.said.lock().unwrap_or_else(PoisonError::into_inner);
                said.retain(|one| !one.ends_with(&its));
                drop(said);
                RealmEvent::Removed { created_ms }
            }
            _ => return,
        };
        let entity = Entity::of(self.job_host(), &changed.id);
        let written = entity
            .realm_change(what)
            .map_err(|e| e.to_string())
            .and_then(|change| {
                let change: Vec<_> = change.into_iter().collect();
                self.register.apply(&changed.id, &change)
            });
        if let Err(why) = written {
            tracing::warn!(
                "{}oidfed: the realm \"{}\" could not be recorded as a \
                 subordinate event: {why}",
                tag(codes::STS_OIDFED_0065),
                changed.id
            );
        }
    }

    /// The service as a job finds it: no request names it, so what is
    /// pinned does.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job_host(self: &Arc<Self>) -> Arc<Here> {
        let settings = &self.shared.deps.settings;
        let none = axum::http::HeaderMap::new();
        let root = sts_authn_api::router::base_of(settings, &none, true, "");
        Here::new(self.clone(), root)
    }

    /// `usableSigningAlg()` of `oidfed.signingAlg`, in the ambient realm.
    fn signing_alg(&self) -> String {
        let settings = &self.shared.deps.settings;
        let named = settings.value_of("oidfed.signingAlg");
        let alg = match named.as_str() {
            "" => "ES256",
            alg => alg,
        };
        let policy = RealmJose(settings.clone());
        let Some(cause) = policy.sign_cause(alg) else {
            return alg.to_string();
        };
        let instead = policy.default_alg();
        let id = realm::current_id();
        let mut said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        if said.insert(format!("{alg}:{id}")) {
            tracing::warn!(
                "{}oidfed: the \"{id}\" realm signs with {instead} where a \
                 setting names {alg}: {}",
                tag(codes::STS_KEYS_0178),
                cause.message
            );
        }
        instead
    }

    /// Which state of which realm of that id: one removed and made again is
    /// another, whatever ends for the first after it is gone.
    // A hot path, one row read; no span.
    fn generation(&self, id: &str) -> String {
        let made = self.shared.deps.registry.get(id);
        let made = made.and_then(|one| one.created_at).unwrap_or_default();
        let row = self.generations.in_realm(id).get(GENERATION);
        let drawn = row.as_ref().and_then(|row| row["id"].as_str());
        format!("{made}:{}", drawn.unwrap_or_default())
    }

    /// Lets go of what was resolved about one entity, or about all.
    fn forget(&self, id: &str, entity_id: Option<&str>) {
        self.caches.resolutions.forget(id, entity_id);
        // Not drawn, the act is undone: the other nodes would go on
        // answering what they resolved.
        let made = or_stop(random_token(Some(128)));
        self.generations.in_realm(id).overwrite(
            GENERATION,
            json!({ "id": made, "at": sts_core::time::iso_now() }),
            Reason::new(
                "a generation says only that what was resolved before it \
                 is no answer, whichever came last",
            ),
        );
    }

    fn arrived(self: &Arc<Self>, request: &Request) -> Arrived {
        let http = &self.shared.deps.http;
        let found = request.extensions();
        let headers = request.headers();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let root = sts_authn_api::router::base_of(
            &self.shared.deps.settings,
            headers,
            found.get::<sts_http::cookie_wire::OverTls>().is_some(),
            "",
        );
        let here = Here::new(self.clone(), root);
        let kind = headers.get("content-type");
        Arrived {
            query: Params(form_decode(request.uri().query().unwrap_or(""))),
            content_type: kind
                .and_then(|kind| kind.to_str().ok())
                .unwrap_or("")
                .to_string(),
            body: found
                .get::<sts_http::body::ParsedBody>()
                .and_then(|body| body.text.clone())
                .unwrap_or_default(),
            address: http.client_address_of(headers, peer.as_ref()),
            entity: Entity::of(here.clone(), &realm::current_id()),
            here,
        }
    }

    /// `collectInProcess()`: made once for a state of the register, and
    /// kept a while.
    async fn in_process(&self, of: &Arrived) -> Result<Collected, Denied> {
        let entity = &of.entity;
        let (id, now) = (entity.realm(), of.here.now_ms());
        let key = format!(
            "{} {}",
            entity.entity_id(),
            entity.collection_fingerprint()
        );
        let kept = &self.caches.collections;
        if let Some(found) = kept.get(id, &key, now) {
            return Ok(found);
        }
        let made = entity.collect(false).await?;
        let ttl_ms = of.here.number("oidfed.collectionCacheS") * 1000.0;
        if ttl_ms > 0.0 {
            kept.keep(id, key, made.clone(), now + ttl_ms);
        }
        Ok(made)
    }

    async fn asked(self: &Arc<Self>, path: &str, of: &Arrived) -> Outcome {
        const STATEMENT: &str = "entity-statement+jwt";
        let entity = &of.entity;
        let q = &of.query;
        let (sub, kind) = (q.text("sub"), q.text("trust_mark_type"));
        match path {
            paths::CONFIGURATION => {
                signed(STATEMENT, entity.configuration().await)
            }
            paths::FETCH => {
                signed(STATEMENT, entity.subordinate_statement(&sub).await)
            }
            paths::LIST => entity.listing(q).await.map(Sent::Json),
            paths::EXTENDED_LIST => {
                entity.extended_listing(q).await.map(Sent::Json)
            }
            paths::RESOLVE => {
                let anchors = q.some("trust_anchor");
                let types = q.some("entity_type");
                let made = entity.resolve_response(&sub, &anchors, &types);
                signed("resolve-response+jwt", made.await)
            }
            paths::TRUST_MARK => entity
                .trust_mark(&kind, &sub)
                .map(|jwt| Sent::Jwt("trust-mark+jwt", jwt)),
            paths::TRUST_MARK_STATUS => {
                let mark = of.form().text("trust_mark");
                let made = entity.mark_status_response(&mark).await;
                signed("trust-mark-status-response+jwt", made)
            }
            paths::TRUST_MARK_LIST => {
                let of = Some(sub.as_str()).filter(|sub| !sub.is_empty());
                entity.trust_mark_list(&kind, of).map(Sent::Json)
            }
            paths::HISTORICAL_KEYS => {
                signed("jwk-set+jwt", entity.historical_keys().await)
            }
            paths::SUBORDINATE_EVENTS => signed(
                "entity-events-statement+jwt",
                entity.events_response(&sub).await,
            ),
            paths::REGISTER => self.registered(of).await,
            _ => Err(failed("federation", "nobody answers this path")),
        }
    }

    async fn collected(&self, of: &Arrived, asked: &Params) -> Outcome {
        let current = || async {
            let local = self.in_process(of).await?;
            Ok(of.entity.collection_now(&local))
        };
        of.entity.collection(asked, current).await.map(Sent::Json)
    }
}

fn sent(out: Outcome) -> Response {
    match out {
        Ok(Sent::Jwt(typ, jwt)) => {
            let kind = format!("application/{typ}");
            answer(200, &kind, &[NO_STORE], jwt, false)
        }
        Ok(Sent::Json(body)) => {
            answer(200, JSON, &[NO_STORE], body.to_string(), true)
        }
        Err(e) => refused(e.status, e.code, &e.error, &e.why, &[NO_STORE]),
    }
}

impl Family for Oidfed {
    fn name(&self) -> &'static str {
        "oidfed"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use crate::oauth::unrouted;
        use axum::routing::{get, post};
        let mut all = axum::Router::new();
        macro_rules! route {
            ($verb:ident, $path:expr) => {{
                let me = self.clone();
                let work = move |request: Request| {
                    let me = me.clone();
                    async move {
                        me.shared.deps.oauth.reload_directory();
                        me.shared.deps.oauth.ensure_keys().await;
                        let of = me.arrived(&request);
                        drop(request);
                        // Boxed: what a signature awaits is large.
                        sent(Box::pin(me.asked($path, &of)).await)
                    }
                };
                all = all.route($path, $verb(work).fallback(unrouted));
            }};
        }
        route!(get, paths::CONFIGURATION);
        route!(get, paths::FETCH);
        route!(get, paths::LIST);
        route!(get, paths::RESOLVE);
        route!(get, paths::TRUST_MARK);
        route!(post, paths::TRUST_MARK_STATUS);
        route!(get, paths::TRUST_MARK_LIST);
        route!(get, paths::HISTORICAL_KEYS);
        route!(get, paths::EXTENDED_LIST);
        route!(get, paths::SUBORDINATE_EVENTS);
        route!(post, paths::REGISTER);
        let me = self.clone();
        let collection = move |request: Request| {
            let me = me.clone();
            async move {
                let posted = request.method() == axum::http::Method::POST;
                let of = me.arrived(&request);
                drop(request);
                let form = posted.then(|| of.form());
                let asked = form.as_ref().unwrap_or(&of.query);
                sent(Box::pin(me.collected(&of, asked)).await)
            }
        };
        all.route(
            paths::COLLECTION,
            get(collection.clone()).post(collection).fallback(unrouted),
        )
    }

    fn jobs(self: Arc<Self>) -> Vec<sts_cluster::schedule::JobSpec> {
        jobs::all(&self)
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        let me = self.me.upgrade()?;
        crate::admin_families::finish(me.administered(asked))
    }
}
