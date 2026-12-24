// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! USER-MANAGED ACCESS 2.0 IN THE RUNTIME (`uma/`): the routes, the stores
//! and the sweep, over `sts-uma`'s rules.
//!
//! **A REQUEST RUNS ON THE BLOCKING POOL**, where it may wait for a claim, a
//! proof and its turn at what one owner holds. Its unit of work, its realm
//! and its address go with it.
//!
//! **THE OWNER'S ACCOUNT IS FOLLOWED IN THE WRITER'S OWN OPERATION**: an
//! account that is disabled or deleted, and the tokens over what it owns,
//! are one change, kept or undone together.

// A refusal is the response it is answered with, and is the rare path.
#![allow(clippy::result_large_err)]

use std::sync::{Arc, OnceLock, Weak};

use axum::body::Bytes;
use axum::extract::Request as HttpRequest;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::EntryExt as _;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_store::live_directory::{EntryWrite, WriteObserver};
use sts_store::model::StoredEntry;
use sts_uma::js;
use sts_uma::properties::{
    API_OBJECT, BASE_PATH, CLAIMS_PATH, JOB_EVERY_MS, METADATA_PATH, PERM_PATH,
    RREG_PATH,
};
use tokio::runtime::Handle;

use self::grant::Spent;
pub use self::seam::Seam;
use self::stores::{By, Stores};
use self::surface::Work;
use crate::family::{Family, Opened, Shared};

mod claims;
mod console;
mod evaluation;
mod grant;
mod owner;
mod pat;
mod pep;
mod person;
mod seam;
mod stores;
mod surface;
mod turn;
#[cfg(test)]
mod uma_tests;

const JOB: &str = "uma.sweep";
const JOB_TIMEOUT_S: f64 = 300.0;
const LOCK: &str = "pwdaccountlockedtime";

/// User-Managed Access.
pub struct Uma {
    shared: Arc<Shared>,
    stores: Stores,
    /// Where work that is no request's waits.
    runtime: OnceLock<Handle>,
}

/// A request, as far as the front of the service read it.
struct Arrived {
    method: String,
    path: String,
    query: String,
    base: String,
    is_over_tls: bool,
    headers: HeaderMap,
    address: String,
    body: Bytes,
    certificate: Option<Vec<u8>>,
}

impl Arrived {
    fn of(uma: &Uma, request: &HttpRequest) -> Arrived {
        let deps = &uma.shared.deps;
        let found = request.extensions();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let mut sent = Arrived {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            query: request.uri().query().unwrap_or("").to_string(),
            base: String::new(),
            is_over_tls: found
                .get::<sts_http::cookie_wire::OverTls>()
                .is_some(),
            address: deps.http.client_address_of(&headers, peer.as_ref()),
            headers,
            body: found
                .get::<sts_http::body::ParsedBody>()
                .map(|b| b.bytes.clone())
                .unwrap_or_default(),
            certificate: crate::family::presented_certificate(found),
        };
        sent.base = sent.base_in(uma, &deps.registry.current_prefix());
        sent
    }

    // The address of a realm, as this request reached the service.
    fn base_in(&self, uma: &Uma, prefix: &str) -> String {
        sts_authn_api::router::base_of(
            &uma.shared.deps.settings,
            &self.headers,
            self.is_over_tls,
            prefix,
        )
    }

    // A header's bytes as Node reads them, one character each.
    fn header(&self, name: &str) -> String {
        let latin1 = |value: &HeaderValue| {
            value.as_bytes().iter().copied().map(char::from).collect()
        };
        self.headers.get(name).map_or_else(String::new, latin1)
    }
}

// The first value of a query's member.
fn query_of(query: &str, name: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// One request at work, on a thread of the blocking pool.
struct Call<'a> {
    uma: &'a Arc<Uma>,
    rt: &'a Handle,
    sent: &'a Arrived,
}

impl Uma {
    /// Declares the family's stores and builds what answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let deps = &shared.deps;
        let tokens = &deps.oauth.tokens;
        let stores = Stores::declare(
            deps.settings.clone(),
            tokens.clock.clone(),
            tokens.register.clone(),
            &deps.lifecycle,
            &deps.handles,
        );
        let live = deps.live.clone();
        let family = Arc::new(Uma {
            shared,
            stores,
            runtime: OnceLock::new(),
        });
        live.observed_by(Arc::new(Accounts(Arc::downgrade(&family))));
        family.shared.deps.oauth.uma.join(&family);
        family
    }

    // A hot path (every request): no span.
    fn enabled(&self) -> bool {
        self.is_on("uma.enabled")
    }

    // A hot path: no span.
    fn is_on(&self, key: &str) -> bool {
        self.shared.deps.settings.value_of(key).as_bool()
    }

    fn has_api_object(&self) -> bool {
        self.shared.registers.apps.get(API_OBJECT).is_some()
    }

    // The application a client is of, where it is declared for UMA.
    fn resource_server_of(&self, client: &str) -> Option<String> {
        let apps = &self.shared.registers.apps;
        let id = js::member(&apps.for_client_id(client)?, "identifier");
        let is_one = apps.applications_declared_for("uma").contains(&id);
        (is_one && !id.is_empty()).then_some(id)
    }

    // Whether an application may own what it registers.
    fn owns_resources(&self, application: &str) -> bool {
        let held = self.shared.registers.apps.get(application);
        let field = held.map(|app| app["fields"]["umaOwnsResources"].clone());
        let all = js::list(field.as_ref());
        all.first()
            .is_some_and(|one| one.eq_ignore_ascii_case("true"))
    }

    // The person a subject is of, or "".
    fn name_of(&self, subject: &str) -> String {
        use sts_authn::ports::People as _;
        self.shared.deps.people.name_for_subject(subject)
    }

    fn audit(&self, row: Json) {
        if self.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("uma: an audit row was not kept.");
        }
    }

    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: Work,
    ) -> Response {
        let oauth = &self.shared.deps.oauth;
        oauth.reload_directory();
        oauth.ensure_keys().await;
        let sent = Arrived::of(&self, &request);
        drop(request);
        let rt = Handle::current();
        let me = self.clone();
        let done = self.shared.waiting(sent.address.clone(), move || {
            work(&Call {
                uma: &me,
                rt: &rt,
                sent: &sent,
            })
        });
        done.await
            .unwrap_or_else(|why| surface::broken(codes::STS_UMA_0500, &why))
    }

    // `registerJobs()`.
    fn sweep_job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            JOB,
            "UMA expiry",
            "Removes every User-Managed Access permission ticket, persisted \
             claims token, RPT record and pending owner approval past its \
             life (#1168). A read applies the deadline itself, so this is \
             the clean-up, never what decides.",
            "uma/uma.ts",
            Schedule::Every(Arc::new(|| JOB_EVERY_MS)),
        );
        job.scope = Scope::Realm;
        job.timeout_s = Some(Arc::new(|| JOB_TIMEOUT_S));
        let asked = self.clone();
        job.off = Some(Arc::new(move |id: &str| {
            let registry = &asked.shared.deps.registry;
            let one = registry.get(id).unwrap_or_else(realm::current);
            Ok(if realm::run_sync(one, || asked.enabled()) {
                String::new()
            } else {
                "uma.enabled is off in this realm.".to_string()
            })
        }));
        let family = self.clone();
        job.run = Some(Arc::new(move |_ctx| {
            let family = family.clone();
            Box::pin(async move {
                let me = family.clone();
                let sweep = move || me.stores.sweep();
                let swept = family.shared.waiting(String::new(), sweep).await;
                let swept = swept.inspect_err(|why| {
                    tracing::error!(
                        "{}uma: the sweep failed: {why}",
                        tag(codes::STS_UMA_0004)
                    );
                })?;
                let summary = match swept {
                    0 => String::new(),
                    n => format!("{n} expired UMA row(s) removed."),
                };
                Ok(json!({ "summary": summary }))
            })
        }));
        job
    }

    /// `forgetOwner()`.
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_owner(&self, owner: &str, via: &str) {
        let rpts = self.stores.rpts_by(By::Owner(owner));
        let revoked = self.stores.revoke_rpts(&rpts, via);
        let resources = self.stores.resources_of(owner);
        for row in &resources {
            self.stores.delete_resource(&js::member(row, "_id"));
        }
        self.stores.delete_policy(owner);
        if revoked + resources.len() > 0 {
            tracing::info!(
                "uma: {} resource(s) and {revoked} RPT(s) of an owner are \
                 gone: {via}.",
                resources.len()
            );
        }
    }
}

/// What a write of the directory did to somebody's account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    Disabled,
    Deleted,
}

fn uuid_of(entry: &StoredEntry) -> &str {
    entry.first("entryuuid").unwrap_or("")
}

// The accounts these writes disabled or deleted, by their `entryUUID`. An
// entry that was renamed is gone from one name and written under another.
fn lost(writes: &[EntryWrite]) -> Vec<(String, Lost)> {
    let is_locked = |entry: &StoredEntry| {
        entry.first(LOCK).is_some_and(|since| !since.is_empty())
    };
    let mut out = Vec::new();
    for write in writes {
        let Some(before) = write.before.as_deref() else {
            continue;
        };
        let uuid = uuid_of(before);
        if uuid.is_empty() {
            continue;
        }
        let moved = || {
            let mut all = writes.iter().filter_map(|w| w.after.as_deref());
            all.find(|one| uuid_of(one) == uuid)
        };
        match write.after.as_deref().or_else(moved) {
            None => out.push((uuid.to_string(), Lost::Deleted)),
            Some(after) if is_locked(after) && !is_locked(before) => {
                out.push((uuid.to_string(), Lost::Disabled));
            }
            Some(_) => {}
        }
    }
    out
}

/// What follows the accounts, as long as the family is there.
struct Accounts(Weak<Uma>);

impl WriteObserver for Accounts {
    // Called for every write of a directory: no span.
    fn wrote(&self, realm: &str, writes: Vec<EntryWrite>) {
        let lost = lost(&writes);
        if lost.is_empty() {
            return;
        }
        let Some(uma) = self.0.upgrade() else {
            return;
        };
        let Some(one) = uma.shared.deps.registry.get(realm) else {
            return;
        };
        realm::run_sync(one, || {
            for (uuid, how) in lost {
                let owner = format!("urn:uuid:{uuid}");
                match how {
                    Lost::Disabled => {
                        let rows = uma.stores.rpts_by(By::Owner(&owner));
                        let via = "the owner's account was disabled";
                        uma.stores.revoke_rpts(&rows, via);
                    }
                    Lost::Deleted => uma.forget_owner(
                        &owner,
                        "the owner's account was deleted",
                    ),
                }
            }
        });
    }
}

impl Family for Uma {
    fn name(&self) -> &'static str {
        "uma"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.shared.door.refresh();
        self.answer(asked)
    }

    fn opened(&self, _services: &Opened) {
        // Asked for by the runtime's own start, which is on its threads.
        if let Ok(here) = Handle::try_current() {
            if self.runtime.set(here).is_err() {
                tracing::debug!("uma: the runtime was named already.");
            }
        }
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::{delete, get, post, put, MethodRouter};
        let me = &self;
        let at = |work: Work| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        let only =
            |routes: MethodRouter| routes.fallback(crate::oauth::unrouted);
        let api =
            |routes: MethodRouter| routes.fallback(at(surface::unsupported));
        axum::Router::new()
            .route(
                RREG_PATH,
                api(post(at(surface::register)).merge(get(at(surface::list)))),
            )
            .route(
                "/uma/rreg/{id}",
                api(get(at(surface::read))
                    .merge(put(at(surface::update)))
                    .merge(delete(at(surface::delete)))),
            )
            .route(PERM_PATH, api(post(at(surface::permission))))
            .route(
                CLAIMS_PATH,
                only(get({
                    let me = me.clone();
                    move |request: HttpRequest| me.clone().interaction(request)
                })),
            )
            .route(METADATA_PATH, only(get(at(surface::discovery))))
            .route(
                "/.well-known/uma2-configuration/{*rest}",
                only(get(at(surface::discovery_of_realm))),
            )
            .route(BASE_PATH, only(get(at(surface::describe))))
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        vec![self.sweep_job()]
    }
}
