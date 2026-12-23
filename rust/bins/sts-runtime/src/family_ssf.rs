// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SHARED SIGNALS IN THE RUNTIME (`ssf/`: SSF 1.0, CAEP and RISC): the
//! transmitter's endpoints, this service's own receivers, a federation
//! partner's push, the events of a session, an account, a credential and an
//! issued token's scope, and the jobs behind them, over `sts-ssf` and the
//! runtime's directory, registers, sessions and stores.
//!
//! **A REQUEST RUNS ON THE BLOCKING POOL**, as SCIM's does and for its
//! reasons (`family_scim.rs`), in the request's unit of work. A signature is
//! made and checked on a crypto thread; a push is a task of its own, begun
//! once the unit is kept (`send.rs`).
//!
//! NOT CONNECTED, and what is answered meanwhile:
//!
//! * a client certificate (`gate.rs`): refused;
//! * GNAP's grants, the register of devices and conditional access, which
//!   this runtime does not have: they name nobody and nothing;
//! * a credential the person themself changed, and the claims an entry, a
//!   group or a role gives a person: what changes them tells nobody here
//!   yet. An application's credentials, scopes and end, a password an
//!   administrator sets, and every write of a person's entry do
//!   (`changes.rs`).

mod account;
mod admin;
mod changes;
mod claims;
mod dial;
mod gate;
mod here;
mod jobs;
mod observe;
mod once;
mod own;
mod partner;
mod partner_acts;
mod routes;
mod send;
mod stores;
mod wire;

pub(crate) use changes::names_in;

#[cfg(test)]
mod ssf_tests;

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::Request as HttpRequest;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_core::realm;
use sts_core::realm_lifecycle::{BoxFuture, RetireContext, Retirer};
use sts_core::unit;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_ssf::receivers::{ArrivalRefusal, SURFACES};
use sts_ssf::streams::{self, StreamStore as _};
use tokio::runtime::Handle;

use crate::family::{Family, Opened, Shared};
use crate::family_oid4vc::keys::Keys;
use dial::{Door, Partners};
use here::Here;
use own::Pushed;
use send::{in_unit, Pushes};
use stores::Stores;
use wire::{broken, document, empty, Arrived};

/// Shared Signals.
pub struct Ssf {
    shared: Arc<Shared>,
    /// The realm's signing keys and their certificates.
    keys: Arc<Keys>,
    stores: Arc<Stores>,
    pushes: Arc<Pushes>,
    partners: Arc<Partners>,
    taking: Arc<once::Taking>,
    lines: Arc<changes::Lines>,
    /// The realms whose own receivers this process has seeded.
    // realm: forgotten with it.
    seeded: Mutex<HashSet<String>>,
    last_why: jobs::LastWhy,
}

type Work = fn(&Ssf, &Handle, &Arrived) -> Response;

impl Ssf {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let stores = Stores::declare(&shared.deps);
        shared.partner_blocks.get_or_init(|| stores.blocks.clone());
        let ssf = Arc::new(Ssf {
            keys: Keys::over(&shared.deps),
            stores,
            pushes: Arc::new(Pushes::through(Arc::new(Door(
                shared.deps.trust.outbound.clone(),
            )))),
            partners: Arc::default(),
            taking: Arc::default(),
            lines: Arc::default(),
            seeded: Mutex::default(),
            last_why: jobs::LastWhy::default(),
            shared,
        });
        ssf.define_undoing();
        let own = Arc::downgrade(&ssf);
        if ssf.shared.partner_signals.set(own).is_err() {
            tracing::debug!("ssf: a second family of one stack");
        }
        observe::watch(&ssf);
        changes::listen(&ssf);
        let lifecycle = &ssf.shared.deps.lifecycle;
        let gone = Arc::downgrade(&ssf);
        lifecycle.on_remove(Arc::new(move |id: &str| {
            if let Some(ssf) = gone.upgrade() {
                ssf.forget(id);
            }
        }));
        lifecycle.on_retire(Arc::new(Retiring(Arc::downgrade(&ssf))));
        ssf
    }

    /// One operation in the ambient realm, by the channel it came by.
    fn here(&self, channel: &'static str) -> Here {
        Here {
            shared: self.shared.clone(),
            keys: self.keys.clone(),
            stores: self.stores.clone(),
            pushes: self.pushes.clone(),
            partners: self.partners.clone(),
            taking: self.taking.clone(),
            lines: self.lines.clone(),
            channel,
        }
    }

    fn forget(&self, realm: &str) {
        self.seeded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(realm);
        let of_it = format!("{realm}|");
        self.last_why
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| !key.starts_with(&of_it));
    }

    /// `seedOwnReceivers()`: once for a realm in each process, before the
    /// first thing that could ask for a stream there. The lock is held for
    /// it, so nobody goes past a realm that is being seeded.
    fn seed_once(&self, here: &Here) {
        let mut seeded =
            self.seeded.lock().unwrap_or_else(PoisonError::into_inner);
        if seeded.insert(realm::current_id()) {
            here.seed_streams();
        }
    }

    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: Work,
    ) -> Response {
        let deps = &self.shared.deps;
        deps.oauth.reload_directory();
        deps.oauth.ensure_keys().await;
        let sent = Arrived::of(&self.shared, &request);
        let around = sts_http::call_log::carried();
        let one = realm::current();
        let runtime = Handle::current();
        let me = self.clone();
        let whole = unit::carried();
        let done = deps.threads.blocking.run(move || {
            let mut out = None;
            let mut answer = || {
                me.shared.door.refresh();
                me.seed_once(&me.here("internal"));
                out = Some(work(&me, &runtime, &sent));
            };
            let run = realm::run_sync(one, || {
                in_unit(whole, || {
                    AuditLog::with_source(&sent.address, || match around {
                        Some(around) => around(&mut answer),
                        None => answer(),
                    });
                })
            });
            run.and(out)
        });
        match done.await {
            Ok(Some(response)) => response,
            Ok(None) => broken("the request was not worked on"),
            Err(e) => broken(&e.to_string()),
        }
    }

    // `GET /ssf`: the description page, or the document it draws.
    fn describe(&self, _: &Handle, sent: &Arrived) -> Response {
        let info = match self.here("http").description(&sent.base) {
            Ok(info) => info,
            Err(why) => return broken(&why),
        };
        if sent.wants_json() {
            return wire::compact(200, &info);
        }
        let mut names = json!({});
        for row in info["streams"].as_array().into_iter().flatten() {
            let method = row["delivery"].as_str().unwrap_or("");
            names[method] = json!(streams::delivery_name(method));
        }
        let view = json!({ "kind": "ssf", "document": info,
                           "deliveryNames": names });
        let shells = self.shared.deps.surfaces.shells();
        let title = "Shared Signals Framework";
        let shell = shells.description(&sent.headers, "", "/ssf", title, &view);
        let options = sts_http::shell::ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..Default::default()
        };
        sts_http::shell::serve(&sent.headers, shell, &options)
    }

    // `/{surface}/signals/receive`: RFC 8935 section 2.3's empty 202, or
    // section 2.4's refusal.
    fn receive(&self, rt: &Handle, sent: &Arrived) -> Response {
        let surface = SURFACES.iter().find(|one| one.receive_path == sent.path);
        let id = surface.map_or("", |one| one.id);
        let kind = sent.header("content-type").split(';').next();
        let push = Pushed {
            authorization: sent.header("authorization"),
            content_type: &kind.unwrap_or("").trim().to_lowercase(),
            body: &sent.body,
        };
        match self.here("internal").accept_push(rt, id, &push) {
            Ok(()) => empty(axum::http::StatusCode::ACCEPTED),
            Err(ArrivalRefusal {
                code,
                status,
                err,
                description,
            }) => {
                let body = json!({ "err": err, "description": description });
                sts_http::mark(document(status, &body), code)
            }
        }
    }
}

impl Here {
    /// `description(req)`.
    fn description(&self, base: &str) -> Result<Json, String> {
        let rows = self.stores.records().map_err(|e| e.to_string())?;
        let issuer = self.issuer(Some(base));
        let streams = rows
            .iter()
            .map(|row| {
                let id = row["stream_id"].as_str().unwrap_or("");
                json!({
                    "stream_id": id,
                    "status": row["status"],
                    "delivery": row["delivery"]["method"],
                    "events_delivered": row["events_delivered"],
                    "subjects": row["subjects"].as_array().map_or(0, Vec::len),
                    "queued": self.stores.waiting_on(id),
                    "counters": row["counters"],
                    "createdAt": row["createdAt"],
                    "lastPushError": row.get("lastPushError"),
                })
            })
            .collect();
        let situation = sts_ssf::surface::Situation {
            base,
            issuer: &issuer,
            metadata: self.metadata(base),
            signing_algorithm: &self.signing_algorithm(),
            mode: self.auth_mode(),
            skips_tls_verification: self
                .mode("skipsOutboundTlsVerification", false),
            streams,
        };
        Ok(sts_ssf::surface::describe(self.world(), situation))
    }
}

/// How long before the removal's bound the streams are counted and closed,
/// and what became of that is waited for no longer: past the bound nobody
/// reads what was not delivered.
const COUNTING_MS: f64 = 1000.0;
const ANSWERING_MS: f64 = 250.0;

/// A realm that is going tells its receivers so (`retireRealmStreams()`).
struct Retiring(std::sync::Weak<Ssf>);

impl Retirer for Retiring {
    fn name(&self) -> &str {
        "ssf"
    }
    fn deliver<'a>(
        &'a self,
        id: &'a str,
        ctx: &'a RetireContext,
    ) -> Option<BoxFuture<'a, Result<(), String>>> {
        let ssf = self.0.upgrade()?;
        Some(Box::pin(async move {
            let here = ssf.here("internal");
            let reason = format!(
                "The trust realm \"{id}\" was removed; this stream, and \
                 everything it held, goes with it."
            );
            // What the sessions' ends and the people's purge raised goes out
            // on the streams while they still take it.
            here.settled(id, ctx, COUNTING_MS).await;
            let told = here
                .apart({
                    let here = here.clone();
                    move |rt| here.disable_all(rt, &reason)
                })
                .await
                .ok_or("the streams were not told")??;
            // The pushes on their way are waited for, as long as the
            // removal allows.
            here.settled(id, ctx, ANSWERING_MS).await;
            let unannounced = here.waiting_updates();
            ctx.undelivered
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend([
                    (
                        "SET(s) on a stream queue (a push not taken, or a \
                         poll not collected)"
                            .to_string(),
                        told.1,
                    ),
                    (
                        "stream-updated SET(s) not delivered".to_string(),
                        unannounced,
                    ),
                ]);
            tracing::info!(
                "ssf: the \"{id}\" realm is being removed; {} stream(s) were \
                 told stream-updated disabled, and {} SET(s) were still \
                 queued.",
                told.0,
                told.1
            );
            Ok(())
        }))
    }
}

impl Here {
    // Until nothing of the realm is on its way, as long as the removal
    // allows less `before`, which what follows needs.
    async fn settled(&self, id: &str, ctx: &RetireContext, before: f64) {
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let left = ctx.deadline - before - now;
        let left = Duration::from_millis(left.max(0.0) as u64);
        let idle = self.pushes.idle_in(id);
        if tokio::time::timeout(left, idle).await.is_err() {
            tracing::warn!("ssf: a push outlasted the realm's removal.");
        }
    }

    // Every stream told and disabled: how many, and what they still held.
    fn disable_all(
        &self,
        rt: &Handle,
        reason: &str,
    ) -> Result<(usize, u64), String> {
        let all = self.stores.records().map_err(|e| e.to_string())?;
        let waiting = self.waiting(|row| !streams::is_stream_updated(row));
        for record in &all {
            self.stop(rt, record, "disabled", reason);
        }
        Ok((all.len(), waiting))
    }

    fn waiting(&self, which: impl Fn(&stores::Object) -> bool) -> u64 {
        let view = self.stores.queued.in_realm(&realm::current_id());
        let held = view.pick(|_, row| row.as_object().is_some_and(&which));
        held.len() as u64
    }

    fn waiting_updates(&self) -> u64 {
        self.waiting(streams::is_stream_updated)
    }
}

impl Family for Ssf {
    fn name(&self) -> &'static str {
        "ssf"
    }

    fn opened(&self, services: &Opened) {
        self.keys.opened(services);
    }

    fn administers(&self, name: &str) -> bool {
        matches!(name, "ssf" | "caep" | "risc" | "signals")
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.administer(asked)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::{get, post};
        let me = &self;
        let at = |work: Work| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        // An endpoint of the transmitter's, in this realm.
        macro_rules! of {
            ($name:ident) => {
                at(|ssf, rt, sent| ssf.here("http").$name(rt, sent))
            };
        }
        let none = crate::oauth::unrouted;
        let mut all = axum::Router::new()
            .route(routes::WELL_KNOWN, get(of!(configuration)).fallback(none))
            .route(
                "/.well-known/ssf-configuration/{*rest}",
                get(of!(configuration_at)).fallback(none),
            )
            .route(
                "/ssf/stream",
                get(of!(read_streams))
                    .post(of!(create))
                    .put(of!(replace))
                    .patch(of!(merge))
                    .delete(of!(delete))
                    .fallback(none),
            )
            .route(
                "/ssf/status",
                get(of!(read_status)).post(of!(write_status)).fallback(none),
            )
            .route("/ssf/subjects/add", post(of!(add_subject)).fallback(none))
            .route(
                "/ssf/subjects/remove",
                post(of!(remove_subject)).fallback(none),
            )
            .route("/ssf/verify", post(of!(verify)).fallback(none))
            .route("/ssf/poll", post(of!(poll)).fallback(none))
            .route("/ssf", get(at(Ssf::describe)).fallback(none))
            .route(
                "/federation/signals/{id}",
                post(of!(partner_push)).fallback(none),
            );
        for surface in &SURFACES {
            all = all.route(
                surface.receive_path,
                post(at(Ssf::receive)).fallback(none),
            );
        }
        all
    }

    fn jobs(self: Arc<Self>) -> Vec<sts_cluster::schedule::JobSpec> {
        jobs::all(&self)
    }
}
