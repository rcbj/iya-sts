// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! FEDERATION, wired: this service as the relying side of a relationship
//! (`federation/federation_sp.ts`). The rules are `sts-federation`'s; here
//! are the realm's stores, the partner on the wire, the person and their
//! session.
//!
//! What is here signs somebody in through an OpenID Connect, a FAPI, a
//! plain OAuth 2.0, a SAML 2.0, a SAML 1.1 or a WS-Federation partner.
//! **WHAT IS NOT HERE REFUSES**, before a browser is sent
//! anywhere and again when an answer arrives:
//!
//! * a sign-in whose risk has to be decided on: there is no risk engine;
//! * a group a partner names: nobody is put into one.

mod admin;
mod answer;
mod atproto;
mod client;
pub(crate) mod connect;
mod console;
mod consumer_answer;
mod dial;
mod evidence;
mod fapi;
mod finish;
mod groups;
mod homes;
mod jobs;
mod keys;
mod map;
mod notifications;
mod pages;
pub(crate) mod people;
mod ports;
mod profile;
mod refresh;
mod saml_answer;
mod signout;
mod slo;
mod start;
mod step_up;
mod stores;
mod wire;

#[cfg(test)]
mod federation_tests;

pub(crate) use ports::{record_of, relationships, Keys};

use std::sync::{Arc, OnceLock, Weak};

use axum::extract::Request as HttpRequest;
use axum::http::StatusCode;
use axum::http::{header, HeaderValue};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_authn::home_realms::HomeRealms;
use sts_authn::ports as authn;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_core::unit;
use sts_federation::pointers;
use sts_federation::record::Record;
use sts_federation::relying::{sign_in, Refused};
use sts_federation::{rules, surface, usage};
use sts_http::i18n::Translator;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oauth::signin::{EveryMechanism, PendingSignIns};
use sts_pki::authority::hierarchy::Authority;
use sts_registers::js;
use sts_registers::js::locale_compare;
use tokio::runtime::Handle;

use self::pages::Pages;
use self::ports::{entry_of, Rules};
use self::stores::Stores;
use self::wire::Arrived;
use crate::admin_api::LiveDir;
use crate::browser_sso::BrowserSso;
use crate::family::{Family, FamilyDeps, Opened, Shared};

/// An answer, or the refusal a page is drawn of.
type Step<T> = Result<T, Box<Refused>>;

type Work = for<'a, 'b> fn(&'a mut Turn<'b>) -> Step<Response>;

/// Something of this service's own went wrong: the reason is logged.
fn failed(why: impl std::fmt::Display) -> Box<Refused> {
    tracing::error!("{}federation: {why}", tag(codes::STS_FED_0042));
    Refused::new(
        500,
        codes::STS_FED_0042,
        "This service failed while handling the sign-in",
        "The log says what went wrong. Start the sign-in again.",
    )
}

/// The family.
pub struct Federation {
    shared: Arc<Shared>,
    stores: Stores,
    /// A sign-in here, for an account that is to be linked.
    begin: PendingSignIns,
    /// What asks before a browser leaves this service.
    browser: BrowserSso,
    /// The realms' certificate authority, once it has started.
    pki: OnceLock<Arc<Authority>>,
    /// Said when a relationship was registered at its partner.
    registered: tokio::sync::Notify,
    me: Weak<Federation>,
    /// Which client certificates were written and presented.
    evidence: evidence::Evidence,
    /// The runtime, for what follows a write made on any thread.
    rt: OnceLock<Handle>,
}

/// One request's work.
struct Turn<'a> {
    fed: &'a Arc<Federation>,
    rt: &'a Handle,
    arrived: Arrived,
    /// The request itself, where there is one.
    request: Option<HttpRequest>,
    /// The cookies an answer sets.
    out: authn::Response,
    /// Whose refusals are written down.
    record: Option<Record>,
    /// What was asked for, where there is no such relationship.
    named: String,
    /// The page is this service's own, and is drawn by its surface.
    surface: bool,
}

impl<'a> Turn<'a> {
    fn begun(
        fed: &'a Arc<Federation>,
        rt: &'a Handle,
        arrived: Arrived,
    ) -> Turn<'a> {
        Turn {
            fed,
            rt,
            arrived,
            request: None,
            out: authn::Response::default(),
            record: None,
            named: String::new(),
            surface: false,
        }
    }
}

impl Turn<'_> {
    fn deps(&self) -> &FamilyDeps {
        &self.fed.shared.deps
    }

    fn pages(&self) -> Pages<'_> {
        Pages {
            deps: self.deps(),
            arrived: &self.arrived,
        }
    }

    /// The browser sent to a partner, or the page that asks first
    /// (`RedirectNotice.redirect()`).
    fn leaves(&self, status: StatusCode, to: &str) -> Response {
        match &self.request {
            Some(request) => {
                let visit = self.fed.browser.visit(request);
                self.fed.browser.redirect(&visit, status.as_u16(), to)
            }
            None => sts_http::redirect_with(status, to),
        }
    }

    /// What a page whose form goes to a partner shows beside it, where the
    /// person is asked first.
    fn held(&self, t: &Translator<'_>, to: &str, form: &str) -> String {
        let held = self.request.as_ref().and_then(|request| {
            let visit = self.fed.browser.visit(request);
            self.fed.browser.held_form(&visit, t, to, form)
        });
        held.unwrap_or_default()
    }

    // `notHereView()`: a 404 of the surface's.
    fn not_here(&self, view: Json) -> Response {
        let code = if view["kind"] == "off" {
            codes::STS_FED_0001
        } else {
            codes::STS_FED_0002
        };
        sts_http::mark(self.pages().view(404, view, "", ""), code)
    }

    // `refuse()`.
    fn refused(&self, no: &Refused) -> Response {
        let id = match &self.record {
            Some(record) => {
                let pages = self.pages();
                let (what, why) =
                    (pages.english(&no.what), pages.english(&no.why));
                let said = format!("{what}: {why}");
                self.fed.not_used(self.rt, record.id(), said, no.status);
                record.id()
            }
            None => self.named.as_str(),
        };
        let page = if self.surface {
            self.pages().refused_view(id, no)
        } else {
            self.pages().refusal(id, self.record.as_ref(), no)
        };
        sts_http::mark(page, no.code)
    }

    // `indexEndpoint()`.
    fn index(&mut self) -> Step<Response> {
        self.surface = true;
        let facts = Rules(self.deps());
        let (mut consuming, mut asserting) = (Vec::new(), Vec::new());
        let all = relationships(&self.fed.shared);
        let mut all: Vec<Record> = all.iter().map(record_of).collect();
        all.sort_by(|a, b| locale_compare(a.id(), b.id()));
        for record in all {
            let protocol = sign_in::protocol_name(&record);
            if record.is_asserting() {
                asserting.push(json!({
                    "id": record.id(), "protocol": protocol,
                    "application": record.text("fedApplication"),
                    "release": record.list("fedRelease"),
                }));
            }
            if !record.is_relying() {
                continue;
            }
            let usable = rules::usable(&facts, &record);
            // One this runtime cannot use yet is not called ready.
            let unserved = record.signs_in() && start::served(&record).is_err();
            let state = match (usable, record.enabled()) {
                (true, _) if !unserved => "ready",
                (_, true) => "incomplete",
                _ => "disabled",
            };
            let missing = if usable {
                Vec::new()
            } else {
                rules::missing(&facts, &record)
            };
            consuming.push(json!({
                "id": record.id(), "protocol": protocol,
                "peer": record.text("fedPeer"), "state": state,
                "missing": missing,
                "metadata": matches!(record.protocol(), "saml2" | "saml11"),
            }));
        }
        let buttons = self.deps().settings.value_of("federation.loginButtons");
        let view = json!({
            "kind": "index",
            "base": self.arrived.base,
            "loginButtons": buttons.as_bool(),
            "consuming": consuming,
            "asserting": asserting,
            "paths": {
                "login": surface::path("login"),
                "acs": surface::path("acs"),
                "metadata": surface::path("metadata"),
                "slo": surface::path("slo"),
                "backchannel": surface::path("backchannelLogout"),
                "frontchannel": surface::path("frontchannelLogout"),
            },
        });
        Ok(self.pages().view(200, view, "", ""))
    }
}

/// Whether an act waits for the registers' turn, or its request has it: an
/// operation of `/admin-api` does, and would wait for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turns {
    Taken,
    Held,
}

impl Turns {
    // `Door::act()` or `Door::act_in_turn()`.
    fn act<T, E>(
        self,
        shared: &Shared,
        work: impl FnMut(&Arc<LiveDir>) -> Result<T, E>,
        contended: impl FnOnce() -> E,
    ) -> Result<T, E> {
        match self {
            Turns::Taken => shared.door.act(work, contended),
            Turns::Held => shared.door.act_in_turn(work, contended),
        }
    }
}

impl Federation {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let deps = &shared.deps;
        let begin = PendingSignIns {
            sessions: deps.sessions.clone(),
            pending: deps.signin.stores.pending.clone(),
            settings: deps.settings.clone(),
            mechanisms: Arc::new(EveryMechanism),
            homes: deps.signin.homes.clone(),
            random_id: Arc::new(crate::oauth::random_id),
            now_ms: Arc::new(now_ms_f64),
        };
        pages::register_script(deps);
        let stores = Stores::declare(deps);
        let live = shared.deps.live.clone();
        let me = Arc::new_cyclic(|me| Federation {
            me: me.clone(),
            evidence: evidence::Evidence::default(),
            registered: tokio::sync::Notify::new(),
            stores,
            begin,
            browser: BrowserSso::new(shared.clone()),
            pki: OnceLock::new(),
            shared,
            rt: OnceLock::new(),
        });
        live.observed_by(me.clone());
        let port: Arc<dyn sts_logout::ports::FederationSloPort> = me.clone();
        me.shared.deps.logout_federation.set(&port);
        let port: Arc<dyn HomeRealms> = me.clone();
        me.shared.deps.signin.homes.set(&port);
        let own = Arc::downgrade(&me);
        if me.shared.federation.set(own).is_err() {
            tracing::debug!("federation: a second family of one stack");
        }
        me.define_undoing();
        me
    }

    fn enabled(&self) -> bool {
        let settings = &self.shared.deps.settings;
        settings.value_of("federation.enabled").as_bool()
    }

    // A relationship's own row, changed as it stands now. Nothing is written
    // where the change says so with `None`, or where the row is gone.
    fn change<T>(
        &self,
        turns: Turns,
        id: &str,
        mut change: impl FnMut(&mut Record, &str) -> Option<T>,
    ) -> Result<Option<T>, String> {
        let shared = &self.shared;
        let now =
            sts_oauth::consent::ConsentRegister::generalized_time(now_ms_f64());
        turns.act(
            shared,
            |dir| {
                let all = relationships(shared);
                let Some(entry) = entry_of(&all, id) else {
                    return Ok(None);
                };
                let mut record = record_of(entry);
                let Some(done) = change(&mut record, &now) else {
                    return Ok(None);
                };
                admin::write(shared, dir, &record)?;
                Ok(Some(done))
            },
            || "the directory never held still".to_string(),
        )
    }

    // What became of a sign-in, on the relationship's own row.
    fn note(&self, id: &str, change: impl Fn(&mut Record, &str)) {
        let kept = self.change(Turns::Taken, id, |record, now| {
            change(record, now);
            Some(())
        });
        if let Err(why) = kept {
            tracing::error!(
                "{}federation: the register could not record what became of \
                 a sign-in through {id}, and that was ignored: {why}",
                tag(codes::STS_FED_0059)
            );
        }
    }

    // `recordUse()`. The application came with the browser, so a use is
    // counted for one only where a register says it is this partner's.
    fn used(&self, id: &str, user: &str, application: &str) {
        let shared = &self.shared;
        let application = js::trim(application);
        let configured = application.is_empty() || {
            let entry = shared.registers.apps.get(application);
            let all = ports::relationships(shared);
            let all: Vec<_> = all.iter().map(ports::record_of).collect();
            pointers::configured_for(&all, entry.as_ref(), application, id)
                .is_some()
        };
        if !configured {
            tracing::warn!(
                "federation: a sign-in through {id} named the application \
                 \"{application}\", which is NOT configured to authenticate \
                 through it. The sign-in stands, and no use is counted for \
                 the application."
            );
        }
        let application = if configured { application } else { "" };
        let most = self
            .shared
            .deps
            .settings
            .value_of("federation.maxApplicationUse")
            .as_int();
        let most = usize::try_from(most).unwrap_or(0);
        self.note(id, |record, now| {
            usage::signed_in(record, user, application, most, now);
        });
    }

    // `recordFailure()`. A refusal of the 500s takes back what its request
    // wrote, and this is to stay: it is then written for itself.
    fn not_used(
        self: &Arc<Self>,
        rt: &Handle,
        id: &str,
        why: String,
        status: u16,
    ) {
        if status < 500 || !unit::inside() {
            self.note(id, |record, now| usage::refused(record, &why, now));
            return;
        }
        let (me, id) = (self.clone(), id.to_string());
        let one = realm::current();
        let _in = rt.enter();
        unit::background("why a federated sign-in was refused", async move {
            let pool = me.shared.deps.threads.blocking.clone();
            let done = pool.run(move || {
                realm::run_sync(one, || {
                    me.note(&id, |record, now| {
                        usage::refused(record, &why, now);
                    });
                });
            });
            if let Err(e) = done.await {
                tracing::warn!("federation: a refusal was not noted: {e}");
            }
        });
    }

    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: Work,
    ) -> Response {
        let deps = &self.shared.deps;
        deps.oauth.reload_directory();
        deps.oauth.ensure_keys().await;
        let arrived = Arrived::of(deps, &request);
        let address = arrived.address.clone();
        let (me, rt) = (self.clone(), Handle::current());
        let done = self.shared.waiting(address, move || {
            let mut turn = Turn::begun(&me, &rt, arrived);
            turn.request = Some(request);
            let mut response = match work(&mut turn) {
                Ok(response) => response,
                Err(no) => turn.refused(&no),
            };
            let headers = response.headers_mut();
            for line in &turn.out.cookies {
                match HeaderValue::from_str(line) {
                    Ok(line) => {
                        headers.append(header::SET_COOKIE, line);
                    }
                    Err(e) => {
                        tracing::warn!("federation: a cookie was not sent: {e}")
                    }
                }
            }
            headers
                .entry(header::CACHE_CONTROL)
                .or_insert(HeaderValue::from_static("no-store"));
            response
        });
        done.await.unwrap_or_else(|why| {
            tracing::error!(
                "{}federation: a request ended without an answer: {why}",
                tag(codes::STS_FED_0042)
            );
            let mut out = sts_http::html("Internal Server Error".to_string());
            *out.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            sts_http::mark(out, codes::STS_FED_0042)
        })
    }
}

impl Family for Federation {
    fn name(&self) -> &'static str {
        "federation"
    }

    fn opened(&self, services: &Opened) {
        if self.pki.set(services.pki.clone()).is_err() {
            tracing::error!("federation: the authority was opened twice.");
        }
        let kept = Handle::try_current().map(|rt| self.rt.set(rt).is_ok());
        if !kept.unwrap_or(false) {
            tracing::error!("federation: the runtime was not kept.");
        }
    }

    fn jobs(self: Arc<Self>) -> Vec<sts_cluster::schedule::JobSpec> {
        jobs::all(&self)
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.me.upgrade()?.administer(asked)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::get;
        let me = &self;
        let at = |work: Work| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        let one = |name: &str| format!("{}/{{id}}", surface::path(name));
        let none = crate::oauth::unrouted;
        axum::Router::new()
            .route(
                surface::path("base"),
                get(at(|turn| turn.index())).fallback(none),
            )
            .route(&one("login"), get(at(|turn| turn.login())).fallback(none))
            .route(
                &one("acs"),
                get(at(|turn| turn.acs()))
                    .post(at(|turn| turn.acs()))
                    .fallback(none),
            )
            .route(
                &format!(
                    "{}/{{id}}/{{handle}}",
                    surface::path("requestObject")
                ),
                get(at(|turn| turn.request_object())).fallback(none),
            )
            .route(
                &one("metadata"),
                get(at(|turn| turn.metadata())).fallback(none),
            )
            .route(&one("jwks"), get(at(|turn| turn.jwks())).fallback(none))
            .route(
                &one("webfinger"),
                get(at(|turn| turn.webfinger()))
                    .post(at(|turn| turn.webfinger()))
                    .fallback(none),
            )
            .route(
                &one("initiateLogin"),
                get(at(|turn| turn.initiate_login()))
                    .post(at(|turn| turn.initiate_login()))
                    .fallback(none),
            )
            .route(
                &one("atprotoClient"),
                get(at(|turn| turn.atproto_document())).fallback(none),
            )
            .route(
                &one("backchannelLogout"),
                axum::routing::post(at(|turn| turn.back_channel_logout()))
                    .fallback(none),
            )
            .route(
                &one("slo"),
                get(at(|turn| turn.slo()))
                    .post(at(|turn| turn.slo()))
                    .fallback(none),
            )
            .route(
                &one("frontchannelLogout"),
                get(at(|turn| turn.front_channel_logout())).fallback(none),
            )
            .route(
                &one("notifications"),
                axum::routing::post(at(|turn| turn.notified())).fallback(none),
            )
            .route(&one("link"), get(at(|turn| turn.link())).fallback(none))
            .route(
                &one("stepup"),
                get(at(|turn| turn.step_up())).fallback(none),
            )
            .route(
                &one("profile"),
                get(at(|turn| turn.profile()))
                    .post(at(|turn| turn.profile_given()))
                    .fallback(none),
            )
            .route(
                surface::path("fragmentScript"),
                get(|| async { pages::fragment_script() }).fallback(none),
            )
    }
}
