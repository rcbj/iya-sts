// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /authn/spnego` (`kerberos/spnego_authn.ts`): a browser signed in
//! with the Kerberos ticket it presents (RFC 4559).
//!
//! `sts-kdc` negotiates and accepts; this file gives it the realm's two
//! stores, draws the pages and starts the session. The checks are computed
//! on the crypto pool. The read barrier and the commit gate are the HTTP
//! layer's, as for every route.
//!
//! NO RISK IS ASSESSED: this runtime has no risk engine. Where a sign-in's
//! risk has to be decided on, no session is started, as the KDC issues no
//! ticket there (`Policies::refused_on_risk()`).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::Request as HttpRequest;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_authn::ports as authn;
use sts_authn_api::flow::Call;
use sts_core::errors::codes;
use sts_core::realm as ambient;
use sts_core::realm_store::{RealmMap, RealmView, Retain, StoreSpec};
use sts_credentials::totp::encode_uri_component;
use sts_http::error_page::{self, DiagnosticRow, ErrorPageSpec};
use sts_http::express;
use sts_http::i18n::{self, Translator};
use sts_http::shell::{self, ServeOptions};
use sts_kdc::acceptor::{
    self, Acceptor, AcceptorAccount, AcceptorRecords, Answer, Check, Outcome,
    ReplayCache, Router, ServiceTicket,
};
use sts_kdc::factors::factors_for;
use sts_kdc::kdc::ports::KdcFuture;
use sts_kdc::negotiate::{
    Accepts, Door, Names, Negotiator, Pending, PendingStore, Presented, Verdict,
};
use sts_kerberos::spnego::mech_name;

use super::basics::{KdcConfig, KdcRules, SystemRandom, WallClock};
use super::realm::Context;
use super::{on_pool, KerberosFamily};
use crate::family::FamilyDeps;

/// The door's address.
pub const PATH: &str = "/authn/spnego";
/// What started the session, as its record names it.
const VIA: &str = "Kerberos v5 (SPNEGO)";
/// The cookie that carries a step's id where addresses do not.
const STEP_COOKIE: &str = "sts_signin_step";
const CHECKS_CSS: &str = "table{border-collapse:collapse;width:100%;\
    margin:.5rem 0 1rem;font-size:.85em}th,td{border:1px solid #ddd;\
    padding:.35rem .55rem;text-align:left;vertical-align:top}\
    th{background:#f0f0f5}.pass{color:#0b6b4f;font-weight:600;\
    white-space:nowrap}.fail{color:#b00020;font-weight:600;\
    white-space:nowrap}h2{font-size:1em;margin:1.4em 0 .4em}";
const CHOOSER_CSS: &str = "details.language-row{float:right;font-size:.8em;\
    margin:0 0 6px 8px}form.language-chooser select,form.language-chooser \
    button{font-size:1em;padding:2px 6px}form.language-chooser label{margin:\
    0 4px 0 0}";
const PAGE_CSS: &str = "body{font-family:system-ui,-apple-system,\"Segoe UI\",\
    Arial,sans-serif;background:#f4f4f7;margin:0;padding:2rem;color:#222;\
    line-height:1.45}.card{background:#fff;border:1px solid \
    #d5d5dd;border-radius:10px;padding:24px 28px;max-width:52rem;margin:0 \
    auto;box-shadow:0 6px 24px rgba(0,0,0,.08)}h1{font-size:1.3em;margin:0 \
    0 4px;color:#12107c}h2{font-size:1em;margin:1.4em 0 \
    .4em}p.sub{color:#666;font-size:.85em;margin:0 0 \
    18px}table{border-collapse:collapse;width:100%;margin:.5rem 0 \
    1rem;font-size:.85em}th,td{border:1px solid #ddd;padding:.35rem .55rem;\
    text-align:left;vertical-align:top}th{background:#f0f0f5}\
    .pass{color:#0b6b4f;font-weight:600;white-space:nowrap}\
    .fail{color:#b00020;font-weight:600;white-space:nowrap}\
    .err{background:#fdecea;border:1px solid \
    #f5c6c2;color:#b00020;padding:8px 10px;border-radius:5px;font-size:.9em;\
    margin-bottom:12px}.ok{background:#e8f5e9;border:1px solid \
    #a5d6a7;padding:8px 10px;border-radius:5px;font-size:.9em;\
    margin-bottom:12px}pre{background:#f4f4f8;border:1px solid #e2e2ea;\
    border-radius:5px;padding:.6rem;font-size:.75rem;overflow-x:auto;\
    white-space:pre-wrap;word-break:break-all}code{font-family:ui-monospace,\
    SFMono-Regular,Menlo,monospace;font-size:.85em;background:#f4f4f8;\
    padding:.1rem .25rem;border-radius:3px;word-break:break-all}\
    a{color:#12107c}ul{margin:.3em 0;padding-left:1.2em}li{margin:.2em 0}";

/// The realms' two stores, persisted under the names Node reads. A row of
/// either is read and written as one step, under a lock held for that.
pub struct Stores {
    replays: RealmMap<Json>,
    pending: RealmMap<Json>,
    one: Mutex<()>,
}

impl Stores {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(deps: &FamilyDeps) -> Stores {
        let made = |name: &str, field: Option<&'static str>, key, times| {
            let settings = deps.settings.clone();
            let spec = StoreSpec {
                retain: Retain::Age,
                expires_at: Some(Arc::new(move |row: &Json, _: &str| {
                    let at = field.map_or(row, |f| &row[f]).as_f64()?;
                    let ttl = settings.value_of(key).as_int() * times;
                    (at > 0.0 && ttl > 0).then_some(at + ttl as f64)
                })),
                ..StoreSpec::persisted(name)
            };
            RealmMap::new(&deps.lifecycle, &deps.handles, spec)
        };
        Stores {
            replays: made("krb5.replayCache", None, "krb5.clockSkew", 2000),
            pending: made(
                "spnego.pending",
                Some("at"),
                "krb5.spnegoPendingTtlSeconds",
                1000,
            ),
            one: Mutex::default(),
        }
    }

    fn alone(&self) -> MutexGuard<'_, ()> {
        self.one.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One realm's part of them.
struct InRealm<'a> {
    stores: &'a Stores,
    replays: RealmView<Json>,
    pending: RealmView<Json>,
}

impl<'a> InRealm<'a> {
    fn of(stores: &'a Stores, id: &str) -> InRealm<'a> {
        InRealm {
            stores,
            replays: stores.replays.in_realm(id),
            pending: stores.pending.in_realm(id),
        }
    }
}

fn older(at: Option<i64>, now_ms: i64, than_ms: f64) -> bool {
    at.is_none_or(|at| (now_ms - at) as f64 > than_ms)
}

impl ReplayCache for InRealm<'_> {
    fn present(&self, key: &str, seen: acceptor::Seen) -> acceptor::Presented {
        let _one = self.stores.alone();
        self.replays
            .retain(|_, at| !older(at.as_i64(), seen.now_ms, seen.window_ms));
        if self.replays.has(key) {
            return acceptor::Presented::Replayed;
        }
        if self.replays.len() as f64 >= seen.most {
            return acceptor::Presented::Full;
        }
        self.replays.set(key, json!(seen.now_ms));
        acceptor::Presented::Recorded(self.replays.len())
    }

    fn forget(&self, key: &str) {
        self.replays.delete(key);
    }
}

fn pending_row(row: &Json) -> Option<Pending> {
    match serde_json::from_value(row.clone()) {
        Ok(row) => Some(row),
        Err(e) => {
            tracing::warn!(
                "krb5: a negotiation in the store could not be read, so it \
                 is not continued: {e}"
            );
            None
        }
    }
}

impl PendingStore for InRealm<'_> {
    fn prune(&self, now_ms: i64, ttl_ms: f64, most: f64) {
        let _one = self.stores.alone();
        self.pending
            .retain(|_, row| !older(row["at"].as_i64(), now_ms, ttl_ms));
        let keys = self.pending.keys();
        let most = most.max(0.0) as usize;
        for key in keys.iter().take(keys.len().saturating_sub(most)) {
            self.pending.delete(key);
        }
    }

    fn put(&self, key: &str, pending: &Pending) {
        self.pending.set(key, json!(pending));
    }

    fn take(&self, key: &str) -> Option<Pending> {
        let _one = self.stores.alone();
        let row = self.pending.get(key)?;
        self.pending.delete(key);
        pending_row(&row)
    }

    fn all(&self) -> Vec<(String, Pending)> {
        let rows = self.pending.entries().into_iter();
        rows.filter_map(|(key, row)| Some((key, pending_row(&row)?)))
            .collect()
    }
}

impl Router for KerberosFamily {
    fn trust_realm_for(&self, name: &str) -> Option<String> {
        self.principals.contexts.trust_realm_for(name)
    }
}

/// `stats.recordAuthentication()` and `applications.seen()`, for one realm.
struct Accepted<'a> {
    family: &'a KerberosFamily,
    realm: &'a str,
}

impl AcceptorRecords for Accepted<'_> {
    fn accepted(&self, ticket: &ServiceTicket) {
        let family = self.family;
        if ticket.record {
            family.shared.deps.records.record_authentication(
                &json!({
                    "presented": ticket.client, "protocol": "Kerberos v5",
                    "method": ticket.via, "application": ticket.service,
                    "note": ticket.note,
                }),
                None,
            );
        }
        let holder = family.register.service_of(&ticket.service, self.realm);
        let application = match holder.identifier.as_str() {
            "" => &ticket.service,
            found => found,
        };
        let fields = if *application == ticket.service {
            json!({ "krb5ServicePrincipalName": ticket.service })
        } else {
            json!({})
        };
        let seen = json!({
            "identifier": application, "kind": "kerberos-service",
            "protocol": "Kerberos v5", "user": ticket.client,
            "note": format!(
                "a service ticket was accepted for this principal ({})",
                ticket.via
            ),
            "fields": fields,
        });
        family.register.with(|view| {
            view.apps.seen(&seen);
        });
    }
}

/// The acceptor of the ambient realm, or of the realm a ticket is for.
pub(super) struct Behind(pub(super) Arc<KerberosFamily>);

impl Accepts for Behind {
    fn accept<'a>(
        &'a self,
        token: &'a [u8],
        asked: acceptor::Asked<'a>,
    ) -> KdcFuture<'a, Result<Answer, String>> {
        Box::pin(async move {
            let id = match self.0.accept_here(token, &asked).await? {
                Outcome::Answered(answer) => return Ok(answer),
                Outcome::Elsewhere(id) => id,
            };
            let realm =
                self.0.shared.deps.registry.get(&id).ok_or_else(|| {
                    format!("there is no trust realm \"{id}\"")
                })?;
            let asked = acceptor::Asked {
                routed: true,
                ..asked
            };
            let there = self.0.accept_here(token, &asked);
            match Box::pin(ambient::run(realm, there)).await? {
                Outcome::Answered(answer) => Ok(answer),
                Outcome::Elsewhere(id) => {
                    Err(format!("a ticket was routed again, to \"{id}\""))
                }
            }
        })
    }
}

/// A negotiation's verdict, its headers and the names it told.
struct Told {
    verdict: Verdict,
    headers: Vec<(&'static str, String)>,
    names: Names,
}

impl KerberosFamily {
    // `accept()`, in the ambient realm.
    async fn accept_here(
        self: &Arc<Self>,
        token: &[u8],
        asked: &acceptor::Asked<'_>,
    ) -> Result<Outcome, String> {
        let id = ambient::current_id();
        let ctx = self.prepare(&id).await;
        let p = &self.shared.deps;
        let settings = KdcConfig(p.settings.clone());
        let mode = KdcRules(p.mode.clone());
        let database = self.database(&ctx, &mode);
        // `serviceAccount()`: a stored key serves whatever the settings lack.
        let name: Vec<String> =
            ctx.service.spn.split('/').map(String::from).collect();
        let keyed = !ctx.service.spn.is_empty()
            && database.realm.stored_service(&name, "").is_some();
        let account = AcceptorAccount {
            spn: ctx.service.spn.clone(),
            available: ctx.service.available || keyed,
            reason: if keyed {
                String::new()
            } else {
                ctx.service.reason.clone()
            },
        };
        let stores = InRealm::of(&self.spnego, &id);
        let here = Acceptor {
            id: &id,
            realm: &ctx.kerberos.realm,
            serves: &ctx.kerberos.served(),
            service_domains: &ctx.kerberos.service_domains,
            account: &account,
            settings: &settings,
            mode: &mode,
            clock: &WallClock,
            random: &SystemRandom,
            database: &database,
            router: self.as_ref(),
            replays: &stores,
            claims: p.claims.as_ref(),
            records: &Accepted {
                family: self,
                realm: &ctx.kerberos.realm,
            },
        };
        let outcome = here.accept(token, asked).await;
        outcome.map_err(|e| e.message().to_string())
    }

    fn names_of(&self, ctx: &Context) -> Names {
        Names {
            spn: ctx.service.spn.clone(),
            realm: ctx.kerberos.realm.clone(),
            hosts: if self.shared.deps.mode.auto_creates() {
                ctx.kerberos.service_domains.clone()
            } else {
                Vec::new()
            },
        }
    }

    async fn negotiated(
        self: Arc<Self>,
        presented: Presented,
        door: Door,
        secure: bool,
    ) -> Result<Told, String> {
        let id = ambient::current_id();
        let ctx = self.principals.contexts.of(&id);
        let names = self.names_of(&ctx);
        let settings = KdcConfig(self.shared.deps.settings.clone());
        let stores = InRealm::of(&self.spnego, &id);
        let behind = Behind(self.clone());
        let negotiator = Negotiator {
            id: &id,
            names: &names,
            settings: &settings,
            clock: &WallClock,
            random: &SystemRandom,
            acceptor: &behind,
            pending: &stores,
            claims: self.shared.deps.claims.as_ref(),
        };
        let verdict = negotiator
            .negotiate(&presented, &door)
            .await
            .map_err(|e| e.message().to_string())?;
        let headers = negotiator.headers(&verdict, secure);
        Ok(Told {
            verdict,
            headers,
            names,
        })
    }

    /// `handleSignIn()`, and what a fault inside it is answered with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn spnego_sign_in(
        self: Arc<Self>,
        request: HttpRequest,
    ) -> Response {
        let arrived = Arrived::of(&self.shared.deps, &request);
        match self.sign_in(&arrived).await {
            Ok(response) => response,
            Err(why) => {
                tracing::error!("krb5-spnego-authn: unhandled failure: {why}");
                let page = Pages {
                    deps: &self.shared.deps,
                    arrived: &arrived,
                    record: None,
                };
                let t = page.translator("");
                let page = page.error(
                    &t,
                    ErrorPageSpec {
                        status: 500,
                        title: words(&t, "spnego.errorTitle.failed"),
                        message: html(&t, "spnego.refusal.failed"),
                        background: html(&t, "spnego.background.failed"),
                        diagnostics: page.diagnostics(&t, "", "", &why),
                        ..ErrorPageSpec::default()
                    },
                );
                sts_http::mark(page, codes::STS_KRB_0099)
            }
        }
    }

    async fn sign_in(
        self: &Arc<Self>,
        arrived: &Arrived,
    ) -> Result<Response, String> {
        let p = &self.shared.deps;
        let query = sts_mgmt_api::request::parse_query(&arrived.query);
        let step = match query.get("authn").and_then(Json::as_str) {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => arrived.step(p.mode.hides_step_ids()),
        };
        let page = Pages {
            deps: p,
            arrived,
            record: p.signin.pending_for(&step),
        };

        if !p.settings.value_of("krb5.spnegoAuthentication").as_bool() {
            tracing::info!(
                "krb5-spnego-authn: refused a sign-in because \
                 krb5.spnegoAuthentication is off."
            );
            let view = json!({
                "door": "spnego", "kind": "off",
                "setting": "krb5.spnegoAuthentication",
                "pending": page.pending_view(),
            });
            let closed = page.shell(StatusCode::FORBIDDEN, view, None);
            return Ok(sts_http::mark(closed, codes::STS_KRB_0097));
        }
        let mutual_off = match query.get("mutual") {
            Some(Json::Array(all)) => all.len() == 1 && all[0] == "off",
            one => one.is_some_and(|one| one == "off"),
        };
        if mutual_off && !p.mode.opens_test_controls() {
            tracing::info!(
                "krb5-spnego-authn: refused ?mutual=off because the test \
                 controls are closed."
            );
            let view = json!({
                "door": "spnego", "kind": "mutual-closed",
                "pending": page.pending_view(),
            });
            let closed = page.shell(StatusCode::FORBIDDEN, view, None);
            return Ok(sts_http::mark(closed, codes::STS_KRB_0258));
        }

        let door = Door {
            name: PATH.to_string(),
            mutual_off,
            via: "SPNEGO sign-in over HTTP (RFC 4559)".to_string(),
            ..Door::default()
        };
        let presented = Presented {
            authorization: arrived.header("authorization"),
            cookie: arrived.header("cookie"),
            address: arrived.address.clone(),
        };
        let work = self.clone().negotiated(presented, door, arrived.secure);
        let realm = ambient::current();
        let told = on_pool(
            &p.threads.crypto,
            ambient::run(
                realm,
                sts_audit::AuditLog::scope_source(
                    arrived.address.clone(),
                    work,
                ),
            ),
        )
        .await??;
        Ok(self.answered(&page, told))
    }

    // What each verdict is answered with, its headers on every one of them.
    fn answered(self: &Arc<Self>, page: &Pages<'_>, told: Told) -> Response {
        let Told {
            verdict,
            headers,
            names,
        } = &told;
        let mut session = authn::Response::default();
        let status = StatusCode::from_u16(verdict.status)
            .unwrap_or(StatusCode::UNAUTHORIZED);
        for (_, line) in headers.iter().filter(|(n, _)| *n == "Set-Cookie") {
            session.append_cookie(line.clone());
        }
        let mut response = if verdict.ok() && !verdict.mutual_off {
            self.start(page, verdict, names, &mut session)
        } else if verdict.ok() {
            let client = verdict.client.as_deref().unwrap_or("");
            tracing::info!(
                "krb5-spnego-authn: accepted {client} and withheld the \
                 AP-REP. No session was started."
            );
            let view = json!({
                "door": "spnego", "kind": "withheld", "principal": client,
                "pending": page.pending_view(),
            });
            page.shell(status, view, None)
        } else if verdict.code == sts_kdc::negotiate::Code::NoAuthorization {
            let view = json!({
                "door": "spnego", "kind": "challenge",
                "pending": page.pending_view(),
                "spn": names.spn, "realm": names.realm, "hosts": names.hosts,
                "checks": verdict.checks,
            });
            page.shell(status, view, None)
        } else if verdict.code.terminal() {
            if let Some(client) = &verdict.client {
                self.record_refused(&json!({
                    "presented": client,
                    "method": "service ticket over SPNEGO",
                    "code": verdict.error_code.map(|c| c.to_string()),
                    "note": verdict.code.as_str(), "channel": "http",
                }));
            }
            page.refusal(status, verdict)
        } else {
            page.waiting(status, verdict)
        };
        let held = response.headers_mut();
        for (name, value) in headers {
            if *name == "Set-Cookie" {
                continue;
            }
            put(held, name, value, true);
        }
        for line in &session.cookies {
            put(held, "Set-Cookie", line, false);
        }
        match verdict.error_code {
            Some(code) => sts_http::mark(response, code),
            None => response,
        }
    }

    // An accepted ticket: a session for whoever it names.
    fn start(
        &self,
        page: &Pages<'_>,
        verdict: &Verdict,
        names: &Names,
        response: &mut authn::Response,
    ) -> Response {
        let p = &self.shared.deps;
        let client = verdict.client.as_deref().unwrap_or("");
        // Only this realm's own names lose their realm.
        let (username, own) = match client.rsplit_once('@') {
            Some((name, realm)) if !name.is_empty() => {
                let own = realm == names.realm;
                (if own { name } else { client }, own)
            }
            _ => (client, false),
        };
        let factors = factors_for(
            &verdict.ticket_flags,
            &verdict.auth_indicators,
            own,
            "Kerberos ticket over SPNEGO",
        );
        let application = page.record_text("application");
        let flags = match verdict.ticket_flags.join(", ") {
            none if none.is_empty() => "none".to_string(),
            flags => flags,
        };
        let completes = match &page.record {
            Some(_) => format!(
                " The request it completes is a {} one{}.",
                match page.record_text("protocol") {
                    none if none.is_empty() => "unnamed".to_string(),
                    protocol => protocol,
                },
                if application.is_empty() {
                    String::new()
                } else {
                    format!(" for \"{application}\"")
                }
            ),
            None => " Nothing was interrupted; this door was used directly."
                .to_string(),
        };
        let detail = json!({
            "credential": { "kind": "kerberos" },
            "application": application,
            "presented": client,
            "protocol": "Kerberos v5",
            "method": factors.method,
            "note": format!(
                "A Kerberos service ticket for {}@{} was accepted over \
                 SPNEGO and a browser session was started for the principal \
                 inside it. This is the one sign-in in this service that \
                 rests on a credential it genuinely verified — every other \
                 one takes the name it is given. Ticket flags: {flags}.\
                 {completes}",
                names.spn, names.realm
            ),
            "summary": format!(
                "{username} was signed in with a Kerberos ticket over SPNEGO"
            ),
        });
        let mut detail = detail.as_object().cloned().unwrap_or_default();
        let request = page.arrived.session_request();
        let risk = self.policies.refused_on_risk(client);
        let session = if let Some(refused) = risk {
            p.audit.audit(&json!({
                "action": "session.refuse", "actor": username,
                "errorCode": refused.error_code.to_string(),
                "protocol": VIA, "channel": "http", "target": "",
                "summary": format!(
                    "a session for {username} was refused on risk at the \
                     {VIA} door"
                ),
                "detail": {
                    "application": application, "method": factors.method,
                    "why": "no risk engine is there to assess it",
                },
            }));
            None
        } else {
            p.sessions.start_session(
                response,
                username,
                &factors.amr,
                factors.acr,
                VIA,
                &mut detail,
                Some(&request),
            )
        };
        let Some(session) = session else {
            tracing::info!(
                "krb5-spnego-authn: the issuance policy refused a session \
                 for {username} after a valid ticket from {client}."
            );
            let t = page.translator(username);
            let why = format!(
                "the issuance policy refused a session for {username} after \
                 a valid ticket from {client}"
            );
            let refused = page.error(
                &t,
                ErrorPageSpec {
                    status: 403,
                    title: words(&t, "spnego.errorTitle.policy"),
                    message: html(&t, "spnego.refusal.policy"),
                    background: html(&t, "spnego.background.policy"),
                    diagnostics: page.diagnostics(&t, client, "policy", &why),
                    ..ErrorPageSpec::default()
                },
            );
            return sts_http::mark(refused, codes::STS_KRB_0098);
        };
        let mechanism = mech_name(verdict.selected.as_deref().unwrap_or(""));
        tracing::info!(
            "krb5-spnego-authn: {username} signed in as {client} over \
             {mechanism}{}{}. amr [{}], acr \"{}\".",
            if verdict.mic_verified {
                ", mechListMIC verified"
            } else {
                ""
            },
            if verdict.raw_kerberos {
                " (a bare Kerberos token, no negotiation)"
            } else {
                ""
            },
            factors.amr.join(","),
            factors.acr
        );
        if let Some(record) = &page.record {
            return self.complete(page, record, response, &request);
        }
        let view = json!({
            "door": "spnego", "kind": "signed-in",
            "username": username, "principal": client,
            "session": session["id"], "subject": session["user"]["sub"],
            "flags": verdict.ticket_flags,
            "indicators": verdict.auth_indicators,
            "amr": factors.amr, "acr": factors.acr,
            "mechanism": mechanism,
            "bare": verdict.raw_kerberos, "mic": verdict.mic_verified,
            "checks": verdict.checks,
        });
        page.shell(StatusCode::OK, view, Some(username))
    }

    // `completeAuthentication()`: back to whoever was waiting for a sign-in.
    fn complete(
        &self,
        page: &Pages<'_>,
        record: &Json,
        response: &authn::Response,
        request: &authn::Request,
    ) -> Response {
        let signin = &self.shared.deps.signin;
        let id = record["id"].as_str().unwrap_or("");
        signin.stores.pending.delete(id);
        let target = self.shared.deps.sessions.ticketed_return(
            response,
            id,
            &page.record_text("returnTo"),
        );
        let call = Call {
            request: request.clone(),
            base: page.arrived.base.clone(),
            prefix: page.arrived.prefix.clone(),
        };
        let location = signin.location_of(&call, &target);
        sts_http::redirect_with(StatusCode::SEE_OTHER, &location)
    }
}

fn put(headers: &mut HeaderMap, name: &str, value: &str, alone: bool) {
    let made = HeaderName::try_from(name)
        .map_err(|e| e.to_string())
        .and_then(|name| {
            HeaderValue::from_str(value)
                .map(|value| (name, value))
                .map_err(|e| e.to_string())
        });
    match made {
        Ok((name, value)) if alone => {
            headers.insert(name, value);
        }
        Ok((name, value)) => {
            headers.append(name, value);
        }
        Err(e) => tracing::warn!(
            "krb5-spnego-authn: the header {name} was not sent: {e}"
        ),
    }
}

/// A request to the door, as it is read here.
struct Arrived {
    headers: HeaderMap,
    query: String,
    address: String,
    /// The realm's base address, and its prefix.
    base: String,
    prefix: String,
    /// It came over TLS, as far as this service is told.
    secure: bool,
}

impl Arrived {
    fn of(deps: &FamilyDeps, request: &HttpRequest) -> Arrived {
        let extensions = request.extensions();
        let over_tls =
            extensions.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = extensions.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let prefix = deps.registry.current_prefix();
        let forwarded = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .filter(|_| deps.settings.value_of("global.trustProxy").as_bool());
        Arrived {
            query: request.uri().query().unwrap_or("").to_string(),
            address: deps.http.client_address_of(&headers, peer.as_ref()),
            base: sts_authn_api::router::base_of(
                &deps.settings,
                &headers,
                over_tls,
                &prefix,
            ),
            prefix,
            secure: forwarded.map_or(over_tls, |scheme| scheme == "https"),
            headers,
        }
    }

    // A header's bytes as Node reads them, one character each.
    fn header(&self, name: &str) -> String {
        self.headers.get(name).map_or_else(String::new, |value| {
            value.as_bytes().iter().copied().map(char::from).collect()
        })
    }

    // The address it was asked at, below the realm's prefix.
    fn url(&self) -> String {
        match self.query.as_str() {
            "" => PATH.to_string(),
            query => format!("{PATH}?{query}"),
        }
    }

    // `StepAddress.stepOfCookie()`.
    fn step(&self, hidden: bool) -> String {
        if !hidden {
            return String::new();
        }
        let cookie = self.header("cookie");
        cookie
            .split(';')
            .filter_map(|one| one.trim().split_once('='))
            .find(|(name, _)| *name == STEP_COOKIE)
            .and_then(|(_, id)| sts_http::cors::percent_decode_strict(id))
            .unwrap_or_default()
    }

    fn session_request(&self) -> authn::Request {
        let request = authn::Request {
            cookie: self.header("cookie"),
            user_agent: self.header("user-agent"),
            address: self.address.clone(),
            url: self.url(),
            ..authn::Request::default()
        };
        request.accounts.lock().response_open = true;
        request
    }
}

/// `helpers.xmlEscape()`: an apostrophe is `&apos;`.
fn escape(text: &str) -> String {
    express::escape_html(text).replace("&#39;", "&apos;")
}

fn html(t: &Translator<'_>, key: &str) -> String {
    error_page::html(t, key, &[])
}

fn words(t: &Translator<'_>, key: &str) -> String {
    error_page::text(t, key, &[])
}

/// The door's pages, for one request and the sign-in it was sent from.
struct Pages<'a> {
    deps: &'a FamilyDeps,
    arrived: &'a Arrived,
    record: Option<Json>,
}

impl Pages<'_> {
    fn record_text(&self, name: &str) -> String {
        let value = self.record.as_ref().and_then(|r| r[name].as_str());
        value.unwrap_or("").to_string()
    }

    // `pendingView()`.
    fn pending_view(&self) -> Json {
        self.record.as_ref().map_or(Json::Null, |_| {
            json!({
                "id": self.record_text("id"),
                "protocol": self.record_text("protocol"),
                "application": self.record_text("application"),
            })
        })
    }

    // `sendShell()`. `person` is who just signed in.
    fn shell(
        &self,
        status: StatusCode,
        view: Json,
        person: Option<&str>,
    ) -> Response {
        let mut state = json!({ "view": view });
        let ui_locales = self.record_text("uiLocales");
        if person.is_none() && !ui_locales.is_empty() {
            state["uiLocales"] = json!(ui_locales);
        }
        let own = person
            .and_then(|who| self.deps.signin.facts.preferred_language_of(who));
        if let Some(own) = own {
            state["preferredLanguage"] = own;
        }
        let drawn = self.deps.surfaces.shells().spnego(
            &self.arrived.headers,
            &state,
            &self.record_text("application"),
            person.unwrap_or(""),
        );
        let options = ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..ServeOptions::default()
        };
        let mut sent = shell::serve(&self.arrived.headers, drawn, &options);
        *sent.status_mut() = status;
        sent
    }

    // `PageLocale.forPage()`.
    fn translator(&self, person: &str) -> Translator<'_> {
        let surfaces = &self.deps.surfaces.shells().surfaces;
        let own = (!person.is_empty())
            .then(|| self.deps.signin.facts.preferred_language_of(person))
            .flatten()
            .map(|own| {
                let value = own["value"].as_str().unwrap_or("").to_string();
                (value, own["populated"] == true)
            });
        let wanted = i18n::preferences(&i18n::Preferences {
            ui_locales: self.record_text("uiLocales"),
            own,
            chooser: shell::cookie_of(&self.arrived.headers, "sts_lang"),
            accept_language: self.arrived.header("accept-language"),
        });
        let last = surfaces
            .locales
            .default_locale_for(&self.record_text("application"), person);
        surfaces.catalogs.translator(&wanted, &last)
    }

    // `ErrorPage.send()`, with this request's own address to come back to.
    fn error(&self, t: &Translator<'_>, mut spec: ErrorPageSpec) -> Response {
        let surfaces = &self.deps.surfaces.shells().surfaces;
        let here = format!("{}{}", self.arrived.prefix, self.arrived.url());
        spec.chooser = error_page::chooser(t, &surfaces.catalogs, &here);
        let drawn = error_page::document(
            t,
            &spec,
            sts_http::call_log::reserve_incident(),
            &error_page::iso_now(),
            &self.arrived.prefix,
            &sts_http::footer::facts(&surfaces.version),
        );
        page_of(
            StatusCode::from_u16(spec.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            drawn,
        )
    }

    // `refusalDiagnostics()`.
    fn diagnostics(
        &self,
        t: &Translator<'_>,
        principal: &str,
        outcome: &str,
        detail: &str,
    ) -> Vec<DiagnosticRow> {
        let application = self.record_text("application");
        [
            ("errorPages.applicationName", application.as_str()),
            ("errorPages.principal", principal),
            ("errorPages.outcome", outcome),
            ("errorPages.detail", detail),
        ]
        .into_iter()
        .map(|(label, value)| DiagnosticRow {
            label: words(t, label),
            value: value.to_string(),
        })
        .collect()
    }

    // `fallbackHtml()`: the way back to the sign-in screen.
    fn fallback(&self, t: &Translator<'_>) -> String {
        if self.record.is_none() {
            let none = html(t, "spnego.fallback.none");
            return format!("<p class=\"sub\">{none}</p>");
        }
        let protocol = self.record_text("protocol");
        let application = self.record_text("application");
        format!(
            "<p><a href=\"/authn/login?authn={}\">{}</a> {}</p>\
             <p class=\"sub\">{}{}</p>",
            encode_uri_component(&self.record_text("id")),
            html(t, "spnego.fallback.instead"),
            html(t, "spnego.fallback.stillWaiting"),
            error_page::html(
                t,
                "spnego.fallback.signingInFor",
                &[("protocol", &protocol)]
            ),
            if application.is_empty() {
                String::new()
            } else {
                format!(" &middot; <code>{}</code>", escape(&application))
            }
        )
    }

    // `sendRefusal()`.
    fn refusal(&self, status: StatusCode, verdict: &Verdict) -> Response {
        let t = self.translator("");
        let labels = ["check", "result", "detail", "passed", "failed"]
            .map(|name| html(&t, &format!("spnego.checks.{name}")));
        let table = verdict.checks.as_ref().map(|checks| {
            format!(
                "<h2>{}</h2>{}",
                html(&t, "spnego.checked"),
                checks_table(checks, &labels)
            )
        });
        let code = verdict.code.as_str();
        self.error(
            &t,
            ErrorPageSpec {
                status: status.as_u16(),
                title: words(&t, "spnego.errorTitle.refused"),
                message: error_page::sentence(
                    &t,
                    &[
                        format!("spnego.refusal.{code}"),
                        "spnego.refusal.general".to_string(),
                    ],
                    &[],
                ),
                after: format!(
                    "{}{}",
                    table.unwrap_or_default(),
                    self.fallback(&t)
                ),
                background: html(&t, "spnego.background.refused"),
                diagnostics: self.diagnostics(
                    &t,
                    verdict.client.as_deref().unwrap_or(""),
                    code,
                    &verdict.reason,
                ),
                extra_head: format!("<style>{CHECKS_CSS}</style>"),
                ..ErrorPageSpec::default()
            },
        )
    }

    // The round that is not the last: a client answers it, not a person.
    fn waiting(&self, status: StatusCode, verdict: &Verdict) -> Response {
        let t = self.translator("");
        let surfaces = &self.deps.surfaces.shells().surfaces;
        let mut here = format!("{}{PATH}", self.arrived.prefix);
        if self.record.is_some() && !self.deps.mode.hides_step_ids() {
            here.push_str("?authn=");
            here.push_str(&encode_uri_component(&self.record_text("id")));
        }
        let english =
            ["Check", "Result", "Detail", "passed", "FAILED"].map(String::from);
        let table = verdict.checks.as_ref().map(|checks| {
            format!(
                "<h2>{}</h2>{}",
                html(&t, "spnego.checked"),
                checks_table(checks, &english)
            )
        });
        let drawn = format!(
            "<!DOCTYPE html>\n<html{}><head><meta charset=\"utf-8\"><meta \
             name=\"viewport\" content=\"width=device-width, \
             initial-scale=1\"><title>{}</title><style>{PAGE_CSS}\
             {CHOOSER_CSS}{}</style></head><body><div class=\"card\">{}\
             <h1>{}</h1><div class=\"ok\">{}</div><p>{}</p>{}{}</div></body>\
             </html>\n",
            error_page::html_attributes(&t),
            escape(&words(&t, "spnego.waiting.title")),
            error_page::ROW_CSS,
            error_page::chooser(&t, &surfaces.catalogs, &here),
            html(&t, "spnego.waiting.heading"),
            escape(&verdict.reason),
            html(&t, "spnego.waiting.note"),
            table.unwrap_or_default(),
            self.fallback(&t),
        );
        page_of(status, drawn)
    }
}

fn page_of(status: StatusCode, drawn: String) -> Response {
    let mut sent = sts_http::html(drawn);
    *sent.status_mut() = status;
    put(sent.headers_mut(), "Cache-Control", "no-store", true);
    sent
}

// `checksTable()`; the labels are check, result, detail, passed, failed.
fn checks_table(checks: &[Check], labels: &[String; 5]) -> String {
    let [check, result, detail, passed, failed] = labels;
    let rows: String = checks
        .iter()
        .map(|one| {
            let (class, said) = if one.ok {
                ("pass", passed)
            } else {
                ("fail", failed)
            };
            format!(
                "<tr><td>{}</td><td class=\"{class}\">{said}</td><td>{}</td>\
                 </tr>",
                escape(&one.name),
                escape(one.detail.as_deref().unwrap_or(""))
            )
        })
        .collect();
    format!(
        "<table><tr><th>{check}</th><th>{result}</th><th>{detail}</th></tr>\
         {rows}</table>"
    )
}
