// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BROWSER HALF OF A SIGN-IN PROTOCOL: what SAML 2.0, SAML 1.1 and
//! WS-Federation ask of the central sign-in service, and the pages all three
//! draw. A protocol keeps no session and signs nobody in: it asks who this
//! browser is, sends it to the sign-in screen, and may ask it to agree
//! (`common/sso_consent.ts`).
//!
//! THE LEAVING NOTICE is here too (`common/redirect_notice.ts`, #2982): a
//! browser about to be sent off this service is asked first, where the
//! setting says so, and `POST /authn/leaving` is its Continue.

use std::future::Future;
use std::sync::Arc;

use axum::extract::Request as HttpRequest;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use serde_json::{json, Value as Json};
use std::sync::{Mutex, PoisonError};
use sts_authn::ports::{Request, Response as SessionResponse};
use sts_authn_api::door::SESSION_COOKIE;
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_http::error_page::{self, DiagnosticRow, ErrorPageSpec};
use sts_http::i18n::{self, Translator};
use sts_oauth::client_auth::PeerCertificate;
use sts_oauth::signin::Begin;
use sts_saml::model::escape;
use url::Url;

use crate::family::{FamilyDeps, Shared};
use crate::family_oid4vc::{answer, plain};

const HTML: &str = "text/html";
const NOTICE: &str = "security.protocolLeavingNotice";
const REMEMBER: &str = "security.leavingNoticeRemember";
const CONTINUE_PATH: &str = "/authn/leaving";
const TICKET_PURPOSE: &str = "sts-leaving-continue";
/// `CommonProperties.LEAVING_REMEMBER_CAP`.
const REMEMBER_CAP: usize = 32;
/// `CommonProperties.LEAVING_TICKET_TTL_S`.
const TICKET_TTL_S: i64 = 300;
const NOTICE_STYLE: &str = "body{font-family:system-ui,sans-serif;\
    margin:2rem;max-width:40rem;color:#222}code{font-family:\
    ui-monospace,Menlo,monospace;font-size:.85rem;background:#f4f4f8;\
    padding:.1rem .25rem;border-radius:3px;word-break:break-all}\
    a{margin-right:1rem}button{font:inherit;padding:.4rem .9rem;\
    margin-right:1rem}";
/// `consent.SSO_SIGN_IN_SCOPE`.
const SIGN_IN_SCOPE: &str = "urn:iya-sts:scope:sign-in";

/// A browser's request, and the session cookies its answer sets.
pub struct Visit {
    pub method: String,
    pub path: String,
    /// As it arrived, a spent account ticket taken off.
    pub query: String,
    /// What a detached signature was made over: never touched.
    pub raw_query: String,
    /// The realm's segment.
    pub prefix: String,
    /// `baseUrlOf(req)`, the realm's prefix included.
    pub base: String,
    pub headers: HeaderMap,
    pub body: String,
    /// The certificate the client proved it holds, where a family asked
    /// for it: a back channel's caller.
    pub client: Option<PeerCertificate>,
    /// The request as the session core reads it.
    pub request: Request,
    own_origins: Vec<String>,
    cookies: Mutex<Vec<String>>,
}

impl Visit {
    /// A header's text, '' for none.
    // A hot path, a header read: no span.
    pub fn header(&self, name: &str) -> &str {
        let held = self.headers.get(name);
        held.and_then(|v| v.to_str().ok()).unwrap_or("")
    }

    /// `req.originalUrl`, which a sign-in comes back to.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn original_url(&self) -> String {
        format!("{}{}", self.prefix, self.request.url)
    }

    /// The parameters of the query and, of a POST, the form: a form's wins
    /// (`ProtocolRepeats.merged()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn params(&self) -> Vec<(String, String)> {
        let mut out = sts_oauth::js::form_decode(&self.query);
        if self.method == "POST" {
            for (name, value) in sts_oauth::js::form_decode(&self.body) {
                out.retain(|(held, _)| *held != name);
                out.push((name, value));
            }
        }
        out
    }

    /// `ProtocolRepeats.refusedOf(req)`: the parameter given twice, in the
    /// query, in the form, or in both.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn repeated(&self) -> Option<String> {
        let mut names = sts_oauth::js::form_decode(&self.query);
        let kind = self.header("content-type").to_ascii_lowercase();
        if self.method == "POST" && !kind.contains("json") {
            names.extend(sts_oauth::js::form_decode(&self.body));
        }
        let mut seen = std::collections::HashSet::new();
        names
            .into_iter()
            .map(|(name, _)| name)
            .find(|name| !seen.insert(name.clone()))
    }

    /// The answer with the cookies the session core wrote on the way.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish(&self, mut response: Response) -> Response {
        let mut lines: Vec<String> = self
            .cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect();
        lines.append(&mut self.request.accounts.lock().appended);
        for line in lines {
            if let Ok(value) = HeaderValue::from_str(&line) {
                response.headers_mut().append(SET_COOKIE, value);
            }
        }
        response
    }

    /// Cookies a sign-out wrote.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keep(&self, response: SessionResponse) {
        self.cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(response.cookies);
    }

    // `RedirectNotice.browserDocument()`.
    fn is_document(&self) -> bool {
        let dest = self.header("sec-fetch-dest").to_ascii_lowercase();
        let mode = self.header("sec-fetch-mode").to_ascii_lowercase();
        dest == "document" || (mode == "navigate" && dest.is_empty())
    }
}

/// What a page says of a refusal: `samlErrors.*`, `wsfedErrors.*`.
pub struct Refused<'a> {
    pub status: u16,
    pub code: Option<ErrorCode>,
    /// The catalog's namespace.
    pub namespace: &'a str,
    /// The key of the heading, after `<namespace>.title.`; '' for a
    /// namespace with one, which is at `<namespace>.title` itself. So with
    /// an empty key of `background`.
    pub title: &'a str,
    /// Keys tried after `<namespace>.refusal.`, before the code's own.
    pub page_key: &'a str,
    /// What the sentence may name.
    pub params: &'a [(&'a str, &'a str)],
    /// Translated HTML drawn collapsed, by key; one the catalog does not
    /// hold is left out.
    pub background: Vec<String>,
    /// The labels' keys, under `errorPages.` unless the key names its own
    /// namespace, and the values.
    pub diagnostics: Vec<(&'a str, String)>,
}

/// `SsoConsent.check()`'s answer.
pub enum Agreement {
    Given,
    /// The scopes still to ask for.
    Ask(Vec<Json>),
    /// Passive, or declined; and why.
    Refused {
        passive: bool,
        why: &'static str,
    },
}

/// The question [`BrowserSso::agreement`] answers.
pub struct Asking<'a> {
    pub application: &'a str,
    pub username: &'a str,
    /// The setting that turns it on, `saml2.ssoConsent`.
    pub setting: &'a str,
    pub denied: bool,
    pub passive: bool,
}

/// The browser half, over the sign-in service.
pub struct BrowserSso {
    shared: Arc<Shared>,
}

/// `LeavingNotice.originOf()`: '' where the text is no URL with an origin.
fn origin_of(text: &str) -> String {
    match Url::parse(text.trim()).map(|u| u.origin()) {
        Ok(origin) if origin.is_tuple() => {
            origin.ascii_serialization().to_lowercase()
        }
        _ => String::new(),
    }
}

/// `RedirectNotice.originKey()`: a web origin, or ''.
fn origin_key(text: &str) -> String {
    let origin = origin_of(text);
    if origin.starts_with("https://") || origin.starts_with("http://") {
        origin
    } else {
        String::new()
    }
}

/// `RedirectNotice.schemeOf()`.
fn scheme_of(raw: &str) -> &str {
    let slash = raw.find(['/', '?', '#']).unwrap_or(raw.len());
    match raw.find(':') {
        Some(colon) if colon > 0 && colon < slash => &raw[..colon],
        _ => "",
    }
}

/// `RedirectNotice.continueHref()`: the address a Continue may carry, or ''
/// for one that would run a script.
fn continue_href(url: &str) -> String {
    let raw = url.trim_start_matches(|c| c <= ' ');
    let is_unsafe = |scheme: &str| {
        ["javascript", "data", "vbscript"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    };
    if raw.is_empty() || is_unsafe(scheme_of(raw)) {
        return String::new();
    }
    match Url::parse(raw) {
        Ok(parsed) if is_unsafe(parsed.scheme()) => String::new(),
        Err(_) if !scheme_of(raw).is_empty() => String::new(),
        _ => raw.to_string(),
    }
}

/// `RedirectNotice.cleanRemembered()`: the newest origins, each once.
fn clean_remembered(list: &Json) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in list.as_array().into_iter().flatten() {
        let Some(one) = one.as_str() else { continue };
        if !one.is_empty()
            && origin_key(one) == one
            && !out.iter().any(|held| held == one)
        {
            out.push(one.to_string());
        }
    }
    let extra = out.len().saturating_sub(REMEMBER_CAP);
    out.split_off(extra)
}

fn mac(
    key: &str,
    realm: &str,
    sid: &str,
    payload: &str,
) -> Result<String, String> {
    let said = format!("{TICKET_PURPOSE}\n{realm}\n{sid}\n{payload}");
    sts_crypto::raw_sig::hmac_sha256(key.as_bytes(), said.as_bytes())
        .map(|m| sts_crypto::b64::encode(&m))
        .map_err(|e| e.to_string())
}

/// A held hop's Continue, for the session it was drawn for.
fn ticket_for(
    key: &str,
    realm: &str,
    sid: &str,
    href: &str,
    kind: &str,
    now_s: i64,
) -> Result<String, String> {
    let body = json!({ "d": href, "k": kind, "e": now_s + TICKET_TTL_S });
    let payload = sts_crypto::b64::encode(body.to_string().as_bytes());
    let mac = mac(key, realm, sid, &payload)?;
    Ok(format!("{payload}.{mac}"))
}

/// `RedirectNotice.readTicket()`: the address and `go` or `post`.
fn read_ticket(
    key: &str,
    realm: &str,
    sid: &str,
    ticket: &str,
    now_ms: i64,
) -> Option<(String, String)> {
    if ticket.len() > 65_536 {
        return None;
    }
    let (payload, given) = ticket.split_once('.')?;
    let made = mac(key, realm, sid, payload).ok()?;
    if payload.is_empty()
        || !sts_crypto::secrets::constant_time_equals(
            given.as_bytes(),
            made.as_bytes(),
        )
    {
        return None;
    }
    let body =
        sts_crypto::b64::decode_strict(payload, "a leaving ticket").ok()?;
    let body: Json = serde_json::from_slice(&body).ok()?;
    let href = continue_href(body["d"].as_str()?);
    let kind = body["k"].as_str()?;
    let live = body["e"].as_i64()? * 1000 > now_ms;
    (live && !origin_key(&href).is_empty() && matches!(kind, "go" | "post"))
        .then(|| (href, kind.to_string()))
}

impl BrowserSso {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(shared: Arc<Shared>) -> BrowserSso {
        BrowserSso { shared }
    }

    fn deps(&self) -> &FamilyDeps {
        &self.shared.deps
    }

    fn on(&self, key: &str) -> bool {
        self.deps().settings.value_of(key).as_bool()
    }

    /// `POST /authn/leaving`, the notice's Continue. One of the browser
    /// protocols' families mounts it, once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn router(self: &Arc<Self>) -> axum::Router {
        let me = self.clone();
        axum::Router::new().route(
            CONTINUE_PATH,
            axum::routing::post(move |request: HttpRequest| {
                let me = me.clone();
                async move {
                    let visit = me.visit(&request).await;
                    visit.finish(me.continued(&visit))
                }
            })
            .fallback(crate::oauth::unrouted),
        )
    }

    /// The request, with nothing done about its session yet but that the
    /// account chosen for it is the one it is read as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn visit<'a>(
        &'a self,
        request: &HttpRequest,
    ) -> impl Future<Output = Visit> + Send + 'a {
        // Read before anything is waited for: a request's body cannot be
        // held across a wait.
        let mut visit = self.passing(request);
        async move {
            let sessions = &self.deps().sessions;
            sessions.spend_account_ticket(&mut visit.request).await;
            let query = visit.request.url.split_once('?').map(|(_, q)| q);
            visit.query = query.unwrap_or_default().to_string();
            visit
        }
    }

    /// A request that is only sent on: the ticket of a chosen account it may
    /// carry is for another address, and is not spent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn passing(&self, request: &HttpRequest) -> Visit {
        let http = &self.deps().http;
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let prefix = http.registry().current_prefix();
        let path = request.uri().path().to_string();
        let raw_query = request.uri().query().unwrap_or("").to_string();
        let url = match request.uri().query() {
            Some(q) => format!("{path}?{q}"),
            None => path.clone(),
        };
        let text = |name: &str| {
            let held = headers.get(name).and_then(|v| v.to_str().ok());
            held.unwrap_or("").to_string()
        };
        let session = Request {
            cookie: text("cookie"),
            user_agent: text("user-agent"),
            skipped: text("secure-session-skipped"),
            address: http.client_address_of(&headers, peer.as_ref()),
            url,
            ..Request::default()
        };
        session.accounts.lock().response_open = true;
        Visit {
            method: request.method().to_string(),
            query: raw_query.clone(),
            path,
            raw_query,
            base: sts_authn_api::router::base_of(
                &self.deps().settings,
                &headers,
                over_tls,
                &prefix,
            ),
            prefix,
            body: found
                .get::<sts_http::body::ParsedBody>()
                .and_then(|b| b.text.clone())
                .unwrap_or_default(),
            own_origins: http.own_origins(&headers, peer.as_ref(), over_tls),
            request: session,
            client: None,
            headers,
            cookies: Mutex::new(Vec::new()),
        }
    }

    /// AN ARRIVAL PATH (`ARRIVAL_PATHS`): a browser with no session is given
    /// an arrival session, which the sign-in it is sent to binds its step
    /// to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn arrive(&self, visit: &Visit) {
        let sessions = &self.deps().sessions;
        sessions.touch_arrival_session(&visit.request);
        let held =
            sessions.cookie_session(Some(&visit.request), SESSION_COOKIE);
        if held.is_some() {
            return;
        }
        let mut out = SessionResponse::default();
        let made =
            sessions.start_arrival_session(&visit.request, &mut out, "arrival");
        if made.is_none() {
            tracing::debug!("browser sso: no arrival session was started.");
        }
        visit.keep(out);
    }

    /// `sessionOf(req)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn session(&self, visit: &Visit) -> Option<Json> {
        self.deps().sessions.session_of(&visit.request, false)
    }

    /// `beginAuthentication(opts, req)`: where the sign-in screen is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn begin(
        &self,
        begin: &Begin,
        visit: &Visit,
    ) -> Result<String, String> {
        self.deps()
            .oauth
            .authorize
            .hand_off
            .begin_authentication(begin, &visit.request)
    }

    /// `SsoConsent.check()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn agreement(&self, asking: &Asking<'_>) -> Agreement {
        let on = self
            .shared
            .registers
            .apps
            .setting_for(asking.application, asking.setting)
            == true;
        if asking.application.is_empty() || asking.username.is_empty() || !on {
            return Agreement::Given;
        }
        if asking.denied {
            return Agreement::Refused {
                passive: false,
                why: "The person declined to sign in to this application.",
            };
        }
        let held = self.deps().oauth.consent.register.outstanding(
            asking.username,
            asking.application,
            SIGN_IN_SCOPE,
            false,
            false,
        );
        if held.outstanding.is_empty() {
            Agreement::Given
        } else if asking.passive {
            Agreement::Refused {
                passive: true,
                why: "The person has not yet agreed to sign in to this \
                      application, and a passive request cannot ask them.",
            }
        } else {
            Agreement::Ask(held.outstanding)
        }
    }

    /// `SsoConsent.begin()`: where the consent screen is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ask_agreement(
        &self,
        application: &str,
        username: &str,
        scopes: &[Json],
        return_to: &str,
        protocol: &str,
        details: Json,
    ) -> Result<String, String> {
        let entry = self.shared.registers.apps.get(application);
        let name = entry
            .as_ref()
            .and_then(|a| a["name"].as_str())
            .filter(|n| !n.is_empty())
            .unwrap_or(application);
        self.deps().oauth.consent.begin(&json!({
            "returnTo": return_to,
            "username": username,
            "clientId": application,
            "clientName": name,
            "scopes": scopes,
            "already": [],
            "protocol": protocol,
            "details": details,
        }))
    }

    /// `PageLocale.translatorFor(req)`, handed to `draw`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn translated<T>(
        &self,
        visit: &Visit,
        draw: impl FnOnce(&Translator<'_>) -> T,
    ) -> T {
        let chooser =
            sts_authn::cookie::cookie_value(&visit.request.cookie, "sts_lang");
        let wanted = i18n::preferences(&i18n::Preferences {
            ui_locales: String::new(),
            own: None,
            chooser,
            accept_language: visit.header("accept-language").to_string(),
        });
        draw(&self.deps().oauth.catalogs.translator(&wanted, ""))
    }

    /// `ErrorPage.send()`: the refusal as a page, its code recorded and not
    /// sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refusal(&self, visit: &Visit, r: &Refused<'_>) -> Response {
        self.refusal_drawn(visit, r.status, r.code, |t, chooser, _| {
            let ns = r.namespace;
            let code = r.code.map_or("", |c| c.as_str());
            let named = |key: &str| match key {
                "" => String::new(),
                key => format!("{ns}.refusal.{key}"),
            };
            let label = |key: &str| match key.contains('.') {
                true => error_page::text(t, key, &[]),
                false => error_page::text(t, &format!("errorPages.{key}"), &[]),
            };
            let under = |part: &str, key: &str| match key {
                "" => format!("{ns}.{part}"),
                key => format!("{ns}.{part}.{key}"),
            };
            ErrorPageSpec {
                chooser: chooser.to_string(),
                status: r.status,
                title: error_page::text(t, &under("title", r.title), &[]),
                message: error_page::sentence(
                    t,
                    &[named(r.page_key), named(code), named("general")],
                    r.params,
                ),
                background: r
                    .background
                    .iter()
                    .map(|key| {
                        let said = error_page::sentence(
                            t,
                            &[under("background", key)],
                            &[],
                        );
                        match key.is_empty() {
                            true => said,
                            false => format!("<p>{said}</p>"),
                        }
                    })
                    .collect(),
                diagnostics: r
                    .diagnostics
                    .iter()
                    .map(|(key, value)| DiagnosticRow {
                        label: label(key),
                        value: value.clone(),
                    })
                    .collect(),
                ..ErrorPageSpec::default()
            }
        })
    }

    /// The same, of a page its protocol draws: it is given the language
    /// chooser that comes back to this request, and the one that goes to
    /// the realm's front door for a request that must not be repeated.
    #[tracing::instrument(level = "debug", skip(self, visit, draw))]
    pub fn refusal_drawn(
        &self,
        visit: &Visit,
        status: u16,
        code: Option<ErrorCode>,
        draw: impl FnOnce(&Translator<'_>, &str, &str) -> ErrorPageSpec,
    ) -> Response {
        let said = self.translated(visit, |t| {
            let chooser = |method: &str| {
                error_page::chooser(
                    t,
                    &self.deps().oauth.catalogs,
                    &error_page::return_path(
                        method,
                        &visit.original_url(),
                        &visit.prefix,
                    ),
                )
            };
            let spec = draw(t, &chooser(&visit.method), &chooser("POST"));
            error_page::document(
                t,
                &spec,
                sts_http::call_log::reserve_incident(),
                &error_page::iso_now(),
                &visit.prefix,
                &self.deps().oauth.logout.footer,
            )
        });
        let out =
            answer(status, HTML, &[("cache-control", "no-store")], said, true);
        match code {
            Some(code) => sts_http::mark(out, code),
            None => out,
        }
    }

    // `RedirectNotice.leaves()`: whether the address is on another site. A
    // path of this service stays; `//host` and `/\host` do not.
    fn leaves(&self, base: &str, url: &str) -> bool {
        let raw = url.trim();
        if raw.is_empty() {
            return false;
        }
        if let Some(rest) = raw.strip_prefix('/') {
            let second = rest.trim_start_matches(['\t', '\n', '\r']);
            if !second.starts_with(['/', '\\']) {
                return false;
            }
        }
        match Url::parse(raw) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {
                let origin = parsed.origin().ascii_serialization();
                let own = |key: &str| {
                    let set = self.deps().settings.value_of(key);
                    origin_of(set.as_str()) == origin
                };
                origin_of(base) != origin
                    && !own("global.publicBaseUrl")
                    && !own("debugger.publicBaseUrl")
            }
            _ => true,
        }
    }

    /// Whether a page of this service's asks before it goes to `url`, which
    /// an answer of `/account-api` says (`enabled()` and `leaves()`): `base`
    /// is the realm's address, as the request reached it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn asks_before(&self, base: &str, url: &str) -> bool {
        self.on(NOTICE) && self.leaves(base, url)
    }

    // `RedirectNotice.signedInSession()`.
    fn signed_in(&self, visit: &Visit) -> Option<Json> {
        self.session(visit).filter(|s| {
            s["id"].as_str().is_some_and(|id| !id.is_empty())
                && s["user"].is_object()
                && s["authenticated"] != json!(false)
        })
    }

    /// `RedirectNotice.holds()`: whether the person is asked before this
    /// browser is sent to `url`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn holds(&self, visit: &Visit, url: &str) -> bool {
        if !self.on(NOTICE)
            || !visit.is_document()
            || !self.leaves(&visit.base, url)
        {
            return false;
        }
        let origin = origin_key(url);
        let remembered = !origin.is_empty()
            && self.on(REMEMBER)
            && self.signed_in(visit).is_some_and(|s| {
                clean_remembered(&s["leavingRemembered"]).contains(&origin)
            });
        !remembered
    }

    // `RedirectNotice.ticketFor()`; `None` for a browser with no session, or
    // for an address no origin can be remembered of.
    fn ticket(&self, visit: &Visit, url: &str, kind: &str) -> Option<String> {
        if !self.on(REMEMBER) {
            return None;
        }
        let session = self.signed_in(visit)?;
        let href = continue_href(url);
        if origin_key(&href).is_empty() {
            return None;
        }
        let secrets = self.deps().persistence.cluster_secrets();
        let made = secrets.text("csrf").and_then(|key| {
            ticket_for(
                &key,
                &realm::current_id(),
                session["id"].as_str().unwrap_or(""),
                &href,
                kind,
                crate::family_oid4vc::now_ms() / 1000,
            )
        });
        match made {
            Ok(ticket) => Some(ticket),
            Err(e) => {
                tracing::warn!("leaving notice: no ticket was made: {e}");
                None
            }
        }
    }

    fn cancel(&self, visit: &Visit, t: &Translator<'_>) -> String {
        format!(
            "<a href=\"{}/\">{}</a>",
            escape(&visit.prefix),
            error_page::html(t, "handoff.common.leaving.cancel", &[])
        )
    }

    /// The controls of a held form (`rememberControl()` and
    /// `cancelMarkup()`), `None` where the browser is not held. No script
    /// posts such a page.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held_form(
        &self,
        visit: &Visit,
        t: &Translator<'_>,
        url: &str,
        form: &str,
    ) -> Option<String> {
        if !self.holds(visit, url) {
            return None;
        }
        let remember = self.ticket(visit, url, "post").map(|ticket| {
            let action = format!(
                "{}{CONTINUE_PATH}?t={}&remember=1",
                visit.prefix,
                sts_saml::binding::encode_uri_component(&ticket)
            );
            format!(
                "<p><button type=\"submit\" form=\"{}\" \
                 formmethod=\"post\" formaction=\"{}\">{}</button></p>",
                escape(form),
                escape(&action),
                error_page::html(
                    t,
                    "handoff.common.leaving.continueRemember",
                    &[("origin", &origin_key(&continue_href(url)))],
                )
            )
        });
        Some(format!(
            "{}<p>{}</p>",
            remember.unwrap_or_default(),
            self.cancel(visit, t)
        ))
    }

    /// A redirect to another party, or the notice in its place
    /// (`RedirectNotice.redirect()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn redirect(&self, visit: &Visit, status: u16, url: &str) -> Response {
        if !self.holds(visit, url) {
            let status = axum::http::StatusCode::from_u16(status)
                .unwrap_or(axum::http::StatusCode::FOUND);
            return sts_http::redirect_with(status, url);
        }
        let page = self.translated(visit, |t| self.notice(visit, t, url));
        answer(
            200,
            HTML,
            &[
                ("cache-control", "no-store"),
                ("referrer-policy", "no-referrer"),
            ],
            page,
            true,
        )
    }

    // `RedirectNotice.send()`'s document.
    fn notice(&self, visit: &Visit, t: &Translator<'_>, url: &str) -> String {
        let say = |key: &str, params: &[(&str, &str)]| {
            error_page::html(
                t,
                &format!("handoff.common.leaving.{key}"),
                params,
            )
        };
        let href = continue_href(url);
        let cancel = self.cancel(visit, t);
        let controls = match self.ticket(visit, url, "go") {
            Some(ticket) => format!(
                "<form method=\"post\" action=\"{}{CONTINUE_PATH}\"><input \
                 type=\"hidden\" name=\"t\" value=\"{}\"><p><label><input \
                 type=\"checkbox\" name=\"remember\" value=\"1\"> {}</label>\
                 </p><p><button type=\"submit\">{}</button> {cancel}</p>\
                 </form>",
                escape(&visit.prefix),
                escape(&ticket),
                say("remember", &[("origin", &origin_key(&href))]),
                say("continue", &[]),
            ),
            None if href.is_empty() => format!("<p>{cancel}</p>"),
            None => format!(
                "<p><a href=\"{}\">{}</a> {cancel}</p>",
                escape(&href),
                say("continue", &[]),
            ),
        };
        format!(
            "<!doctype html><html{}><head><meta charset=\"utf-8\"><title>{}\
             </title><style>{NOTICE_STYLE}</style></head><body><h1>{}</h1>\
             <p>{}</p><p>{}</p>{controls}</body></html>",
            error_page::html_attributes(t),
            escape(&error_page::text(t, "handoff.common.leaving.title", &[])),
            say("heading", &[]),
            say("lead", &[("url", url)]),
            say("held", &[]),
        )
    }

    // `cors.crossSiteBrowserRequest(req)`: a page of another site.
    fn cross_site(&self, visit: &Visit) -> bool {
        let origin = visit.header("origin");
        let site = visit.header("sec-fetch-site").to_ascii_lowercase();
        if !origin.is_empty() && origin != "null" {
            return !visit.own_origins.iter().any(|o| o == origin);
        }
        if !site.is_empty() {
            let domain = self.deps().settings.value_of("authn.cookieDomain");
            return site != "same-origin"
                && !(site == "same-site" && !domain.as_str().is_empty());
        }
        origin == "null"
    }

    // `RedirectNotice.answerContinue()`.
    fn continued(&self, visit: &Visit) -> Response {
        const HEADERS: &[(&str, &str)] = &[
            ("cache-control", "no-store"),
            ("referrer-policy", "no-referrer"),
        ];
        let no = |status, code, said| plain(status, Some(code), HEADERS, said);
        if self.cross_site(visit) {
            return no(
                403,
                codes::STS_AUTHN_0643,
                "A Continue is posted from a page of this service.",
            );
        }
        let Some(session) = self.signed_in(visit) else {
            return no(
                400,
                codes::STS_AUTHN_0644,
                "There is no sign-in session to continue from. Go back and \
                 start again.",
            );
        };
        // The query's ticket is a held form's: its body is the protocol's
        // message, which a 307 carries on. A repeated one is no ticket.
        let in_query = sts_oauth::js::form_decode(&visit.query);
        let from = if in_query.iter().any(|(name, _)| name == "t") {
            in_query
        } else {
            sts_oauth::js::form_decode(&visit.body)
        };
        let one = |name: &str| {
            let mut held = from.iter().filter(|(n, _)| n == name);
            match (held.next(), held.next()) {
                (Some((_, value)), None) => value.clone(),
                _ => String::new(),
            }
        };
        let sid = session["id"].as_str().unwrap_or("");
        let secrets = self.deps().persistence.cluster_secrets();
        let read = secrets.text("csrf").ok().and_then(|key| {
            read_ticket(
                &key,
                &realm::current_id(),
                sid,
                &one("t"),
                crate::family_oid4vc::now_ms(),
            )
        });
        let Some((url, kind)) = read else {
            return no(
                400,
                codes::STS_AUTHN_0645,
                "This Continue has expired or belongs to another sign-in. \
                 Go back and start again.",
            );
        };
        if one("remember") == "1" && self.on(REMEMBER) {
            let origin = origin_key(&url);
            self.deps().sessions.note_session_changed(sid, |held| {
                let before =
                    held.get("leavingRemembered").unwrap_or(&Json::Null);
                let mut list = clean_remembered(before);
                list.retain(|one| *one != origin);
                list.push(origin);
                let list = clean_remembered(&json!(list));
                held.insert("leavingRemembered".to_string(), json!(list));
            });
        }
        let status = if kind == "post" { 307 } else { 303 };
        answer(
            status,
            "text/plain",
            &[HEADERS[0], HEADERS[1], ("location", &url)],
            "",
            true,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn made(href: &str, kind: &str) -> String {
        ticket_for("k", "acme", "sid-1", href, kind, NOW / 1000).unwrap()
    }

    #[test]
    fn a_continue_is_the_sessions_the_realms_and_soon() {
        let ticket = made("https://sp.example.com/acs?a=1", "post");
        let read = |realm: &str, sid: &str, at: i64| {
            read_ticket("k", realm, sid, &ticket, at)
        };
        assert_eq!(
            read("acme", "sid-1", NOW),
            Some(("https://sp.example.com/acs?a=1".into(), "post".into()))
        );
        assert_eq!(read("acme", "sid-2", NOW), None);
        assert_eq!(read("other", "sid-1", NOW), None);
        assert_eq!(read("acme", "sid-1", NOW + TICKET_TTL_S * 1000), None);
        assert_eq!(read_ticket("j", "acme", "sid-1", &ticket, NOW), None);
    }

    #[test]
    fn a_ticket_somebody_altered_is_none() {
        let ticket = made("https://sp.example.com/", "go");
        let mac = ticket.split_once('.').unwrap().1;
        let other = made("https://evil.example.com/", "go");
        let body = other.split_once('.').unwrap().0;
        let mixed = format!("{body}.{mac}");
        assert_eq!(read_ticket("k", "acme", "sid-1", &mixed, NOW), None);
        assert_eq!(read_ticket("k", "acme", "sid-1", "", NOW), None);
        assert_eq!(read_ticket("k", "acme", "sid-1", ".", NOW), None);
    }

    #[test]
    fn a_continue_never_runs_a_script() {
        for bad in
            ["javascript:alert(1)", " \tJavaScript:x", "data:text/html,x"]
        {
            assert_eq!(continue_href(bad), "", "{bad}");
        }
        assert_eq!(continue_href("https://a.example/"), "https://a.example/");
    }

    #[test]
    fn what_is_remembered_is_origins_the_newest_of_them() {
        let many: Vec<String> = (0..REMEMBER_CAP + 3)
            .map(|n| format!("https://h{n}.example"))
            .collect();
        let kept = clean_remembered(&json!(many));
        assert_eq!(kept.len(), REMEMBER_CAP);
        assert_eq!(kept[0], "https://h3.example");
        assert!(clean_remembered(&json!(["https://a.example/x", 4])).is_empty());
    }
}
