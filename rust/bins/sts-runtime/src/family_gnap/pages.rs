// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PAGES A RESOURCE OWNER SEES, AND THEIR API (`gnap/gnap_interact.ts`):
//! the addresses an interaction starts at, the page a user code is typed on,
//! and the approval page. The rules are `sts-gnap`'s; what is here is the
//! browser's session, the sign-in it is sent to, and what is answered.
//!
//! AN ACT IS A PAGE'S OWN: JSON, from one of this service's origins, with
//! the CSRF token its page was given (`bound()`).
//!
//! TWO ACTS TAKE A TRANSACTION IDENTIFIER (#2447, #2491): a user code, and
//! the answer to a request. It is redeemed after everything that may refuse
//! the act without one, and is the browser's own session's.

use std::sync::{Mutex, PoisonError};

use axum::http::{header, HeaderValue};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_authn::ports as authn;
use sts_authn_api::transactions::cookie_caller;
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::limits::Limit;
use sts_gnap::approval::Assessed;
use sts_gnap::grants::Finished;
use sts_gnap::interact::{Next, Posted, Start};
use sts_gnap::refusal::Refusal;
use sts_gnap::request::AcrDemand;
use sts_gnap::store::Grant;
use sts_gnap::{js, model};
use sts_http::shell::{self, ServeOptions};
use sts_oauth::signin::Begin;
use sts_transactions::{Ask, Caller};

use super::{document, status_of, Call, NO_STORE, PROTOCOL};

type Work = fn(&Call<'_>) -> Response;

/// How a page's address is asked.
pub enum Method {
    Get,
    Post,
    /// A GET, and a POST of its own.
    Both(Work),
}

const CODE_DOOR: &str = "gnap-user-code";
const CSRF_HEADER: &str = "x-csrf-token";

/// Every page, with what answers it.
#[tracing::instrument(level = "debug")]
pub fn routes() -> Vec<(&'static str, Method, Work)> {
    vec![
        ("/gnap/interact/{id}", Method::Get, start_redirect),
        ("/gnap/app/{id}", Method::Get, start_app),
        ("/gnap/code", Method::Get, code_page),
        ("/gnap/approve/{id}", Method::Get, approval_page),
        ("/gnap-api", Method::Get, index),
        ("/gnap-api/code", Method::Both(enter_code), code_view),
        (
            "/gnap-api/approve/{id}",
            Method::Both(answer),
            approval_view,
        ),
        ("/gnap-api/transactions", Method::Post, transaction_create),
        (
            "/gnap-api/transactions/status",
            Method::Post,
            transaction_other,
        ),
        (
            "/gnap-api/transactions/revoke",
            Method::Post,
            transaction_other,
        ),
        (
            "/gnap-api/transactions/probe",
            Method::Post,
            transaction_probe,
        ),
        (
            "/gnap-api/transactions/probe-navigation",
            Method::Post,
            transaction_probe,
        ),
    ]
}

/// A sentence of the catalogue: its key, its English and its parameters.
struct Said {
    key: &'static str,
    text: String,
    params: Json,
}

impl Said {
    fn plain(key: &'static str, text: &str) -> Said {
        Said {
            key,
            text: text.to_string(),
            params: Json::Null,
        }
    }

    // `Sentence.message()`: what the browser translates.
    fn message(&self) -> Json {
        let mut out = json!({ "key": format!("refusals.gnap.{}", self.key) });
        if !self.params.is_null() {
            out["params"] = self.params.clone();
        }
        out
    }
}

/// What a refusal is headed, which only a page shows.
fn heading(code: ErrorCode) -> Said {
    let (key, text) = match code {
        codes::STS_GNAP_0400 => {
            ("heading.linkNotActive", "This link is not active")
        }
        codes::STS_GNAP_0401 | codes::STS_GNAP_0712 => {
            ("heading.linkUsed", "This link has already been used")
        }
        codes::STS_GNAP_0402 => ("heading.off", "GNAP is turned off"),
        codes::STS_GNAP_0406 | codes::STS_GNAP_0912 => {
            ("heading.notWaiting", "This request is not waiting for you")
        }
        codes::STS_GNAP_0717 => (
            "heading.alreadyAnswered",
            "This request has already been answered",
        ),
        codes::STS_GNAP_0862 => {
            ("heading.cannotApprove", "You cannot approve this request")
        }
        _ => ("heading.wentWrong", "Something went wrong"),
    };
    Said::plain(key, text)
}

/// The refusal's sentence as the catalogue has it: its key, and the values
/// that stand in it.
fn sentence(refusal: &Refusal) -> Said {
    let inside = |before: &str, after: &str| {
        let rest = refusal.why.strip_prefix(before)?;
        Some(rest.strip_suffix(after)?.to_string())
    };
    let (key, params) = match refusal.code {
        codes::STS_GNAP_0400 => ("linkNotActive", Json::Null),
        codes::STS_GNAP_0401 | codes::STS_GNAP_0712 => ("linkOnce", Json::Null),
        codes::STS_GNAP_0405 | codes::STS_GNAP_0713 => {
            ("codeNotRecognised", Json::Null)
        }
        codes::STS_GNAP_0406 => ("notWaiting", Json::Null),
        codes::STS_GNAP_0408 => {
            let names = inside(
                "A limit control is not one this page draws, or carries \
                 more than a limit can: ",
                ".",
            );
            match names {
                Some(names) => ("limitControlBad", json!({ "names": names })),
                None => ("", Json::Null),
            }
        }
        codes::STS_GNAP_0717 => ("alreadyAnswered", Json::Null),
        codes::STS_GNAP_0862 => {
            let why = inside(
                "It asks for access to a resource that is not yours to \
                 give: ",
                " Only its owner can approve it.",
            );
            ("notYours", json!({ "why": why.unwrap_or_default() }))
        }
        codes::STS_GNAP_0866 | codes::STS_GNAP_0867 => {
            let why = inside("These limits could not be accepted: ", "");
            (
                "limitsNotAccepted",
                json!({ "why": why.unwrap_or_default() }),
            )
        }
        codes::STS_GNAP_0912 => ("changedSinceShown", Json::Null),
        codes::STS_GNAP_0160 => ("requestNotCompleted", Json::Null),
        _ => ("", Json::Null),
    };
    // A defect is told to the log and not to the browser.
    let text = if refusal.code == codes::STS_GNAP_0160 {
        tracing::error!("gnap: a page failed: {}", refusal.why);
        "The request could not be completed.".to_string()
    } else {
        refusal.why.clone()
    };
    Said { key, text, params }
}

fn api(status: u16, body: &Json) -> Response {
    let set = if body.get("api").is_some() {
        "gnap-api-index"
    } else {
        "gnap-api-answer"
    };
    model::hold(set, body, "/gnap-api");
    document(status, body, false)
}

/// `apiRefusal()`.
fn api_refused(status: u16, code: ErrorCode, said: &Said) -> Response {
    let mut body = json!({ "ok": false, "errors": [said.text] });
    if !said.key.is_empty() {
        body["messages"] = json!([said.message()]);
    }
    sts_http::mark(api(status, &body), code)
}

fn problem(code: ErrorCode, said: &Said) -> Json {
    let head = heading(code);
    json!({
        "kind": "problem", "heading": head.text, "detail": said.text,
        "headingMessage": head.message(), "detailMessage": said.message(),
    })
}

/// `interactionError()`, to the API.
fn api_problem(refusal: &Refusal) -> Response {
    let said = sentence(refusal);
    let body = json!({
        "ok": false, "errors": [said.text], "messages": [said.message()],
        "view": problem(refusal.code, &said),
    });
    sts_http::mark(api(400, &body), refusal.code)
}

/// The refusals whose page is over, as against those answered beside a form
/// that is still there.
fn ends_the_page(code: ErrorCode) -> bool {
    [
        codes::STS_GNAP_0160,
        codes::STS_GNAP_0406,
        codes::STS_GNAP_0716,
        codes::STS_GNAP_0717,
        codes::STS_GNAP_0862,
    ]
    .contains(&code)
}

impl Call<'_> {
    // The one request the session doors read and mark: every clone shares
    // the marks.
    fn session_request(&self) -> authn::Request {
        self.request.clone()
    }

    // `hintAccountFor()`, and the session it leaves the browser with.
    fn session_for(
        &self,
        request: &authn::Request,
        grant: &Grant,
    ) -> Option<Json> {
        request.accounts.lock().hint = Some(authn::AccountHint {
            sid: js::or_empty(grant["interaction"].get("accountSid")),
            login_hint: js::or_empty(grant.get("userHint")),
            soft: true,
            ..authn::AccountHint::default()
        });
        let sessions = &self.world.parts.shared.deps.sessions;
        sessions.session_of(request, false)
    }

    fn cookie_session(&self) -> Option<(String, Json)> {
        let sessions = &self.world.parts.shared.deps.sessions;
        let request = self.session_request();
        sessions
            .cookie_session(Some(&request), sts_authn::record::SESSION_COOKIE)
    }

    // `csrfOf()`: the token of this browser's session, none without one.
    fn csrf(&self) -> String {
        let Some((id, _)) = self.cookie_session() else {
            return String::new();
        };
        let secret = self.family.csrf_secret.as_bytes();
        if secret.is_empty() {
            return String::new();
        }
        match sts_crypto::raw_sig::hmac_sha256(secret, id.as_bytes()) {
            Ok(mac) => sts_crypto::b64::encode(&mac),
            Err(e) => {
                tracing::error!("gnap: no CSRF token could be made: {e}");
                String::new()
            }
        }
    }

    // `sendShell()`: the page, with its view or without one, which it then
    // fetches.
    fn shell(
        &self,
        status: u16,
        view: Json,
        application: &str,
        person: &str,
    ) -> Response {
        let d = &self.world.parts.shared.deps;
        let mut state = Json::Null;
        if !view.is_null() {
            state = json!({ "view": view });
            if let Some(own) = self.language_of(person) {
                state["preferredLanguage"] = own;
            }
        }
        let headers = &self.arrived.headers;
        let drawn =
            d.surfaces
                .shells()
                .gnap(headers, "", &state, application, person);
        let options = ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..ServeOptions::default()
        };
        let mut sent = shell::serve(headers, drawn, &options);
        *sent.status_mut() = status_of(status);
        sent.headers_mut().insert(header::CACHE_CONTROL, NO_STORE);
        sent
    }

    fn language_of(&self, person: &str) -> Option<Json> {
        if person.is_empty() {
            return None;
        }
        let d = &self.world.parts.shared.deps;
        d.signin.facts.preferred_language_of(person)
    }

    fn page_problem(&self, refusal: &Refusal) -> Response {
        let said = sentence(refusal);
        let view = problem(refusal.code, &said);
        sts_http::mark(self.shell(400, view, "", ""), refusal.code)
    }

    // A redirect of the browser's, within the realm where it is a path.
    fn go(&self, to: &str) -> Response {
        let call = sts_authn_api::flow::Call {
            request: self.session_request(),
            base: self.arrived.base.clone(),
            prefix: self.arrived.prefix.clone(),
            certificate: None,
        };
        let signin = &self.world.parts.shared.deps.signin;
        let location = signin.location_of(&call, to);
        let mut sent = sts_http::redirect_with(status_of(303), &location);
        sent.headers_mut().insert(header::CACHE_CONTROL, NO_STORE);
        sent
    }

    fn page_off(&self) -> Option<Refusal> {
        (!self.world.on("gnap.enabled")).then(|| {
            Refusal::new(
                codes::STS_GNAP_0402,
                "This trust realm does not run GNAP (gnap.enabled).",
            )
        })
    }

    fn api_off(&self) -> Option<Response> {
        let off = self.page_off()?;
        Some(api_refused(400, off.code, &Said::plain("off", &off.why)))
    }

    // `toPage()`: back to the page, where something has to happen first.
    fn to_page(&self, id: &str) -> Response {
        let at = format!("{}/gnap/approve/{id}", self.arrived.prefix);
        api(200, &json!({ "ok": true, "next": "page", "location": at }))
    }

    // `bound()`: an act is this service's own page's, or it is refused.
    fn bound(&self) -> Result<(), Response> {
        let kind = self.arrived.header("content-type").to_lowercase();
        let bare = kind.split(';').next().unwrap_or("").trim_end();
        if bare != "application/json" {
            return Err(api_refused(
                415,
                codes::STS_GNAP_0410,
                &Said::plain(
                    "jsonBody",
                    "This operation takes a JSON body (Content-Type: \
                     application/json).",
                ),
            ));
        }
        let origin = self.arrived.header("origin");
        if origin.is_empty() || !self.arrived.origins.contains(&origin) {
            let (carried, what) = if origin.is_empty() {
                ("none", "no Origin")
            } else {
                ("another", "another origin")
            };
            return Err(api_refused(
                403,
                codes::STS_GNAP_0411,
                &Said {
                    key: "wrongOrigin",
                    text: format!(
                        "This operation is sent by a page of this service: \
                         the request carried {what}."
                    ),
                    params: json!({ "carried": carried }),
                },
            ));
        }
        let expected = self.csrf();
        let presented = self.arrived.header(CSRF_HEADER);
        let same = sts_crypto::secrets::constant_time_equals(
            presented.as_bytes(),
            expected.as_bytes(),
        );
        if expected.is_empty() || presented.is_empty() || !same {
            let said = if expected.is_empty() {
                Said::plain(
                    "noSession",
                    "This browser holds no session for this page. Load the \
                     page again.",
                )
            } else {
                Said {
                    key: "csrfStale",
                    text: format!(
                        "The {CSRF_HEADER} header is missing or is not this \
                         browser's. Load the page again."
                    ),
                    params: json!({ "header": CSRF_HEADER }),
                }
            };
            return Err(api_refused(403, codes::STS_GNAP_0412, &said));
        }
        Ok(())
    }

    fn posted(&self) -> Json {
        let read = serde_json::from_slice::<Json>(&self.arrived.body);
        read.ok()
            .filter(Json::is_object)
            .unwrap_or_else(|| Json::Object(Map::new()))
    }

    // `callerOf()`: the sign-on session behind the browser's cookie.
    fn caller(&self) -> Caller {
        let sessions = &self.world.parts.shared.deps.sessions;
        cookie_caller(sessions, &self.session_request())
    }

    // `transactions.enforce()`: the identifier redeemed, and settled with
    // the request's answer. Not blocking, for an act asks it from inside
    // `wait()`.
    async fn redeem(&self, operation: &str) -> Result<(), Response> {
        let caller = self.caller();
        let ask = Ask {
            document: "gnap",
            operation,
            method: &self.arrived.method,
            headers: &self.arrived.headers,
            caller: Some(&caller),
        };
        let registry = &self.world.parts.shared.deps.transactions;
        registry
            .enforce(&ask)
            .await
            .map_err(|refusal| untransacted(&refusal))
    }

    // -- signing in ---------------------------------------------------------

    fn sign_in(&self, grant: &Grant, begin: Begin) -> Response {
        let endpoint = &self.world.parts.shared.deps.oauth.authorize;
        let request = self.session_request();
        let begin = Begin {
            protocol: PROTOCOL.to_string(),
            application: grant.client().to_string(),
            ..begin
        };
        match endpoint.hand_off.begin_authentication(&begin, &request) {
            Ok(to) => self.go(&to),
            Err(why) => self.page_problem(&Refusal::failed(why)),
        }
    }

    fn first_sign_in(&self, grant: &Grant, demand: &AcrDemand) -> Response {
        let level = demand.eap.then(|| demand.tokens.join(" "));
        self.sign_in(
            grant,
            Begin {
                return_to: page_of(grant),
                hint: js::or_empty(grant.get("userHint")),
                phishing_class: demand.phishing_class.to_string(),
                force_key: demand.force_key,
                details: details(grant, level),
                ..Begin::default()
            },
        )
    }

    fn step_up(
        &self,
        grant: &Grant,
        username: &str,
        assessed: &Assessed,
    ) -> Response {
        self.sign_in(
            grant,
            Begin {
                return_to: format!("{}?step_up_honoured=1", page_of(grant)),
                hint: username.to_string(),
                force_mfa: assessed.force_mfa,
                force_key: assessed.force_key,
                phishing_class: assessed.phishing_class.to_string(),
                details: details(grant, Some(assessed.ask.join(" "))),
                ..Begin::default()
            },
        )
    }

    // -- what follows an answer ---------------------------------------------

    // `afterDecision()`: to the client, or the page that says it is over.
    fn decided(
        &self,
        id: &str,
        finished: &Finished,
        to_api: bool,
        recorded: bool,
    ) -> Response {
        let grant = self.grants.store().grant(id);
        let response = match (finished, &grant) {
            (Finished::Redirect(to), _) if to_api => api(
                200,
                &json!({ "ok": true, "next": "redirect", "location": to }),
            ),
            (Finished::Redirect(to), _) => self.go(to),
            (Finished::Here, None) => {
                return self.page_problem(&Refusal::failed("no grant"));
            }
            (Finished::Here, Some(grant)) => {
                let view = self.grants.done_view(grant);
                if to_api {
                    api(
                        200,
                        &json!({ "ok": true, "next": "done", "view": view }),
                    )
                } else {
                    self.shell(200, view, grant.client(), "")
                }
            }
        };
        // Why the page itself refused, where nobody was asked.
        let code = grant
            .filter(|_| recorded)
            .map(|grant| js::or_empty(grant["decision"].get("code")))
            .and_then(|code| sts_core::errors::known(&code));
        match code {
            Some(code) => sts_http::mark(response, code),
            None => response,
        }
    }
}

fn page_of(grant: &Grant) -> String {
    let id = js::or_empty(grant["interaction"].get("approvalId"));
    format!("/gnap/approve/{id}")
}

// What the sign-in screen says it is for.
fn details(grant: &Grant, level: Option<String>) -> Json {
    let name = js::or_empty(grant["client"]["display"].get("name"));
    let name = if name.is_empty() {
        grant.client().to_string()
    } else {
        name
    };
    let mut rows = vec![
        json!({ "label": "Application", "value": name }),
        json!({ "label": "Protocol", "value": "GNAP (RFC 9635)" }),
    ];
    if let Some(level) = level {
        rows.push(json!({ "label": "Sign-in level needed", "value": level }));
    }
    Json::Array(rows)
}

fn username_of(session: &Json) -> String {
    js::or_empty(session["user"].get("username"))
}

// `answerTransaction()` of a refusal.
fn untransacted(refusal: &sts_transactions::Refusal) -> Response {
    let mut body = refusal.body();
    body["error_description"] = json!(refusal.sentence);
    model::hold("gnap-api-transaction", &body, "/gnap-api");
    let mut response = document(refusal.status, &body, false);
    for (name, value) in refusal.headers() {
        if let Ok(value) = HeaderValue::from_str(&value) {
            response.headers_mut().insert(name, value);
        }
    }
    sts_http::mark(response, refusal.code)
}

// ---------------------------------------------------------------------------
// STARTING
// ---------------------------------------------------------------------------

fn start(call: &Call<'_>, how: Start) -> Response {
    let id = call.arrived.named();
    match call.wait(call.grants.start_by(how, id)) {
        Ok(page) => call.go(&format!("/gnap/approve/{page}")),
        Err(refusal) => call.page_problem(&refusal),
    }
}

fn start_redirect(call: &Call<'_>) -> Response {
    start(call, Start::Redirect)
}

fn start_app(call: &Call<'_>) -> Response {
    start(call, Start::App)
}

fn code_page(call: &Call<'_>) -> Response {
    match call.page_off() {
        Some(off) => call.page_problem(&off),
        None => call.shell(200, Json::Null, "", ""),
    }
}

fn code_view(call: &Call<'_>) -> Response {
    if let Some(off) = call.api_off() {
        return off;
    }
    let sessions = &call.world.parts.shared.deps.sessions;
    let request = call.session_request();
    let session = sessions.session_of(&request, false);
    let mut body = json!({
        "ok": true, "view": { "kind": "code" }, "csrf": call.csrf(),
    });
    let who = session.as_ref().map(username_of).unwrap_or_default();
    if let Some(own) = call.language_of(&who) {
        body["preferredLanguage"] = own;
    }
    api(200, &body)
}

fn enter_code(call: &Call<'_>) -> Response {
    if let Some(off) = call.api_off() {
        return off;
    }
    if let Err(refusal) = call.bound() {
        return refusal;
    }
    let body = call.posted();
    let typed = match body.get("code") {
        None => "",
        Some(Json::String(text)) if text.len() <= 1024 => text,
        Some(_) => return bad_code("code is not a code this page sends."),
    };
    if body
        .as_object()
        .is_some_and(|b| b.keys().any(|k| k != "code"))
    {
        return bad_code("Only code is sent by this page.");
    }
    let limits = &call.world.parts.shared.deps.limits;
    let address = &call.arrived.address;
    let counted = call.wait(limits.attempt_shared(
        CODE_DOOR,
        address,
        "",
        &Limit::default(),
    ));
    if counted.value["ok"] != true {
        let detail = js::or_empty(counted.value.get("detail"));
        return api_refused(
            429,
            counted.code.unwrap_or(codes::STS_GNAP_0404),
            &Said {
                key: "tooManyCodes",
                text: format!(
                    "Too many codes have been tried from here. {detail}"
                ),
                params: json!({ "detail": detail }),
            },
        );
    }
    if let Err(refusal) = call.wait(call.redeem("enterUserCode")) {
        return refusal;
    }
    match call.wait(call.grants.start_by_code(typed)) {
        Ok(page) => {
            limits.succeeded(CODE_DOOR, address, "", true);
            call.to_page(&page)
        }
        Err(refusal) if refusal.code == codes::STS_GNAP_0160 => {
            api_problem(&refusal)
        }
        Err(refusal) => api_refused(400, refusal.code, &sentence(&refusal)),
    }
}

fn bad_code(why: &str) -> Response {
    api_refused(400, codes::STS_GNAP_0403, &Said::plain("", why))
}

// ---------------------------------------------------------------------------
// THE APPROVAL PAGE
// ---------------------------------------------------------------------------

fn approval_page(call: &Call<'_>) -> Response {
    let page = call.arrived.named();
    opened(call, page).unwrap_or_else(|e| call.page_problem(&e))
}

fn opened(call: &Call<'_>, page: &str) -> Result<Response, Refusal> {
    let mut grant = call.grants.awaiting(page)?;
    let query = sts_mgmt_api::request::parse_query(&call.arrived.query);
    let request = call.session_request();
    let mut session = None;
    let next = if query.get("authn_error").is_some_and(js::truthy) {
        call.wait(call.grants.sign_in_given_up(page))?
    } else {
        session = call.session_for(&request, &grant);
        if let Some(held) = &session {
            let sessions = &call.world.parts.shared.deps.sessions;
            let sid = js::or_empty(held.get("id"));
            let client = grant.client();
            sessions.note_presented(&sid, PROTOCOL, Some(&request), client);
            if sessions.multiple_accounts() {
                call.grants.note_account(&mut grant, held);
            }
        }
        let stepped = query.get("step_up_honoured") == Some(&json!("1"));
        call.wait(call.grants.open(page, session.as_ref(), stepped))?
    };
    let who = session.as_ref().map(username_of).unwrap_or_default();
    Ok(match next {
        Next::Page => call.go(&page_of(&grant)),
        Next::SignIn(demand) => call.first_sign_in(&grant, &demand),
        Next::StepUp(assessed) => call.step_up(&grant, &who, &assessed),
        Next::Ask => call.shell(200, Json::Null, grant.client(), &who),
        Next::Sent => {
            let sent = json!({ "kind": "sent" });
            call.shell(200, sent, grant.client(), &who)
        }
        Next::Over { finished, approved } => {
            call.decided(grant.id(), &finished, false, !approved)
        }
    })
}

fn approval_view(call: &Call<'_>) -> Response {
    if let Some(off) = call.api_off() {
        return off;
    }
    let page = call.arrived.named();
    let seen = || {
        let grant = call.grants.awaiting(page)?;
        let session = call.session_for(&call.session_request(), &grant);
        let asked = call.grants.question(page, session.as_ref());
        Ok((call.wait(asked)?, session))
    };
    match seen() {
        Err(refusal) => api_problem(&refusal),
        Ok((None, _)) => call.to_page(page),
        Ok((Some(view), session)) => {
            let mut body =
                json!({ "ok": true, "view": view, "csrf": call.csrf() });
            let who = session.as_ref().map(username_of).unwrap_or_default();
            if let Some(own) = call.language_of(&who) {
                body["preferredLanguage"] = own;
            }
            api(200, &body)
        }
    }
}

fn answer(call: &Call<'_>) -> Response {
    if let Some(off) = call.api_off() {
        return off;
    }
    if let Err(refusal) = call.bound() {
        return refusal;
    }
    let page = call.arrived.named();
    let grant = match call.grants.awaiting(page) {
        Ok(grant) => grant,
        Err(refusal) => return api_problem(&refusal),
    };
    let session = call.session_for(&call.session_request(), &grant);
    if session.is_none() {
        return call.to_page(page);
    }
    // What the transaction is refused with has a shape of its own.
    let untaken: Mutex<Option<Response>> = Mutex::new(None);
    let redeem = async {
        call.redeem("answerApproval").await.map_err(|response| {
            *untaken.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(response);
            Refusal::new(codes::STS_TXN_0014, "the act was not redeemed")
        })
    };
    let next = Posted::read(&call.posted()).and_then(|posted| {
        let session = session.as_ref();
        call.wait(call.grants.answer(page, session, &posted, redeem))
    });
    let own = untaken
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(response) = own {
        return response;
    }
    match next {
        Ok(Next::Over { finished, .. }) => {
            call.decided(grant.id(), &finished, true, false)
        }
        Ok(_) => call.to_page(page),
        Err(refusal) if ends_the_page(refusal.code) => api_problem(&refusal),
        Err(refusal) => {
            let status = if refusal.code == codes::STS_GNAP_0912 {
                409
            } else {
                400
            };
            api_refused(status, refusal.code, &sentence(&refusal))
        }
    }
}

// ---------------------------------------------------------------------------
// THE INDEX, AND WHAT NEEDS THE TRANSACTION REGISTRY
// ---------------------------------------------------------------------------

/// Every operation: its method, path, name, what page it mirrors, what it
/// does and the kind of transaction it takes.
const OPERATIONS: [(&str, &str, &str, &str, &str, &str); 10] = [
    (
        "GET",
        "/gnap-api",
        "getIndex",
        "",
        "Lists every operation of this API",
        "",
    ),
    (
        "GET",
        "/gnap-api/code",
        "getCodePage",
        "GET /gnap/code",
        "What the user code page needs: its CSRF token",
        "",
    ),
    (
        "POST",
        "/gnap-api/code",
        "enterUserCode",
        "POST /gnap/code",
        "Spends a user code (RFC 9635 sections 4.1.2 and 4.1.3) and names \
         the approval page it leads to",
        "api",
    ),
    (
        "GET",
        "/gnap-api/approve/{id}",
        "getApproval",
        "GET /gnap/approve/{id}",
        "What the approval page asks the signed-in resource owner, as \
         facts, and its CSRF token",
        "",
    ),
    (
        "POST",
        "/gnap-api/approve/{id}",
        "answerApproval",
        "POST /gnap/approve/{id}",
        "The resource owner's answer: the rights left ticked, the limits \
         as lowered, and whether to say who they are",
        "api",
    ),
    (
        "POST",
        "/gnap-api/transactions",
        "postGnapTransactions",
        "",
        "Creates a transaction identifier",
        "",
    ),
    (
        "POST",
        "/gnap-api/transactions/status",
        "postGnapTransactionsStatus",
        "",
        "Reads a transaction by its status handle",
        "",
    ),
    (
        "POST",
        "/gnap-api/transactions/revoke",
        "postGnapTransactionsRevoke",
        "",
        "Revokes a transaction identifier before it is used",
        "",
    ),
    (
        "POST",
        "/gnap-api/transactions/probe",
        "postGnapTransactionsProbe",
        "",
        "Redeems a transaction identifier",
        "api",
    ),
    (
        "POST",
        "/gnap-api/transactions/probe-navigation",
        "postGnapTransactionsProbeNavigation",
        "",
        "Redeems a transaction identifier bound to the sign-on session",
        "navigation",
    ),
];

fn index(call: &Call<'_>) -> Response {
    if let Some(off) = call.api_off() {
        return off;
    }
    let or_null = |text: &str| match text {
        "" => Json::Null,
        text => json!(text),
    };
    let rows: Vec<Json> = OPERATIONS
        .iter()
        .map(|(method, path, id, mirrors, summary, kind)| {
            let transaction = match *kind {
                "" => Json::Null,
                kind => json!({ "type": kind }),
            };
            json!({
                "method": method, "path": path, "operationId": id,
                "mirrors": or_null(mirrors), "summary": summary,
                "transaction": transaction,
            })
        })
        .collect();
    api(
        200,
        &json!({ "api": "IYA STS GNAP interaction", "operations": rows }),
    )
}

fn transaction(call: &Call<'_>, act: impl FnOnce() -> Response) -> Response {
    if let Some(off) = call.api_off() {
        return off;
    }
    match call.bound() {
        Ok(()) => act(),
        Err(refusal) => refusal,
    }
}

// `ModelZod.body('gnap', …)`: what each of the three takes.
fn transaction_body(call: &Call<'_>, schema: &Json) -> Result<Json, Response> {
    sts_authn_api::body::check_parsed(&call.posted(), "body", schema)
        .map(Json::Object)
        .map_err(|refused| bad_code(&refused.detail))
}

fn transacted(done: Result<Json, sts_transactions::Refusal>) -> Response {
    match done {
        Ok(body) => {
            model::hold("gnap-api-transaction", &body, "/gnap-api");
            document(200, &body, false)
        }
        Err(refusal) => untransacted(&refusal),
    }
}

fn transaction_create(call: &Call<'_>) -> Response {
    let schema = json!({
        "type": "object", "additionalProperties": false,
        "required": ["operation", "type"],
        "properties": {
            "operation": { "type": "string", "minLength": 1,
                           "maxLength": 256 },
            "type": { "type": "string", "enum": ["api", "navigation"] },
            "resource": { "type": "string", "maxLength": 256 },
            "ttlSeconds": { "type": "integer",
                            "minimum": -9_007_199_254_740_991_i64,
                            "maximum": 9_007_199_254_740_991_i64 },
        },
    });
    transaction(call, || match transaction_body(call, &schema) {
        Err(refused) => refused,
        Ok(body) => {
            let registry = &call.world.parts.shared.deps.transactions;
            let caller = call.caller();
            let made = registry.create("gnap", Some(&caller), &body, &[]);
            transacted(call.wait(made))
        }
    })
}

fn transaction_other(call: &Call<'_>) -> Response {
    let schema = json!({
        "type": "object", "additionalProperties": false,
        "required": ["statusHandle"],
        "properties": {
            "statusHandle": { "type": "string", "maxLength": 256 },
        },
    });
    transaction(call, || match transaction_body(call, &schema) {
        Err(refused) => refused,
        Ok(body) => {
            let registry = &call.world.parts.shared.deps.transactions;
            let caller = call.caller();
            transacted(if call.arrived.path.ends_with("/revoke") {
                call.wait(registry.revoke(Some(&caller), &body))
            } else {
                call.wait(registry.status(Some(&caller), &body))
            })
        }
    })
}

fn transaction_probe(call: &Call<'_>) -> Response {
    transaction(call, || {
        let id = if call.arrived.path.ends_with("navigation") {
            "postGnapTransactionsProbeNavigation"
        } else {
            "postGnapTransactionsProbe"
        };
        match call.wait(call.redeem(id)) {
            Ok(()) => transacted(Ok(json!({ "ok": true }))),
            Err(refusal) => refusal,
        }
    })
}
