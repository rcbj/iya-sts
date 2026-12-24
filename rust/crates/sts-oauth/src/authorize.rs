// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET` and `POST /oauth2/authorize` (`oauth2.ts`'s `authorizeEndpoint()`,
//! `authorizeRequest()`, `vetAuthorizationRequest()` and
//! `issueAuthorizationResponse()`), in Node's order, with Node's errors,
//! codes and sentences.
//!
//! * **The request is vetted before anything else** — the model, a client
//!   registered ahead of time in product, the redirect URI against the
//!   client's REGISTERED ones (`oauth2_bcp.checkRedirectUri()`: exact match
//!   in every mode where the client registered any, and in RFC 9700 mode —
//!   which product implies — an absolute https URI, or loopback http, that
//!   is registered), the response type and mode the authorization server
//!   advertises, PKCE (S256, 43 characters; required of a public client),
//!   `nonce` where an ID Token is asked for, the declared flows, RFC 8707's
//!   registered targets.
//! * **RFC 6749 section 4.1.2.1**: a refusal about the client or the
//!   redirect URI is ANSWERED, never redirected; every later one is sent
//!   to the client's redirect URI — except that in RFC 9700 mode nobody
//!   signed in on the browser means the error is shown rather than bounced
//!   (section 4.11.2), so the endpoint is no open redirector.
//! * **The session hand-off**: no session (or `prompt=login`) writes a
//!   pending sign-in ([`crate::signin`]) whose `returnTo` is this request
//!   again, less `prompt`, and the browser goes to the screen; the request
//!   comes back with a session and is answered.
//! * **The code** is minted as Node mints it — 24 random bytes, base64url,
//!   stored under `credentialDigest(code)` in `oauth2.authzCodes` with
//!   Node's record, bound to the client, the redirect URI, the PKCE
//!   challenge, the session and the resources — and returned by the
//!   response mode asked for: the query, the fragment, or `form_post`'s
//!   page posted by `/oauth2/autopost.js`. `iss` is on every response (RFC
//!   9207).
//!
//! WHAT IS NOT HERE, each a later slice, and what this runtime answers
//! meanwhile:
//! * request objects and pushed requests (RFC 9101, RFC 9126): a request
//!   carrying `request` or `request_uri`, or from a client that requires a
//!   signed one, is refused `request_not_supported` (`STS-OAUTH-0340`); a
//!   realm or client requiring PAR refuses every request as Node refuses
//!   an unpushed one (`STS-OAUTH-0419`);
//! * `id_token_hint` (the OIDC slice): refused `invalid_request`
//!   (`STS-OAUTH-0566`), never ignored;
//! * the response types that issue a token from this endpoint (`token`,
//!   `id_token`): refused `unsupported_response_type` (`STS-OAUTH-0162`'s
//!   sentence) until the OIDC slice mints an ID Token here; `none` is
//!   answered;
//! * RFC 9396 details, RFC 9470 step-up, Grant Management, FAPI, the
//!   launch window of an application signed into only from here, OpenID4VCI's
//!   `issuer_state` and OpenID Federation's automatic registration: the
//!   request is answered as Node
//!   answers one using none of them, and one that names a parameter
//!   only they read (`authorization_details`, `acr_values`, `max_age`,
//!   `claims`, `grant_management_action`) is answered as if it had not —
//!   which is what Node does with the feature switched off;
//! * consent ([`crate::consent`]): a scope still needing an answer sends
//!   the person to the consent screen, and comes back to this request
//!   whole; `prompt=none` is refused `consent_required`
//!   (`STS-OAUTH-0168`), as in Node.
//!
//! THE PAGES A BROWSER IS SHOWN (#1326's `ErrorPage`, `sts_http::error_page`):
//! a refusal that is never redirected is the shared error page for a GET
//! whose `Accept` names `text/html` (`refuseAuthorization()`) and the JSON
//! a client library gets otherwise; an error RFC 9700 section 4.11.2 will
//! not bounce is the interstitial (`sendRedirectInterstitial()`) — a link
//! carrying what the redirect would have, a button POSTing it for
//! `form_post`, the one JWT-secured `response` for a JARM mode
//! ([`crate::jarm`]).

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_authn::ports::Request;
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;

use crate::answer::{sanitize_description, Answer, Body};
use crate::authorization_details::{digest_of, needs_consent};
use crate::clients::Clients;
use crate::grants::GrantStores;
use crate::jwt_access_token::DetailAudience;
use crate::scopes::{
    audience_scopes, describe_unregistered, parse_resource_indicators,
    permission_refusal, protocol_scopes, RegisteredTargets, ScopePolicy,
};
use crate::sightings::kind_of;
use crate::signin::{Begin, SignInHandOff};
use sts_http::error_page::{DiagnosticRow, ErrorPageSpec};

/// `AUTOPOST_SCRIPT`: submits the `form_post` page's form. What
/// `/oauth2/autopost.js` serves and what the page's tag is hashed over.
pub const AUTOPOST_SCRIPT: &str = "(function () {\n  \
     var f = document.getElementById(\"oauth2-form\");\n  \
     if (f) { f.submit(); }\n})();\n";

/// What an authorization request is.
#[derive(Debug, Clone, Default)]
pub struct AuthorizeAsk {
    /// `GET` or `POST`.
    pub method: String,
    pub content_type: String,
    /// The query string, without its `?`.
    pub query: String,
    /// The body of a POST.
    pub body: String,
    pub accept: String,
    /// `Accept-Language`, for the page a `form_post` is drawn on.
    pub accept_language: String,
    /// `asBaseOf(req)`: the realm's base URL.
    pub base: String,
    /// `realms.currentPrefix()`: the realm's path prefix (`''`, or
    /// `/realm/acme`), for the error page's portal link and return path.
    pub prefix: String,
    /// The session core's view of the request (cookies, address, the
    /// account marks).
    pub request: Request,
    /// How a JWT-secured request arrived (`req.stsJar`), once resolved.
    pub jar: Option<crate::request_object::Jar>,
    /// The id_token_hint's verdict (`req.stsIdTokenHint`): `{ ok, sub,
    /// claims }` or `{ ok: false, why }`.
    pub hint: Option<Json>,
    /// Where a relying party of an OpenID Federation registers itself.
    pub federation: crate::federated_registration::Door,
}

/// The session core's doors the endpoint uses (`sts_authn::Sessions`).
pub trait SignOn: Send + Sync {
    /// `sessionOf(req)`.
    fn session_of(&self, request: &Request) -> Option<Json>;
    /// `notePresented(session, via, req, application)`.
    fn note_presented(&self, sid: &str, request: &Request, application: &str);
    /// `holdPresentation(session)`.
    fn hold_presentation(&self, sid: &str);
    /// `frontchannel.noteClient(session, clientId, { iss, sub })`.
    fn note_client(&self, sid: &str, client_id: &str, iss: &str, sub: &str);
    /// `authn.hintAccount(req, { loginHint, sub, sid })`.
    fn hint_account(&self, request: &Request, login_hint: &str);
    /// The same, with an id_token_hint's subject and session.
    fn hint_account_with(
        &self,
        request: &Request,
        login_hint: &str,
        sub: &str,
        sid: &str,
    ) {
        let _ = (sub, sid);
        if !login_hint.is_empty() {
            self.hint_account(request, login_hint);
        }
    }
    /// `authn.accountChoiceNeeded(req)`.
    fn account_choice_needed(&self, request: &Request) -> Option<Json>;
    /// `authn.noteAccountAmbiguous(req, via, why)`.
    fn note_account_ambiguous(&self, request: &Request, why: &str);
    /// `takeLaunch(session, clientId)`: a launch of the client is spent on
    /// the answer it is given.
    fn take_launch(&self, _sid: &str, _client_id: &str) {}
    /// `authn.pendingTtlMs()` in seconds: how long a step-up sign-in may
    /// take, which widens `max_age` on its return.
    fn pending_ttl_s(&self) -> i64 {
        600
    }
}

impl SignOn for sts_authn::Sessions {
    fn session_of(&self, request: &Request) -> Option<Json> {
        sts_authn::Sessions::session_of(self, request, false)
    }

    fn note_presented(&self, sid: &str, request: &Request, application: &str) {
        sts_authn::Sessions::note_presented(
            self,
            sid,
            "OAuth 2.0 / OIDC",
            Some(request),
            application,
        );
    }

    fn hold_presentation(&self, sid: &str) {
        sts_authn::Sessions::hold_presentation(self, sid);
    }

    fn note_client(&self, sid: &str, client_id: &str, iss: &str, sub: &str) {
        if sid.is_empty() || client_id.is_empty() {
            return;
        }
        let now = sts_core::time::now_ms_f64();
        let (iss, sub) = (iss.to_string(), sub.to_string());
        let client = client_id.to_string();
        self.note_session_changed(sid, move |s| {
            let clients = s.entry("oidcClients").or_insert_with(|| json!({}));
            if !clients.is_object() {
                *clients = json!({});
            }
            let known = clients.get(&client).cloned().unwrap_or(Json::Null);
            let first = known
                .get("first")
                .filter(|v| crate::js::to_number(v) > 0.0)
                .cloned()
                .unwrap_or_else(|| json!(now as i64));
            let count =
                crate::js::to_number(known.get("count").unwrap_or(&json!(0)))
                    as i64;
            let pick = |said: &str, member: &str| {
                if said.is_empty() {
                    crate::js::string_of(known.get(member))
                } else {
                    said.to_string()
                }
            };
            clients[&client] = json!({
                "first": first, "last": now as i64, "count": count + 1,
                "iss": pick(&iss, "iss"), "sub": pick(&sub, "sub"),
            });
        });
    }

    fn take_launch(&self, sid: &str, client_id: &str) {
        self.note_session_changed(sid, |session| {
            crate::launch::take(session, client_id);
        });
    }

    fn hint_account(&self, request: &Request, login_hint: &str) {
        sts_authn::Sessions::hint_account(
            self,
            request,
            &json!({ "loginHint": login_hint }),
        );
    }

    fn hint_account_with(
        &self,
        request: &Request,
        login_hint: &str,
        sub: &str,
        sid: &str,
    ) {
        if login_hint.is_empty() && sub.is_empty() && sid.is_empty() {
            return;
        }
        sts_authn::Sessions::hint_account(
            self,
            request,
            &json!({ "loginHint": login_hint, "sub": sub, "sid": sid }),
        );
    }

    fn account_choice_needed(&self, request: &Request) -> Option<Json> {
        sts_authn::Sessions::account_choice_needed(self, request)
    }

    fn pending_ttl_s(&self) -> i64 {
        (sts_authn::Sessions::pending_ttl_ms(self) / 1000.0).floor() as i64
    }

    fn note_account_ambiguous(&self, request: &Request, why: &str) {
        sts_authn::Sessions::note_account_ambiguous(
            self,
            request,
            "OAuth 2.0 / OIDC",
            why,
        );
    }
}

/// Whose token it is (`issuanceSubjectOf()`): a person, or the client itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssuanceSubject {
    pub application: bool,
    pub name: String,
    pub authenticated: bool,
}

/// The scopes a resource gates by role (`role_permissions.ts`, rule 3bq):
/// `asksForGated(scope)`, `asksFor(scope, subject)`, and `narrowScope()`'s
/// answer.
pub trait GatedScopes: Send + Sync {
    fn asks_for_gated(&self, scope: &str) -> bool;
    /// Whether the scope names anything this subject's roles decide.
    fn asks_for(&self, scope: &str, subject: &IssuanceSubject) -> bool;
    /// `{ scope, emptied, why }` for that subject. `session_id` is the
    /// sign-on session whose chosen dynamic roles count, or empty.
    fn narrow(
        &self,
        scope: &str,
        subject: &IssuanceSubject,
        client_id: &str,
        grant: &str,
        session_id: &str,
    ) -> Json;
    /// The same for a question that issues nothing (`record: false`).
    fn would_narrow(
        &self,
        scope: &str,
        subject: &IssuanceSubject,
        client_id: &str,
        grant: &str,
    ) -> Json {
        self.narrow(scope, subject, client_id, grant, "")
    }
    /// `rolePermissions.noteConsoleSignIn(person, {clientId, amr,
    /// signInAuthority})`: THE BOOTSTRAP ADMINISTRATOR'S CLAIM (#446),
    /// made when the console's own client asks for a code, before the
    /// narrowing that reads the roster it changes. A no-op by default.
    fn note_console_sign_in(
        &self,
        username: &str,
        authenticated: bool,
        client_id: &str,
        amr: &[String],
        authority: &str,
    ) {
        let _ = (username, authenticated, client_id, amr, authority);
    }
}

/// No scope is gated by role.
pub struct NoGatedScopes;

impl GatedScopes for NoGatedScopes {
    fn asks_for_gated(&self, _scope: &str) -> bool {
        false
    }
    fn asks_for(&self, _scope: &str, _subject: &IssuanceSubject) -> bool {
        false
    }
    fn narrow(
        &self,
        scope: &str,
        _: &IssuanceSubject,
        _: &str,
        _: &str,
        _: &str,
    ) -> Json {
        json!({ "scope": scope, "emptied": false, "why": "" })
    }
}

/// The page a `form_post` response is drawn on (`formPostResponse()`):
/// a message of the page's negotiated catalog, unfilled, and the
/// `<html>` attributes (` lang="…" dir="…"`).
pub trait Pages: Send + Sync {
    fn message(
        &self,
        ask: &AuthorizeAsk,
        ui_locales: &str,
        key: &str,
    ) -> String;
    fn html_attributes(&self, ask: &AuthorizeAsk, ui_locales: &str) -> String;
    /// `ErrorPage.send()`'s document (#1326): `draw` translates the page's
    /// parts in the page's language, and the page is drawn with the
    /// incident ID and the footer.
    fn error_page(
        &self,
        ask: &AuthorizeAsk,
        ui_locales: &str,
        draw: &dyn Fn(
            &sts_http::i18n::Translator<'_>,
            &sts_http::i18n::Catalogs,
        ) -> ErrorPageSpec,
    ) -> String;
}

/// The catalogs under `common/locales/` (`PageLocale.translatorFor()`):
/// `ui_locales` first, then the chooser's `sts_lang` cookie, then
/// `Accept-Language`, English last.
pub struct CatalogPages {
    pub catalogs: Arc<sts_http::i18n::Catalogs>,
    /// The page footer's facts (`PageFooter.facts()`).
    pub footer: sts_http::footer::Facts,
    /// `audit.reserveIncident(res)`: the incident ID, or 0 where no audit
    /// ring is held (the page then says none was recorded).
    pub incident: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl CatalogPages {
    fn preferences(ask: &AuthorizeAsk, ui_locales: &str) -> Vec<String> {
        let chooser =
            sts_authn::cookie::cookie_value(&ask.request.cookie, "sts_lang");
        sts_http::i18n::preferences(&sts_http::i18n::Preferences {
            ui_locales: ui_locales.to_string(),
            own: None,
            chooser,
            accept_language: ask.accept_language.clone(),
        })
    }
}

impl Pages for CatalogPages {
    fn message(
        &self,
        ask: &AuthorizeAsk,
        ui_locales: &str,
        key: &str,
    ) -> String {
        let t = self
            .catalogs
            .translator(&Self::preferences(ask, ui_locales), "");
        t.text(key, &[])
    }

    fn html_attributes(&self, ask: &AuthorizeAsk, ui_locales: &str) -> String {
        let n = self
            .catalogs
            .negotiate(&Self::preferences(ask, ui_locales), "");
        format!(
            " lang=\"{}\" dir=\"{}\"",
            esc(&n.locale),
            if n.rtl { "rtl" } else { "ltr" }
        )
    }

    fn error_page(
        &self,
        ask: &AuthorizeAsk,
        ui_locales: &str,
        draw: &dyn Fn(
            &sts_http::i18n::Translator<'_>,
            &sts_http::i18n::Catalogs,
        ) -> ErrorPageSpec,
    ) -> String {
        let t = self
            .catalogs
            .translator(&Self::preferences(ask, ui_locales), "");
        let spec = draw(&t, &self.catalogs);
        sts_http::error_page::document(
            &t,
            &spec,
            (self.incident)(),
            &sts_http::error_page::iso_now(),
            &ask.prefix,
            &self.footer,
        )
    }
}

/// `t.html(key, params)`: the message's own markup kept, every parameter
/// escaped.
fn html_of(message: &str, params: &[(&str, &str)]) -> String {
    let mut out = message.to_string();
    for (name, value) in params {
        out = out.replace(&format!("{{{}}}", name), &esc(value));
    }
    out
}

/// `t.text(key)`: the inline elements a message may carry stripped.
fn text_of(message: &str) -> String {
    let mut out = message.to_string();
    for tag in [
        "<strong>",
        "</strong>",
        "<em>",
        "</em>",
        "<code>",
        "</code>",
        "<br>",
    ] {
        out = out.replace(tag, "");
    }
    out
}

/// `oauth21.DRAFT`: the revision every OAuth 2.1 refusal cites.
const OAUTH21_DRAFT: &str = "draft-ietf-oauth-v2-1-16";

/// `oauth21.registeredClientRefusal(client, clientId)`: OAuth 2.1 mode's
/// refusal of a client with no redirect URI of its own (section 2.3.1).
fn registered_client_refusal(
    client: &Json,
    client_id: &str,
) -> (ErrorCode, String) {
    let withheld = values(client.get("unconfirmed_redirect_uris"));
    if !withheld.is_empty() {
        return (codes::STS_OAUTH_0272, format!(
            "OAuth 2.1 ({}) section 2.3.1: a client must have registered its complete redirect URI. Client \"{}\" has only redirect URIs this service observed and nobody has confirmed, and product mode does not believe an observed address. Confirm the one it should use on /admin/applications, or POST /admin-api/applications/confirm-address.",
            OAUTH21_DRAFT, client_id));
    }
    let who = if client_id.is_empty() {
        "This client".to_string()
    } else {
        format!("Client \"{}\"", client_id)
    };
    let known = client.get("known") == Some(&Json::Bool(true));
    (codes::STS_OAUTH_0271, format!(
        "OAuth 2.1 ({}) section 2.3.1: \"Authorization servers MUST require clients to register their complete redirect URI.\" {} has {}. Register it at POST /oauth2/register with its redirect_uris, or give its application entry an oauthRedirectUri on /admin/applications. The service-wide oauth2.redirectUris list is not consulted in this mode.",
        OAUTH21_DRAFT,
        who,
        if known { "an entry here with no redirect URI on it" } else { "no entry here at all" }))
}

/// The endpoint's dependencies.
pub struct AuthorizationEndpoint {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub clients: Arc<dyn Clients>,
    pub scopes: Arc<ScopePolicy>,
    pub grants: Arc<GrantStores>,
    pub sign_on: Arc<dyn SignOn>,
    pub hand_off: Arc<dyn SignInHandOff>,
    pub gated: Arc<dyn GatedScopes>,
    /// Whether the code may be issued at all (`gate.check()`).
    pub issuance: Arc<dyn crate::issuance::IssuanceGate>,
    /// The consent register and screen (`common/consent.ts`,
    /// `consent_screen.ts`); `None` asks nobody and records nothing, as
    /// `oauth2.consentRequired` off does.
    pub consent: Option<Arc<crate::consent::ConsentScreen>>,
    /// RFC 9101 and RFC 9126 (`request_object.ts`, `par.ts`); `None`
    /// refuses every JWT-secured request `request_not_supported`.
    pub request_objects: Option<Arc<crate::request_object::RequestObjects>>,
    /// The token endpoint, for an implicit or hybrid response's tokens;
    /// `None` refuses those response types.
    pub tokens: Option<Arc<crate::token_endpoint::TokenEndpoint>>,
    /// The client-facing subject, for an id_token_hint.
    pub pairwise: Option<Arc<crate::pairwise::PairwiseSubjects>>,
    pub pages: Arc<dyn Pages>,
    /// The realm's key, for a JWT-secured response (JARM); `None` refuses
    /// one as a response that cannot be made (`STS-OAUTH-0588`).
    pub signer: Option<Arc<dyn crate::token_endpoint::Signer>>,
    /// `session_state` and the OP browser state written beside it.
    pub session_states: Arc<crate::session_management::SessionStates>,
    /// `capabilityFor(req, member)`: the authorization server's own
    /// metadata, before the named-server overlay.
    pub capabilities: Arc<dyn Fn(&str) -> Json + Send + Sync>,
    pub now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
    pub random_id: Arc<dyn Fn(usize) -> String + Send + Sync>,
}

/// What vetting accepts: the parameters, the response types, the client.
type Accepted = (Map<String, Json>, Vec<String>, Json);

/// What vetting refuses: the parameters where they were read, and why.
type Refused = (Option<Map<String, Json>>, Vetted);

/// One refusal of vetting: `redirect` says whether it goes to the client.
struct Vetted {
    redirect: bool,
    status: u16,
    code: ErrorCode,
    error: &'static str,
    description: String,
    /// `pageText.key` (#1326): the error page's sentence where one code
    /// covers two cases.
    page_key: Option<String>,
    /// `verifiedRedirect` (#26): the one refusal that may go back to a
    /// registered client's own registered redirect URI with nobody signed
    /// in (`redirectPolicyFor()`).
    verified_redirect: bool,
}

fn s(v: Option<&Json>) -> String {
    crate::js::string_of(v)
}

/// What the sign-in and consent screens say is being asked, with
/// `requestObjectDetail()`: how much the request itself has been vetted
/// (RFC 9101 section 11.1). Nothing more of a plain request.
fn asked_for(
    ask: &AuthorizeAsk,
    q: &Map<String, Json>,
    client_id: &str,
    scope: &str,
) -> Vec<Json> {
    let mut out = vec![
        json!({ "label": "client_id", "value": client_id }),
        json!({ "label": "scope", "value": scope }),
        json!({ "label": "redirect_uri", "value": s(q.get("redirect_uri")) }),
    ];
    let Some(jar) = &ask.jar else {
        return out;
    };
    let signed = !jar.alg.is_empty() && jar.alg != "none";
    let how = match jar.source.as_str() {
        "request_uri" => ", fetched from its registered request_uri",
        "par" => ", pushed",
        _ => "",
    };
    let (value, note) = if jar.source == "par" && jar.alg.is_empty() {
        (
            "pushed over the back channel (RFC 9126)".to_string(),
            "sent by the client directly to this server",
        )
    } else if signed {
        (
            format!("a signed request object ({}){how}", jar.alg),
            "verified with this application's registered key (RFC 9101)",
        )
    } else {
        (
            format!("an UNSIGNED request object{how}"),
            "NOT verified: anybody could have written these parameters",
        )
    };
    out.push(json!({ "label": "request", "value": value, "note": note }));
    out
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_string).collect()
}

fn values(v: Option<&Json>) -> Vec<String> {
    match v {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(list)) => list.iter().map(|x| s(Some(x))).collect(),
        Some(one) => vec![s(Some(one))],
    }
}

/// `xmlEscape()`.
fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// The query as Express's `qs` parses it: a repeated name an array, and
/// `a[b]=c` a structure (which the model refuses as `structured`).
#[tracing::instrument(level = "trace", skip_all)]
pub fn query_of(raw: &str) -> Map<String, Json> {
    let pairs = crate::js::form_decode(raw);
    let mut plain: Vec<(String, String)> = Vec::new();
    let mut out = Map::new();
    for (k, v) in pairs {
        if let Some(open) = k.find('[') {
            if open > 0 && k.ends_with(']') {
                let name = k[..open].to_string();
                let inner = k[open + 1..k.len() - 1].to_string();
                let held = out.entry(name).or_insert_with(|| json!({}));
                if let Some(o) = held.as_object_mut() {
                    o.insert(inner, Json::from(v));
                }
                continue;
            }
        }
        plain.push((k, v));
    }
    let folded = crate::js::fold(&plain);
    let mut merged = folded;
    for (k, v) in out {
        merged.insert(k, v);
    }
    merged
}

/// `URLSearchParams` over a query object: an array as the name repeated.
fn query_string(q: &Map<String, Json>, omit: &[&str]) -> String {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in q {
        if omit.contains(&k.as_str()) {
            continue;
        }
        match v {
            Json::Array(list) => {
                for one in list {
                    pairs.push((k.clone(), s(Some(one))));
                }
            }
            other => pairs.push((k.clone(), s(Some(other)))),
        }
    }
    crate::js::form_encode(&pairs)
}

impl AuthorizationEndpoint {
    fn bcp_enabled(&self) -> bool {
        crate::bcp::enabled(&self.settings, &self.mode)
    }

    fn capability(&self, base: &str, member: &str) -> Option<Vec<String>> {
        (self.capabilities)(base)
            .get(member)
            .and_then(Json::as_array)
            .map(|l| l.iter().map(|v| s(Some(v))).collect())
    }

    /// `refuseAuthorization()`: never redirected.
    fn refuse(
        &self,
        code: ErrorCode,
        status: u16,
        error: &str,
        description: &str,
    ) -> Answer {
        Answer::refusal(code, status, error, description)
    }

    /// `sessionStateOf(res, redirectUri)`.
    fn session_state(
        &self,
        ask: &AuthorizeAsk,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
    ) -> Option<String> {
        self.session_states.respond(
            &ask.request,
            || self.sign_on.session_of(&ask.request),
            client_id,
            redirect_uri,
            scope,
        )
    }

    /// `usesFragment(types, responseMode)`.
    fn uses_fragment(types: &[String], mode: &str) -> bool {
        mode == "fragment" || types.iter().any(|t| t != "code" && t != "none")
    }

    #[allow(clippy::too_many_arguments)]
    /// `redirectBack()`: the response by its mode. `fields` are in Node's
    /// order; `state` and `iss` follow them.
    async fn redirect_back(
        &self,
        ask: &AuthorizeAsk,
        redirect_uri: &str,
        state: Option<&str>,
        params: Vec<(String, String)>,
        fragment: bool,
        mode: &str,
        client_id: &str,
        scope: &str,
        ui_locales: &str,
    ) -> Answer {
        let refused = params.iter().any(|(name, _)| name == "error");
        let mut fields: Vec<(String, String)> = params
            .into_iter()
            .map(|(k, v)| {
                if k == "error_description" {
                    let clean = sanitize_description(&v);
                    (k, clean)
                } else {
                    (k, v)
                }
            })
            .collect();
        if let Some(st) = state {
            fields.push(("state".into(), st.to_string()));
        }
        fields.push(("iss".into(), ask.base.clone()));
        // On every authentication response, an error's and a JWT-secured
        // one's included (OpenID Connect Session Management section 3).
        if let Some(state) =
            self.session_state(ask, client_id, redirect_uri, scope)
        {
            fields.push(("session_state".into(), state));
        }
        if crate::jarm::is_jarm(mode) {
            // `jarmRedirect()`: the fields as one signed `response`, sent
            // by the mode's transport; one that cannot be made is a 400
            // rather than a response sent unsecured.
            let types: Vec<String> =
                vec![if fragment { "token" } else { "code" }.to_string()];
            return match self
                .jarm_target(
                    ask,
                    client_id,
                    redirect_uri,
                    &fields,
                    mode,
                    &types,
                )
                .await
            {
                Ok((true, jwt, _)) => self
                    .form_post(
                        ask,
                        redirect_uri,
                        &[("response".to_string(), jwt)],
                        client_id,
                        ui_locales,
                    )
                    .refusing(refused),
                Ok((false, _, url)) => Answer::redirect(&url).refusing(refused),
                Err((code, why)) => {
                    tracing::error!(
                        "{}oauth2: a JARM response could not be made: {}",
                        sts_core::log::tag(code),
                        why
                    );
                    Answer::refusal(code, 400, "invalid_request", &why)
                }
            };
        }
        if mode == "form_post" {
            return self
                .form_post(ask, redirect_uri, &fields, client_id, ui_locales)
                .refusing(refused);
        }
        let sep = if fragment {
            "#"
        } else if redirect_uri.contains('?') {
            "&"
        } else {
            "?"
        };
        Answer::redirect(&format!(
            "{}{}{}",
            redirect_uri,
            sep,
            crate::js::form_encode(&fields)
        ))
        .refusing(refused)
    }

    /// `formPostResponse()`: the fields as hidden inputs, a real submit
    /// button, and `/oauth2/autopost.js` by its hash and this response's
    /// nonce (ASVS 5.0.0 3.4.3, #2402). The policy is built from what the
    /// set drew, never from the page, which carries the client's `state`.
    fn form_post(
        &self,
        ask: &AuthorizeAsk,
        redirect_uri: &str,
        fields: &[(String, String)],
        _client_id: &str,
        ui_locales: &str,
    ) -> Answer {
        let html_attributes = self.pages.html_attributes(ask, ui_locales);
        let message = |key: &str| self.pages.message(ask, ui_locales, key);
        let h =
            |key: &str, params: &[(&str, &str)]| html_of(&message(key), params);
        let inputs: String = fields
            .iter()
            .map(|(n, v)| {
                format!(
                    "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                    esc(n),
                    esc(v)
                )
            })
            .collect();
        let rows: String = fields
            .iter()
            .map(|(n, v)| {
                format!("<div>{}: <code>{}</code></div>", esc(n), esc(v))
            })
            .collect();
        let mut scripts = sts_http::scripts::ScriptSet::new();
        let script = scripts.tag(
            "/oauth2/autopost.js",
            &sts_http::scripts::integrity_of(AUTOPOST_SCRIPT.as_bytes()),
            false,
        );
        let html = format!(
            "<!doctype html><html{}><head><meta charset=\"utf-8\"><title>{}</title><style>\
             body{{font-family:system-ui,sans-serif;margin:2rem;max-width:52rem;color:#222}}\
             code{{font-family:ui-monospace,Menlo,monospace;font-size:.85rem;background:#f4f4f8;\
             padding:.1rem .25rem;border-radius:3px;word-break:break-all}}.sub{{color:#666}}\
             .meta{{margin-top:1.5rem;font-size:.9rem;color:#444}}\
             button{{font:inherit;padding:.4rem .9rem}}</style></head><body>\
             <h1>{}</h1><p class=\"sub\">{}</p><form method=\"post\" action=\"{}\" id=\"oauth2-form\">{}\
             <div><button type=\"submit\">{}</button></div></form><div class=\"meta\"><div>{}</div>{}\
             <div>{}</div></div>{}</body></html>",
            html_attributes,
            esc(&text_of(&message("oauthPages.formPost.title"))),
            h("oauthPages.formPost.heading", &[]),
            h("oauthPages.formPost.sub", &[]),
            esc(redirect_uri),
            inputs,
            h("oauthPages.formPost.continue", &[]),
            h("oauthPages.formPost.postingTo", &[("uri", redirect_uri)]),
            rows,
            h("oauthPages.formPost.scriptNote", &[]),
            script,
        );
        let mut a = Answer::new(200, Body::Html(html));
        a.set(
            "Content-Security-Policy",
            &sts_http::csp::content_security_policy(&[(
                "script-src",
                Some(&scripts.sources()),
            )]),
        );
        a.set("Content-Type", "text/html; charset=utf-8");
        a.set("Cache-Control", "no-store");
        a
    }

    /// `checkRedirectUri()` (`oauth2_bcp.js`).
    fn check_redirect_uri(
        &self,
        client: &Json,
        client_id: &str,
        presented: &str,
    ) -> Result<(), (ErrorCode, String)> {
        let own = values(client.get("redirect_uris"));
        if !self.bcp_enabled() {
            if own.is_empty()
                || own.iter().any(|r| self.uri_matches(r, presented))
            {
                return Ok(());
            }
            return Err((codes::STS_OAUTH_0569, format!(
                "OIDC Core section 3.1.2.1: \"{}\" is not a redirect URI registered for this client, and a redirect_uri must match a registered one exactly.",
                presented)));
        }
        let Ok(parsed) = url::Url::parse(presented) else {
            return Err((codes::STS_OAUTH_0119, format!(
                "RFC 9700 section 2.1: redirect_uri must be an absolute URI. \"{}\" does not parse as one.",
                presented)));
        };
        if parsed.scheme() == "http"
            && !is_loopback(parsed.host_str().unwrap_or(""))
        {
            return Err((codes::STS_OAUTH_0120, format!(
                "RFC 9700 section 2.6: an authorization server must not allow a redirect URI using the http scheme, except for a native application redirecting to a loopback address (127.0.0.1, [::1] or localhost). \"{}\" is neither.",
                presented)));
        }
        let list = if !own.is_empty() {
            own
        } else {
            self.settings
                .value_of("oauth2.redirectUris")
                .as_list()
                .to_vec()
        };
        let oauth21 = self.settings.value_of("oauth2.oauth21").as_bool();
        // Section 2.3.1: a client registers ITS OWN redirect URI, so OAuth
        // 2.1 mode does not read the service-wide list.
        let list = if oauth21 && values(client.get("redirect_uris")).is_empty()
        {
            Vec::new()
        } else {
            list
        };
        if list.is_empty() && oauth21 {
            return Err(registered_client_refusal(client, client_id));
        }
        if list.is_empty() {
            return Err((codes::STS_OAUTH_0121, "RFC 9700 section 2.1 requires redirect_uri to be compared by exact string match against the URIs registered for this client, and none are registered. Add this URI to the oauth2.redirectUris setting (/admin/oauth2, or POST /admin-api/config), or register the client with its redirect_uris at POST /oauth2/register.".to_string()));
        }
        if list.iter().any(|r| self.uri_matches(r, presented)) {
            return Ok(());
        }
        Err((codes::STS_OAUTH_0122, format!(
            "RFC 9700 section 2.1: \"{}\" is not a redirect URI registered for this client, and a redirect_uri must match a registered one by exact string comparison (RFC 3986 section 6.2.1).",
            presented)))
    }

    /// `uriMatches()`: exact, or a loopback URI with any port where the
    /// realm allows it (RFC 8252 section 7.3).
    fn uri_matches(&self, registered: &str, presented: &str) -> bool {
        if registered == presented {
            return true;
        }
        if !self
            .settings
            .value_of("oauth2.loopbackPortWildcard")
            .as_bool()
        {
            return false;
        }
        let (Ok(a), Ok(b)) =
            (url::Url::parse(registered), url::Url::parse(presented))
        else {
            return false;
        };
        let (ha, hb) = (a.host_str().unwrap_or(""), b.host_str().unwrap_or(""));
        is_loopback(ha)
            && ha.eq_ignore_ascii_case(hb)
            && a.scheme() == b.scheme()
            && a.path() == b.path()
            && a.query() == b.query()
            && a.fragment() == b.fragment()
    }

    fn on(&self, setting: &str) -> bool {
        self.settings.value_of(setting).as_bool()
    }

    /// `pushedRedirectRelaxed()`: the address was let through at the push,
    /// on a credential that verified, and the setting still says so.
    fn pushed_redirect_relaxed(&self, ask: &AuthorizeAsk) -> bool {
        let Some(pushed) = ask
            .jar
            .as_ref()
            .and_then(|j| j.pushed.as_ref().filter(|_| j.source == "par"))
        else {
            return false;
        };
        pushed["clientAuthenticated"] == json!(true)
            && pushed["redirectUriAuthenticated"] == json!(true)
            && self.on("oauth2.parAllowUnregisteredRedirectUris")
    }

    /// `vetAuthorizationRequest(req)`: the request's parameters, or the
    /// refusal and whether it is redirected.
    fn vet(
        &self,
        ask: &AuthorizeAsk,
        input: &Map<String, Json>,
        relaxed: bool,
        pushed: bool,
    ) -> Result<Accepted, Box<Refused>> {
        let refuse = |code, error, description: String| {
            Box::new((
                None,
                Vetted {
                    redirect: false,
                    status: 400,
                    code,
                    error,
                    description,
                    page_key: None,
                    verified_redirect: false,
                },
            ))
        };
        let mut q = match crate::model::check("authorize", input, "query") {
            Ok(v) => v,
            Err(r) => {
                return Err(refuse(
                    codes::STS_OAUTH_0159,
                    "invalid_request",
                    r.detail,
                ))
            }
        };
        let client_id = s(q.get("client_id"));
        if !self.mode.issues_to_unregistered_applications() {
            let id = client_id.trim();
            if id.is_empty() {
                return Err(refuse(codes::STS_OAUTH_0948, "invalid_request", "The request names no client_id. In product mode this authorization server serves only a client registered ahead of time (the console, /admin-api, RFC 7591, an LDAP add under ou=applications or an OpenID Federation).".into()));
            }
            if self.clients.registered_by(id).is_empty() {
                return Err(refuse(codes::STS_OAUTH_0947, "invalid_client", format!(
                    "The client \"{}\" is not registered in this realm. In product mode this authorization server serves only a client registered ahead of time (the console, /admin-api, RFC 7591, an LDAP add under ou=applications or an OpenID Federation); one that was only seen is not registered.",
                    id)));
            }
        }
        let client = self.clients.client_config_of(&client_id);
        // A REPEATED PARAMETER (RFC 6749 section 3.1; OAuth 2.1 sections
        // 3.1 and 3.2): product refuses it as OAuth 2.1 mode does (ASVS
        // 5.0.0 15.3.7). Answered here, never redirected.
        if self.settings.value_of("oauth2.oauth21").as_bool()
            || self.mode.refuses_repeated_token_parameters()
        {
            if let Some((code, description)) = crate::oauth21::repeated_refusal(
                &crate::oauth21::repeated_in_query(input),
                "authorization request",
            ) {
                return Err(refuse(code, "invalid_request", description));
            }
        }
        // OAUTH 2.1: THE CLIENT FIRST, AND A DEFAULT redirect_uri (section
        // 4.1.1: OPTIONAL where exactly one is registered). Both refusals
        // are answered here, as a 400: there is no validated address yet.
        if self.settings.value_of("oauth2.oauth21").as_bool() {
            if client_id.trim().is_empty() {
                return Err(refuse(codes::STS_OAUTH_0144, "invalid_request", "RFC 9700 section 4.11.2, citing RFC 6749 section 4.1.2.1: an authorization server must not automatically redirect the user agent for an invalid combination of client_id and redirect_uri. This request names no client_id at all, so there is no client the redirect_uri could belong to — and reporting that BY redirecting to the URI is exactly what that paragraph forbids. It is answered here instead.".into()));
            }
            if s(q.get("redirect_uri")).is_empty() {
                let own = values(client.get("redirect_uris"));
                if own.len() == 1 {
                    // The ONE registered URI comes off the entry, which an
                    // `ldapmodify` reaches without any check: held to the
                    // schema's test before it is used.
                    if let Some(problem) =
                        crate::model::redirect_uri_problem(&own[0], true)
                    {
                        return Err(refuse(codes::STS_OAUTH_0274, "invalid_request", format!(
                            "OAuth 2.1 ({}) section 4.1.1: this request named no redirect_uri, and the one client \"{}\" has registered cannot be used — it {}. Correct the entry on /admin/applications.",
                            OAUTH21_DRAFT, client_id, problem)));
                    }
                    q.insert("redirect_uri".into(), Json::from(own[0].clone()));
                } else if own.len() > 1 {
                    return Err(refuse(codes::STS_OAUTH_0273, "invalid_request", format!(
                        "OAuth 2.1 ({}) section 4.1.1: redirect_uri is REQUIRED when a client has registered more than one, and client \"{}\" has {}. Send the one this request should be answered at.",
                        OAUTH21_DRAFT, client_id, own.len())));
                } else {
                    let (code, why) =
                        registered_client_refusal(&client, &client_id);
                    return Err(refuse(code, "invalid_request", why));
                }
            }
        }
        let redirect_uri = s(q.get("redirect_uri"));
        if redirect_uri.is_empty() {
            let mut r = refuse(
                codes::STS_OAUTH_0160,
                "invalid_request",
                if q.contains_key("redirect_uri") {
                    "A valid absolute redirect_uri is required.".into()
                } else {
                    "This authorization request has no redirect_uri, and one is required: without it there is nowhere to send the response.".into()
                },
            );
            if q.contains_key("redirect_uri") {
                r.1.page_key =
                    Some(format!("{}-empty", codes::STS_OAUTH_0160.as_str()));
            }
            return Err(r);
        }
        if let Err((code, description)) =
            self.check_redirect_uri(&client, &client_id, &redirect_uri)
        {
            // RFC 9126 section 2.4, the one way past it: the caller says
            // that the client authenticated when it pushed.
            if !relaxed {
                return Err(refuse(code, "invalid_request", description));
            }
            tracing::info!(
                "oauth2: client \"{client_id}\" pushed the unregistered \
                 redirect_uri \"{redirect_uri}\" after authenticating, \
                 which oauth2.parAllowUnregisteredRedirectUris accepts (RFC \
                 9126 section 2.4)."
            );
        }
        // A REDIRECT URI VERIFIED AS THE CLIENT'S OWN (Node's #26,
        // 2026-11-15): a REGISTERED client, and an address matched against
        // the URIs registered for IT — not the service-wide
        // oauth2.redirectUris list, nor a relaxed pushed address. Only this kind of address may carry an
        // RFC 8707 `invalid_target` back with nobody signed in; see the
        // STS-OAUTH-0950 refusal below.
        let verified_redirect = values(client.get("redirect_uris"))
            .iter()
            .any(|r| self.uri_matches(r, &redirect_uri));
        let response_mode = s(q.get("response_mode"));
        if response_mode == "form_post"
            && crate::model::is_private_use_redirect(&redirect_uri)
        {
            return Err(refuse(codes::STS_OAUTH_0270, "invalid_request", format!(
                "response_mode=form_post cannot be answered at \"{}\": it is a native application's private-use URI, and an operating system hands a protocol handler the URL and never a request body. Use response_mode=query (or fragment).",
                redirect_uri)));
        }
        let redirectable =
            |q: &Map<String, Json>, code, error, description: String| {
                Box::new((
                    Some(q.clone()),
                    Vetted {
                        redirect: true,
                        status: 400,
                        code,
                        error,
                        description,
                        page_key: None,
                        verified_redirect: false,
                    },
                ))
            };
        if self.bcp_enabled() && client_id.trim().is_empty() {
            return Err(refuse(codes::STS_OAUTH_0144, "invalid_request", "RFC 9700 section 4.11.2, citing RFC 6749 section 4.1.2.1: an authorization server must not automatically redirect the user agent for an invalid combination of client_id and redirect_uri. This request names no client_id at all, so there is no client the redirect_uri could belong to — and reporting that BY redirecting to the URI is exactly what that paragraph forbids. It is answered here instead.".into()));
        }
        if client_id.is_empty() {
            return Err(redirectable(
                &q,
                codes::STS_OAUTH_0161,
                "invalid_request",
                "client_id is required.".into(),
            ));
        }
        if let Some(t) = q.get("tenant") {
            let realm = sts_core::realm::current_id();
            let realm = if realm.is_empty() {
                "default".to_string()
            } else {
                realm
            };
            if s(Some(t)) != realm {
                return Err(redirectable(&q, codes::STS_OAUTH_0688, "invalid_request", format!(
                    "tenant \"{}\" is not this authorization server's tenant (\"{}\"); a tenant is chosen by the path the request is sent to.",
                    s(Some(t)), realm)));
            }
        }
        let raw_type = s(q.get("response_type"));
        let types = words(&raw_type);
        if types.len() > 1 && types.iter().any(|t| t == "none") {
            return Err(redirectable(&q, codes::STS_OAUTH_0606, "unsupported_response_type", format!(
                "response_type \"none\" asks for no credential at all (Multiple Response Type Encoding Practices section 4), so it cannot be combined with \"{}\".",
                types.iter().filter(|t| *t != "none").cloned().collect::<Vec<_>>().join(" "))));
        }
        let known = ["code", "token", "id_token", "none"];
        if types.is_empty()
            || types.iter().any(|t| !known.contains(&t.as_str()))
        {
            let named = raw_type.trim().to_string();
            let mut r = redirectable(
                &q,
                codes::STS_OAUTH_0162,
                "unsupported_response_type",
                if named.is_empty() {
                    "This request names no response_type, and every authorization request must name one (RFC 6749 section 3.1.1).".into()
                } else {
                    format!("response_type \"{}\" is not supported.", named)
                },
            );
            if !named.is_empty() {
                r.1.page_key = Some(format!(
                    "{}-unsupported",
                    codes::STS_OAUTH_0162.as_str()
                ));
            }
            return Err(r);
        }
        let mut sorted = types.clone();
        sorted.sort();
        if let Some(advertised) =
            self.capability(&ask.base, "response_types_supported")
        {
            let offered = advertised.iter().any(|one| {
                let mut w = words(one);
                w.sort();
                w == sorted
            });
            if !offered {
                return Err(redirectable(&q, codes::STS_OAUTH_0163, "unsupported_response_type", format!(
                    "The \"{}\" authorization server advertises response_types_supported {} and this request asks for \"{}\". What its metadata says is what it does — the document is this authorization server rather than a description of one.",
                    crate::authorization_servers::current(), json!(advertised), types.join(" "))));
            }
        }
        if !response_mode.is_empty() {
            if let Some(modes) =
                self.capability(&ask.base, "response_modes_supported")
            {
                if !modes.contains(&response_mode) {
                    return Err(redirectable(&q, codes::STS_OAUTH_0164, "invalid_request", format!(
                        "The \"{}\" authorization server advertises response_modes_supported {} and this request asks for \"{}\". It is refused rather than answered with a redirect, because a client that asked for a mode this server does not perform would otherwise wait for a response that never arrives — which is a failure with nothing at this end to point at.{}",
                        crate::authorization_servers::current(), json!(modes), response_mode,
                        if response_mode == "web_message" { " `web_message` in particular is postMessage-based, and this service has no browser messaging of any kind: no page here posts a message, receives one, or frames anything." } else { "" })));
                }
            }
        }
        if response_mode == "query"
            && types.iter().any(|t| t == "token" || t == "id_token")
        {
            return Err(redirectable(&q, codes::STS_OAUTH_0607, "invalid_request", format!(
                "response_mode=query cannot carry response_type \"{}\": a response returning a token or an ID Token MUST NOT use the query encoding (OAuth 2.0 Multiple Response Type Encoding Practices section 2.1). Use fragment or form_post.",
                raw_type)));
        }
        let key_binding = !matches!(
            self.settings.value_of("oauth2.keyBinding"),
            sts_core::settings::SettingValue::Bool(false)
        );
        let scope = s(q.get("scope"));
        if !key_binding && words(&scope).iter().any(|w| w == "bound_key") {
            let kept: Vec<String> = words(&scope)
                .into_iter()
                .filter(|w| w != "bound_key")
                .collect();
            q.insert("scope".into(), json!(kept.join(" ")));
        }
        let scope = s(q.get("scope"));
        if words(&scope).iter().any(|w| w == "bound_key") {
            if s(q.get("dpop_jkt")).is_empty() {
                return Err(redirectable(&q, codes::STS_OAUTH_0704, "invalid_request", "The bound_key scope requires dpop_jkt on the authorization request: the ID Token is bound to that DPoP key (OpenID Connect Key Binding section 3).".into()));
            }
            if types.join(" ") != "code" {
                return Err(redirectable(&q, codes::STS_OAUTH_0705, "invalid_request", "The bound_key scope is honoured with response_type=code only: an ID Token from the authorization endpoint carries no DPoP proof to bind it to (OpenID Connect Key Binding section 3).".into()));
            }
        }
        // `jarm.modeProblem()`, JARM section 2.3.1: `query.jwt` carries no
        // token in clear, and a JWT that is only signed is clear.
        if response_mode == "query.jwt"
            && types.iter().any(|t| t == "token" || t == "id_token")
        {
            let client_id = s(q.get("client_id"));
            let registered = self.clients.client_config_of(&client_id);
            if s(registered.get(crate::jarm::ENC_MEMBER)).trim().is_empty() {
                return Err(redirectable(
                    &q,
                    codes::STS_OAUTH_0587,
                    "invalid_request",
                    format!(
                        "response_mode=query.jwt may not carry a response \
                         type with token or id_token unless the response is \
                         encrypted (JARM section 2.3.1), and this client \
                         registered no {}.",
                        crate::jarm::ENC_MEMBER
                    ),
                ));
            }
        }
        let method = s(q.get("code_challenge_method"));
        if !method.is_empty() {
            if let Some(pkce) =
                self.capability(&ask.base, "code_challenge_methods_supported")
            {
                if !pkce.contains(&method) {
                    return Err(redirectable(&q, codes::STS_OAUTH_0165, "invalid_request", format!(
                        "The \"{}\" authorization server advertises code_challenge_methods_supported {} and this request asks for \"{}\".",
                        crate::authorization_servers::current(), json!(pkce), method)));
                }
            }
        }
        // RFC 9470: a value that cannot be one is refused by name rather
        // than dropped, since a request asking for less than it wrote would
        // be met by an authentication it never asked for.
        let acr_values = s(q.get("acr_values"));
        let unusable = crate::step_up::unusable_acr_values(&acr_values);
        if !unusable.is_empty() {
            let shown: Vec<String> = unusable
                .iter()
                .map(|one| {
                    let start: String = one.chars().take(60).collect();
                    json!(start).to_string()
                })
                .collect();
            return Err(redirectable(
                &q,
                codes::STS_OAUTH_0509,
                "invalid_request",
                format!(
                    "acr_values: {} cannot be an acr value — a value is \
                     printable ASCII with no double quote or backslash.",
                    shown.join(", ")
                ),
            ));
        }
        let id_token_asked = types.iter().any(|t| t == "id_token");
        if id_token_asked && !words(&scope).iter().any(|w| w == "openid") {
            return Err(redirectable(&q, codes::STS_OAUTH_0560, "invalid_scope", format!(
                "response_type \"{}\" asks for an ID Token, and an OpenID Connect request MUST carry the openid scope (OIDC Core section 3.1.2.1). Add openid to scope.",
                raw_type)));
        }
        let prompt = words(&s(q.get("prompt")));
        if prompt.iter().any(|p| p == "none") && prompt.len() > 1 {
            return Err(redirectable(&q, codes::STS_OAUTH_0561, "invalid_request", format!(
                "prompt \"{}\" combines none with another value, and OIDC Core section 3.1.2.1 says that is an error: none forbids every prompt the others ask for.",
                s(q.get("prompt")))));
        }
        let implicit = id_token_asked && !types.iter().any(|t| t == "code");
        if id_token_asked && s(q.get("nonce")).is_empty() {
            return Err(redirectable(&q, codes::STS_OAUTH_0562, "invalid_request", format!(
                "This request has no nonce, and response_type \"{}\" returns an ID Token from the authorization endpoint, for which OIDC Core makes nonce REQUIRED (section {}): it is what the client checks the ID Token against to detect a replay.",
                raw_type,
                if implicit { "3.2.2.1, the implicit flow" } else { "3.3.2.1, the hybrid flow" })));
        }
        if implicit {
            if let Ok(u) = url::Url::parse(&redirect_uri) {
                if u.scheme() == "http"
                    && !["localhost", "127.0.0.1", "[::1]"]
                        .contains(&u.host_str().unwrap_or(""))
                {
                    return Err(refuse(codes::STS_OAUTH_0563, "invalid_request", format!(
                        "OIDC Core section 3.2.2.1: the implicit flow MUST NOT use an http redirect_uri unless the client is a native application redirecting to localhost, 127.0.0.1 or [::1]. \"{}\" is neither, and the tokens would cross the network in clear.",
                        redirect_uri)));
                }
            }
        }
        let flows = self.clients.declared_flows_of(&client_id);
        let asked_type = sorted.join(" ");
        if let Some(declared) = flows
            .as_ref()
            .and_then(|f| f.get("response_types"))
            .and_then(Json::as_array)
        {
            let list: Vec<String> =
                declared.iter().map(|v| s(Some(v))).collect();
            if !list.contains(&asked_type) {
                return Err(redirectable(&q, codes::STS_OAUTH_0597, "unauthorized_client", format!(
                    "Client \"{}\" declares response_types {}, and this request asks for \"{}\" (RFC 7591 section 2).",
                    client_id, json!(list), raw_type)));
            }
        }
        let declares_implicit = flows
            .as_ref()
            .and_then(|f| f.get("grant_types"))
            .and_then(Json::as_array)
            .is_some_and(|g| g.iter().any(|v| v == "implicit"));
        let declares_types = flows
            .as_ref()
            .and_then(|f| f.get("response_types"))
            .is_some_and(|v| !v.is_null());
        if !asked_type.is_empty()
            && asked_type != "code"
            && self.mode.narrows_undeclared_grants()
            && !declares_types
            && !declares_implicit
        {
            return Err(redirectable(&q, codes::STS_OAUTH_0597, "unauthorized_client", format!(
                "Client \"{}\" declares no response_types, so it may use response_type=code alone (RFC 7591 section 2).",
                client_id)));
        }
        if let Some((code, error, description)) =
            self.check_authorization_request(&q, &types, &client)
        {
            return Err(redirectable(&q, code, error, description));
        }
        // FAPI (#138): the profile's own rules beyond RFC 9700 mode. A
        // redirect_uri it refuses is not an address to answer at.
        let asked = crate::fapi::Asked {
            params: &Json::Object(q.clone()),
            pushed,
        };
        let fapi = crate::fapi::Fapi::of(&self.settings);
        if let Some(no) = fapi.authorization_refusal(asked) {
            return Err(if no.code == codes::STS_OAUTH_0574 {
                refuse(no.code, no.error, no.description)
            } else {
                redirectable(&q, no.code, no.error, no.description)
            });
        }
        // RFC 8707's registered targets.
        let resources = values(q.get("resource"));
        if let Ok(asked) = parse_resource_indicators(&resources) {
            let targets = RegisteredTargets {
                clients: self.clients.as_ref(),
                settings: &self.settings,
            };
            let strangers =
                targets.unregistered(&asked, std::slice::from_ref(&ask.base));
            if !strangers.is_empty() {
                // REDIRECTED EVEN WITH NOBODY SIGNED IN, ONCE THE ADDRESS IS
                // THE CLIENT'S OWN (Node's #26, rcbj, 2026-11-15): RFC 9700
                // section 4.11.2's danger is a browser forwarded to an
                // address nobody vouched for; a registered client's own
                // registered redirect URI, carrying only `invalid_target`
                // and the request's `state`, is neither.
                let mut r = redirectable(
                    &q,
                    codes::STS_OAUTH_0950,
                    "invalid_target",
                    format!(
                        "RFC 8707 section 2: the resource {}",
                        describe_unregistered(&strangers)
                    ),
                );
                r.1.verified_redirect = verified_redirect;
                return Err(r);
            }
        }
        // THE MODES THIS CLIENT MAY ASK FOR (#2247), ASKED LAST: a request
        // any earlier check refuses keeps that answer. The mode judged is
        // the one named or, where none is, the response type's default.
        let stored = self.clients.allowed_response_modes_of(&client_id);
        let known = client.get("known") == Some(&json!(true));
        let allowed = stored.clone().or_else(|| {
            (known && self.mode.derives_empty_response_modes())
                .then(|| crate::clients::derived_response_modes(flows.as_ref()))
        });
        if let Some(allowed) = allowed {
            let effective = if !response_mode.is_empty() {
                response_mode.clone()
            } else if types.iter().all(|t| t == "code" || t == "none") {
                "query".to_string()
            } else {
                "fragment".to_string()
            };
            if !allowed.contains(&effective) {
                return Err(redirectable(&q, codes::STS_OAUTH_1016, "unauthorized_client", format!(
                    "Client \"{}\" may use response_mode {}{}, and this request {}. Ask for one of the modes listed.",
                    client_id,
                    json!(allowed),
                    if stored.is_some() {
                        " (oauthResponseMode)"
                    } else {
                        " (derived from its response types; oauthResponseMode lists none)"
                    },
                    if response_mode.is_empty() {
                        format!("names none, so it would be answered in \"{}\", the default for response_type \"{}\"", effective, raw_type)
                    } else {
                        format!("asks for \"{}\"", effective)
                    })));
            }
        }
        Ok((q, types, client))
    }

    /// `bcp.checkAuthorizationRequest()`.
    fn check_authorization_request(
        &self,
        q: &Map<String, Json>,
        types: &[String],
        client: &Json,
    ) -> Option<(ErrorCode, &'static str, String)> {
        if !self.bcp_enabled() {
            return None;
        }
        let waived = self
            .settings
            .value_of("oauth2.allowImplicitTokenResponses")
            .as_bool()
            && !self.settings.value_of("oauth2.oauth21").as_bool();
        if types.iter().any(|t| t == "token") && !waived {
            return Some((codes::STS_OAUTH_0126, "unsupported_response_type", format!(
                "RFC 9700 section 2.1.2: clients should not use the implicit grant or any other response type that issues an access token from the authorization endpoint. Use response_type=code{}.",
                if types.iter().any(|t| t == "id_token") { " or code id_token" } else { "" })));
        }
        let confidential = crate::bcp::is_confidential(client);
        let challenge = s(q.get("code_challenge"));
        let oauth21 = self.settings.value_of("oauth2.oauth21").as_bool();
        // OAUTH 2.1 — PKCE FOR CONFIDENTIAL CLIENTS TOO, and the method
        // REQUIRED (`oauth21.pkceDecision()`): asked first and only in that
        // mode; "confidential" is a credential this service can check.
        if oauth21 && types.iter().any(|t| t == "code") {
            if !challenge.is_empty() {
                if s(q.get("code_challenge_method")).is_empty() {
                    return Some((codes::STS_OAUTH_0276, "invalid_request", format!(
                        "OAuth 2.1 ({}) section 4.1.1: code_challenge_method is REQUIRED — send code_challenge_method=S256. RFC 7636 read an absent method as plain; OAuth 2.1 removed that default and forbids plain (section 7.5.2).",
                        OAUTH21_DRAFT)));
                }
            } else {
                let checked = confidential
                    && crate::bcp::credential_on_file(client, None);
                let openid =
                    words(&s(q.get("scope"))).iter().any(|w| w == "openid");
                let nonce = !s(q.get("nonce")).is_empty();
                if !(checked && openid && nonce) {
                    let mut missing: Vec<&str> = Vec::new();
                    if !checked {
                        missing.push("the client is not confidential with a credential on file");
                    }
                    if !openid {
                        missing.push("the request is not OpenID Connect (no openid scope)");
                    }
                    if !nonce {
                        missing.push("the request carries no nonce");
                    }
                    return Some((codes::STS_OAUTH_0275, "invalid_request", format!(
                        "OAuth 2.1 ({}) section 7.5.1.1: code_challenge and code_verifier are REQUIRED for every client, confidential ones included, unless a confidential client is relying on the OpenID Connect nonce instead — and here {}. Send code_challenge with code_challenge_method=S256.",
                        OAUTH21_DRAFT, missing.join(", and "))));
                }
            }
        }
        if types.iter().any(|t| t == "code") && challenge.is_empty() && !oauth21
        {
            if !confidential {
                return Some((codes::STS_OAUTH_0127, "invalid_request", "RFC 9700 section 2.1.1: public clients must use PKCE (RFC 7636). Send code_challenge and code_challenge_method=S256. A client registered here with a token_endpoint_auth_method other than \"none\" is treated as confidential, for which PKCE is RECOMMENDED rather than required.".into()));
            }
            if self.mode.requires_pkce_of_every_client() {
                return Some((codes::STS_OAUTH_1002, "invalid_request", "This server requires PKCE (RFC 7636) of every client. Send code_challenge and code_challenge_method=S256.".into()));
            }
            tracing::warn!(
                "RFC 9700 section 2.1.1: confidential client \"{}\" sent no code_challenge. PKCE is RECOMMENDED for confidential clients; the request is answered, and this is the SHOULD it did not follow.",
                s(q.get("client_id")));
        }
        if !challenge.is_empty() {
            let method = match s(q.get("code_challenge_method")) {
                m if m.is_empty() => "plain".to_string(),
                m => m,
            };
            if method != "S256" {
                return Some((codes::STS_OAUTH_0128, "invalid_request", format!(
                    "RFC 9700 section 2.1.1: use a code challenge method that does not expose the verifier. S256 is currently the only one, and it is the only value code_challenge_methods_supported advertises in this mode. \"{}\" is refused.",
                    method)));
            }
            let well_formed = challenge.len() == 43
                && challenge.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                });
            if !well_formed {
                return Some((codes::STS_OAUTH_0129, "invalid_request", format!(
                    "RFC 7636 section 4.2: an S256 code_challenge is the base64url encoding, without padding, of the SHA-256 of the code_verifier — 43 characters. This one is {}.",
                    challenge.encode_utf16().count())));
            }
        }
        if types.iter().any(|t| t == "id_token") && s(q.get("nonce")).is_empty()
        {
            return Some((codes::STS_OAUTH_0130, "invalid_request", "RFC 9700 section 2.1.1: the OpenID Connect nonce must be transaction-specific and bound to the user-agent transaction, and a response_type naming id_token must carry one — it is what a client validates the id_token against to detect an injected code.".into()));
        }
        None
    }

    /// The endpoint.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answer(&self, ask: &AuthorizeAsk) -> Answer {
        let input = if ask.method.eq_ignore_ascii_case("POST") {
            let kind = ask
                .content_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if kind != "application/x-www-form-urlencoded" {
                return self.refuse(codes::STS_OAUTH_0564, 400, "invalid_request", &format!(
                    "An authorization request sent with POST is form-serialized — Content-Type application/x-www-form-urlencoded (OIDC Core section 3.1.2.1, section 13.2). This one is \"{}\".",
                    if kind.is_empty() { "(none)" } else { &kind }));
            }
            crate::js::fold(&crate::js::form_decode(&ask.body))
        } else {
            query_of(&ask.query)
        };
        let client_id = s(input.get("client_id"));
        // A relying party of a federation registers with its first request.
        // One that does not is answered here: no address of it is known.
        if let Err(no) = ask
            .federation
            .register(ask, &client_id, &input, false)
            .await
        {
            let mut a =
                self.refuse(no.code, no.status, &no.error, &no.description);
            a.set("Cache-Control", "no-store");
            return a;
        }
        let client = self.clients.client_config_of(&client_id);
        // authorizeWithClient(): a JWT-secured request is resolved first,
        // and its parameters are the request from here on.
        let mut ask = ask.clone();
        let mut input = input;
        let secured = !s(input.get("request")).is_empty()
            || !s(input.get("request_uri")).is_empty();
        match &self.request_objects {
            None if secured => {
                let mut a = self.refuse_on(&ask, &input, codes::STS_OAUTH_0340, 400, "request_not_supported",
                    "This authorization server does not yet read a request object (RFC 9101) or a pushed request_uri (RFC 9126): send the parameters on the request itself.", None);
                a.set("Cache-Control", "no-store");
                return a;
            }
            Some(objects)
                if secured
                    || objects
                        .signed_required(&client, &client_id, &ask.base) =>
            {
                let issuer = crate::jwt_access_token::JwtAccessTokens::new(
                    self.settings.clone(),
                )
                .issuer_for(&ask.base);
                match objects
                    .resolve(
                        &input,
                        &client,
                        &issuer,
                        &ask.base,
                        &crate::authorization_servers::current(),
                    )
                    .await
                {
                    Err((code, error, description)) => {
                        tracing::info!(
                            "oauth2: an authorization request from \"{}\" \
                                 was refused ({}): {}",
                            if client_id.is_empty() {
                                "(no client_id)"
                            } else {
                                &client_id
                            },
                            error,
                            description
                        );
                        let mut a = self.refuse_on(
                            &ask,
                            &input,
                            code,
                            400,
                            error,
                            &description,
                            None,
                        );
                        a.set("Cache-Control", "no-store");
                        return a;
                    }
                    Ok(Some(resolved)) => {
                        input = resolved.params;
                        ask.jar = Some(resolved.jar);
                    }
                    Ok(None) => {}
                }
            }
            _ => {}
        }
        // withIdTokenHint(): its verdict, which the request reads later.
        let hint = s(input.get("id_token_hint"));
        if !hint.is_empty() {
            ask.hint = Some(self.verify_id_token_hint(&ask, &hint, &client_id));
        }
        let ask = &ask;
        // pushedRequestPolicyRefusal(): a realm or client requiring PAR.
        let pushed = ask.jar.as_ref().is_some_and(|j| j.source == "par");
        let mut required_by: Vec<String> = Vec::new();
        if self
            .settings
            .value_of("oauth2.requirePushedAuthorizationRequests")
            .as_bool()
        {
            required_by
                .push("oauth2.requirePushedAuthorizationRequests".into());
        }
        if client.get("require_pushed_authorization_requests")
            == Some(&Json::Bool(true))
        {
            required_by.push(format!(
                "client \"{}\"'s require_pushed_authorization_requests",
                client_id
            ));
        }
        // FAPI 2.0 section 5.3.2.2 item 3 (#140).
        if crate::fapi::Fapi::of(&self.settings).second() {
            required_by.push("the FAPI 2.0 Security Profile".into());
        }
        if !pushed && !required_by.is_empty() {
            return self.refuse_on(ask, &input, codes::STS_OAUTH_0419, 400, "invalid_request", &format!(
                "this authorization request was not pushed, and {} says pushed authorization requests are the only means of sending one here (RFC 9126 section 4). POST the parameters to {}/oauth2/par first and send the request_uri it answers with.",
                required_by.join(" and "), ask.base), None);
        }
        // ASVS 10.4.15 (#2185): details only in a pushed request, where the
        // realm says so. `input` is the request object's parameters where
        // one was passed by value, whose details are an array.
        let carries_details = match input.get("authorization_details") {
            None | Some(Json::Null) => false,
            Some(Json::String(one)) => !one.trim().is_empty(),
            Some(_) => true,
        };
        if !pushed
            && carries_details
            && self.on("oauth2.authorizationDetailsRequirePar")
        {
            return self.refuse_on(ask, &input, codes::STS_OAUTH_1015, 400, "invalid_request", &format!(
                "this authorization request carries authorization_details and was not pushed, and oauth2.authorizationDetailsRequirePar says rich authorization requests are accepted only through pushed authorization requests (RFC 9126, RFC 9396). POST the parameters to {}/oauth2/par first and send the request_uri it answers with.",
                ask.base), None);
        }
        // Pushed as plain parameters before a signed object was required.
        if ask
            .jar
            .as_ref()
            .is_some_and(|j| j.source == "par" && j.alg.is_empty())
            && self.request_objects.as_ref().is_some_and(|o| {
                o.signed_required(&client, &client_id, &ask.base)
            })
        {
            return self.refuse_on(ask, &input, codes::STS_OAUTH_0426, 400, "invalid_request", "this request_uri was pushed as plain parameters, and a signed request object is required here now (RFC 9101 section 10.5, RFC 9126 sections 2.3 and 7.4). Push the request again as a signed `request`.", None);
        }
        let relaxed = self.pushed_redirect_relaxed(ask);
        let (q, types, client) = match self.vet(ask, &input, relaxed, pushed) {
            Ok(v) => v,
            Err(e) if e.0.is_none() || !e.1.redirect => {
                let v = e.1;
                return self.refuse_on(
                    ask,
                    &input,
                    v.code,
                    v.status,
                    v.error,
                    &v.description,
                    v.page_key.as_deref(),
                );
            }
            Err(e) => {
                let (q, v) = *e;
                let q = q.unwrap_or_default();
                let session = self.sign_on.session_of(&ask.request);
                // `redirectPolicyFor()`'s `verifiedRedirect` (#26) redirects
                // as a session does; every other refusal keeps the rule.
                return self
                    .fail_keyed(
                        ask,
                        &q,
                        session.is_some() || v.verified_redirect,
                        v.code,
                        v.error,
                        &v.description,
                        v.page_key.as_deref(),
                    )
                    .await;
            }
        };
        self.authorize(ask, q, types, client).await
    }

    /// `verifyIdTokenHint(req, hint, clientId)` for the realm's base: the
    /// verdict the RP-Initiated Logout endpoint reads too (`{ ok, sub,
    /// claims }`, or `{ ok: false, reason, params, why }`).
    #[tracing::instrument(level = "debug", skip(self, hint))]
    pub fn verify_hint(&self, base: &str, hint: &str, client_id: &str) -> Json {
        let ask = AuthorizeAsk {
            base: base.to_string(),
            ..AuthorizeAsk::default()
        };
        self.verify_id_token_hint(&ask, hint, client_id)
    }

    /// `verifyIdTokenHint(req, hint, clientId)`: an ID Token this service
    /// issued to this client — the realm's own key, or one of the client's
    /// secrets for an HMAC one — or why not. Each refusal names its
    /// `reason` (#1326), the key of the error page's sentence, and `why`,
    /// the English detail.
    fn verify_id_token_hint(
        &self,
        ask: &AuthorizeAsk,
        hint: &str,
        client_id: &str,
    ) -> Json {
        let refused = |reason: &str, params: Json, why: String| {
            json!({ "ok": false, "reason": reason, "params": params,
                    "why": why })
        };
        // Said once the signature held (#1330): what the hint names is
        // this service's own word then, and a caller's until then.
        let signed = |mut refusal: Json| {
            refusal["signatureVerified"] = json!(true);
            refusal
        };
        let parts: Vec<&str> = hint.split('.').collect();
        if parts.len() == 5 {
            return refused("encrypted", json!({}), "the id_token_hint is encrypted (a JWE), and this service reads only the signed ID Token it issued — send that, as section 3.1.2.1 has the client do.".into());
        }
        let Ok(header) = crate::js::segment_json(hint, 0) else {
            return refused(
                "notJwt",
                json!({}),
                "the id_token_hint is not a JWT.".into(),
            );
        };
        let alg = s(header.get("alg"));
        if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
            return refused("unsigned",
                json!({ "alg": if alg.is_empty() { "none" } else { &alg } }),
                format!(
                "the id_token_hint is unsigned (alg {}), and every ID Token this service issues is signed, so it is not one this service issued.",
                if alg.is_empty() { "missing" } else { &alg }));
        }
        let now = ((self.now_ms)() / 1000.0).floor() as i64;
        let verified: Result<Json, String> = if alg.starts_with("HS") {
            // EVERY SECRET THE CLIENT HOLDS (2026-10-01): a rotation may
            // have put another in front of the one that signed the hint.
            let registered = self.clients.client_config_of(client_id);
            let mut held: Vec<String> = registered
                .get("client_secrets")
                .and_then(Json::as_array)
                .map(|l| l.iter().map(|o| s(o.get("secret"))).collect())
                .unwrap_or_default();
            held.retain(|x| !x.is_empty());
            if held.is_empty() {
                let one = s(registered.get("client_secret"));
                if !one.is_empty() {
                    held.push(one);
                }
            }
            if held.is_empty() {
                return refused("noSecret",
                    json!({ "alg": alg, "client": client_id }),
                    format!(
                    "the id_token_hint is signed with {} and client \"{}\" has no client_secret to verify it with.",
                    alg, client_id));
            }
            let mut last = Err(String::new());
            for secret in held {
                last = sts_crypto::keys::JwsKey::from_jwk(&json!({
                    "kty": "oct",
                    "k": sts_crypto::b64::encode(secret.as_bytes()),
                }))
                .map_err(|e| e.to_string())
                .and_then(|key| {
                    let algs = [alg.as_str()];
                    sts_crypto::jws::verify_compact(
                        hint,
                        &key,
                        &sts_crypto::jws::VerifyOptions {
                            algorithms: &algs,
                            empty_payload: false,
                            policy: sts_crypto::keys::KeyPolicy::LENIENT,
                        },
                    )
                    .map(|v| v.claims.unwrap_or(Json::Null))
                    .map_err(|e| e.to_string())
                });
                if last.is_ok() {
                    break;
                }
            }
            last
        } else {
            match self.signer.as_ref() {
                None => Err("no key is held to verify it".into()),
                Some(signer) => signer.verify_own_signature(hint, now),
            }
        };
        let claims = match verified {
            Ok(c) => c,
            Err(e) => {
                return refused("signature", json!({}), format!(
                    "the id_token_hint did not verify as an ID Token this service issued: {}.",
                    e.trim_end_matches('.')));
            }
        };
        let issuer = crate::jwt_access_token::JwtAccessTokens::new(
            self.settings.clone(),
        )
        .issuer_for(&ask.base);
        let iss = s(claims.get("iss"));
        if iss != issuer {
            return signed(refused(
                if iss.is_empty() { "noIssuer" } else { "issuer" },
                json!({ "iss": iss, "issuer": issuer }),
                format!(
                    "{}, and this authorization server is \"{}\".",
                    if iss.is_empty() {
                        "the id_token_hint names no issuer (no iss)".to_string()
                    } else {
                        format!("the id_token_hint was issued by \"{}\"", iss)
                    },
                    issuer
                ),
            ));
        }
        let audiences: Vec<String> = match claims.get("aud") {
            Some(Json::Array(l)) => l.iter().map(|a| s(Some(a))).collect(),
            Some(one) => vec![s(Some(one))],
            None => Vec::new(),
        };
        if !audiences.iter().any(|a| a == client_id) {
            return signed(refused(
                "audience",
                json!({ "aud": audiences.join(", "), "client": client_id }),
                format!(
                    "the id_token_hint was issued to {}, not to client \"{}\".",
                    crate::js::stringify(
                        claims.get("aud").unwrap_or(&Json::Null)
                    ),
                    client_id
                ),
            ));
        }
        let typ = s(header.get("typ")).to_ascii_lowercase();
        if claims.get("events").is_some()
            || typ.contains("logout+jwt")
            || typ.contains("at+jwt")
        {
            return signed(refused(
                "signature",
                json!({}),
                "the id_token_hint is not an ID Token.".into(),
            ));
        }
        json!({ "ok": true, "sub": s(claims.get("sub")), "claims": claims })
    }

    /// `fail(error, description)`: redirected to the client, or — in RFC
    /// 9700 mode, with nobody signed in and no `prompt=none` — answered
    /// here (section 4.11.2).
    async fn fail(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        has_session: bool,
        code: ErrorCode,
        error: &str,
        description: &str,
    ) -> Answer {
        self.fail_keyed(ask, q, has_session, code, error, description, None)
            .await
    }

    /// `fail(error, description, pageText)`.
    #[allow(clippy::too_many_arguments)]
    async fn fail_keyed(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        has_session: bool,
        code: ErrorCode,
        error: &str,
        description: &str,
        page_key: Option<&str>,
    ) -> Answer {
        let prompt_none =
            words(&s(q.get("prompt"))).iter().any(|p| p == "none");
        let from_sign_in = !s(q.get("authn_error")).is_empty();
        let redirect =
            !self.bcp_enabled() || has_session || prompt_none || from_sign_in;
        let types = words(&s(q.get("response_type")));
        let mode = s(q.get("response_mode"));
        let state = q.get("state").map(|v| s(Some(v)));
        let redirect_uri = s(q.get("redirect_uri"));
        if !redirect {
            return self
                .interstitial(
                    ask,
                    q,
                    code,
                    error,
                    description,
                    page_key,
                    &types,
                    &mode,
                )
                .await
                .marked(code);
        }
        self.redirect_back(
            ask,
            &redirect_uri,
            state.as_deref(),
            vec![
                ("error".into(), error.to_string()),
                ("error_description".into(), description.to_string()),
            ],
            Self::uses_fragment(&types, &mode),
            &mode,
            &s(q.get("client_id")),
            &s(q.get("scope")),
            &s(q.get("ui_locales")),
        )
        .await
        .marked(code)
    }

    /// `isBrowserRequest(req)`: a GET whose `Accept` names `text/html`.
    fn is_browser(ask: &AuthorizeAsk) -> bool {
        ask.method.eq_ignore_ascii_case("GET")
            && ask.accept.to_ascii_lowercase().contains("text/html")
    }

    /// `refuseAuthorization()` and `sendRefusalPage()`: a refusal that is
    /// never redirected — the shared error page for a browser (#1326), the
    /// JSON a client library gets otherwise, with the same status, error
    /// and description.
    #[allow(clippy::too_many_arguments)]
    fn refuse_on(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        code: ErrorCode,
        status: u16,
        error: &str,
        description: &str,
        page_key: Option<&str>,
    ) -> Answer {
        if !Self::is_browser(ask) {
            return self.refuse(code, status, error, description);
        }
        let ui = s(q.get("ui_locales"));
        let html = self.pages.error_page(ask, &ui, &|t, catalogs| {
            let tx = |key: &str| sts_http::error_page::text(t, key, &[]);
            let hx = |key: &str| sts_http::error_page::html(t, key, &[]);
            ErrorPageSpec {
                chooser: self.chooser_of(ask, t, catalogs),
                status,
                title: tx("oauthPages.authorizeError.title"),
                error: error.to_string(),
                message: Self::refusal_message(t, code, error, q, page_key),
                background: hx("oauthPages.authorizeError.notSent"),
                diagnostics: self.diagnostics(ask, t, q, error, description),
                ..ErrorPageSpec::default()
            }
        });
        Self::page_answer(status, html).marked(code)
    }

    fn page_answer(status: u16, html: String) -> Answer {
        let mut a = Answer::new(status, Body::Html(html));
        a.set("Content-Type", "text/html; charset=utf-8");
        a.set("Cache-Control", "no-store");
        a
    }

    /// `ErrorPage.chooser(t, req)`.
    fn chooser_of(
        &self,
        ask: &AuthorizeAsk,
        t: &sts_http::i18n::Translator<'_>,
        catalogs: &sts_http::i18n::Catalogs,
    ) -> String {
        let url = format!("{}{}", ask.prefix, ask.request.url);
        sts_http::error_page::chooser(
            t,
            catalogs,
            &sts_http::error_page::return_path(&ask.method, &url, &ask.prefix),
        )
    }

    /// `refusalMessage(t, code, error, q, pageText)`: the refusal's own
    /// sentence where `oauthPages` has one — by the key it named, then by
    /// its code — and otherwise the protocol error's general sentence.
    fn refusal_message(
        t: &sts_http::i18n::Translator<'_>,
        code: ErrorCode,
        error: &str,
        q: &Map<String, Json>,
        page_key: Option<&str>,
    ) -> String {
        let values: Vec<(&str, String)> = vec![
            ("uri", s(q.get("redirect_uri"))),
            ("type", s(q.get("response_type"))),
            ("mode", s(q.get("response_mode"))),
            ("method", s(q.get("code_challenge_method"))),
            ("client", s(q.get("client_id"))),
            ("requestUri", s(q.get("request_uri"))),
            ("prompt", s(q.get("prompt"))),
            ("tenant", s(q.get("tenant"))),
        ];
        let params: Vec<(&str, &str)> =
            values.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let candidates = vec![
            page_key
                .map(|k| format!("oauthPages.refusal.{}", k))
                .unwrap_or_default(),
            format!("oauthPages.refusal.{}", code.as_str()),
            format!("oauthPages.oauthError.{}", error),
            "oauthPages.oauthError.other".to_string(),
        ];
        sts_http::error_page::sentence(t, &candidates, &params)
    }

    /// `authorizationDiagnostics(req, t, q, error, description)`.
    fn diagnostics(
        &self,
        ask: &AuthorizeAsk,
        t: &sts_http::i18n::Translator<'_>,
        q: &Map<String, Json>,
        error: &str,
        description: &str,
    ) -> Vec<DiagnosticRow> {
        let client_id = s(q.get("client_id"));
        let name = if client_id.is_empty() {
            String::new()
        } else {
            let client = self.clients.client_config_of(&client_id);
            s(client.get("declared").and_then(|d| d.get("client_name")))
        };
        let username = self
            .sign_on
            .session_of(&ask.request)
            .map(|v| s(v.get("user").and_then(|u| u.get("username"))))
            .unwrap_or_default();
        let row = |key: &str, value: String| DiagnosticRow {
            label: sts_http::error_page::text(t, key, &[]),
            value,
        };
        vec![
            row("errorPages.application", client_id.clone()),
            row("errorPages.applicationName", name),
            row("errorPages.redirectUri", s(q.get("redirect_uri"))),
            row("errorPages.responseType", s(q.get("response_type"))),
            row("errorPages.responseMode", s(q.get("response_mode"))),
            row("errorPages.state", s(q.get("state"))),
            row("errorPages.nonce", s(q.get("nonce"))),
            row("errorPages.signedInAs", username),
            row("errorPages.error", error.to_string()),
            row(
                "errorPages.errorDescription",
                sanitize_description(description),
            ),
        ]
    }

    /// `redirectTarget(base, redirectUri, state, params, fragment)`.
    fn redirect_target(
        base: &str,
        redirect_uri: &str,
        state: Option<&str>,
        params: &[(String, String)],
        fragment: bool,
    ) -> String {
        let mut pairs: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| {
                if k == "error_description" {
                    (k.clone(), sanitize_description(v))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        if let Some(st) = state {
            pairs.push(("state".into(), st.to_string()));
        }
        pairs.push(("iss".into(), base.to_string()));
        let sep = if fragment {
            "#"
        } else if redirect_uri.contains('?') {
            "&"
        } else {
            "?"
        };
        format!("{}{}{}", redirect_uri, sep, crate::js::form_encode(&pairs))
    }

    /// `jarmUrl(res, issuer, redirectUri, fields, mode)`: the JWT, and the
    /// URL carrying it (a form_post.jwt response has one too, in the query,
    /// for the interstitial's link).
    async fn jarm_target(
        &self,
        ask: &AuthorizeAsk,
        client_id: &str,
        redirect_uri: &str,
        fields: &[(String, String)],
        mode: &str,
        types: &[String],
    ) -> Result<(bool, String, String), crate::jarm::Refusal> {
        let Some(signer) = self.signer.as_ref() else {
            return Err((
                codes::STS_OAUTH_0588,
                "This client's JWT-secured authorization response cannot be                  made: no key is held to sign it."
                    .into(),
            ));
        };
        let registered = self.clients.client_config_of(client_id);
        let fapi = crate::fapi::Fapi::of(&self.settings);
        if let Some(why) = fapi.response_protection_refusal(&registered) {
            return Err((
                codes::STS_OAUTH_0588,
                format!(
                    "This client's JWT-secured authorization response cannot \
                     be made: {why}"
                ),
            ));
        }
        let jwt = crate::jarm::respond(
            signer.as_ref(),
            fields,
            &registered,
            crate::token_algorithms::response_default(&self.settings),
            &ask.base,
            client_id,
            ((self.now_ms)() / 1000.0).floor() as i64,
            self.settings
                .value_of("oauth2.jarmResponseLifetimeS")
                .as_int(),
            crate::jwe_policy::of(&self.mode),
        )
        .await?;
        let transport = crate::jarm::transport_of(mode, types);
        let sep = if transport == "fragment" {
            "#"
        } else if redirect_uri.contains('?') {
            "&"
        } else {
            "?"
        };
        let url = format!(
            "{}{}response={}",
            redirect_uri,
            sep,
            crate::js::encode_uri_component(&jwt)
        );
        Ok((transport == "form_post", jwt, url))
    }

    /// `sendRedirectInterstitial(req, res, info)`: the page shown instead
    /// of a redirect a person must decide on (RFC 9700 section 4.11.2) —
    /// the error, and a plain link (or, for form_post, a button POSTing the
    /// same fields, #126) to the client. No script: the page is a decision.
    #[allow(clippy::too_many_arguments)]
    async fn interstitial(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        code: ErrorCode,
        error: &str,
        description: &str,
        page_key: Option<&str>,
        types: &[String],
        mode: &str,
    ) -> Answer {
        let redirect_uri = s(q.get("redirect_uri"));
        let client_id = s(q.get("client_id"));
        let state = q.get("state").map(|v| s(Some(v)));
        let session_state = self
            .session_state(ask, &client_id, &redirect_uri, &s(q.get("scope")))
            .map(|v| ("session_state".to_string(), v));
        let mut fields = vec![
            ("error".to_string(), error.to_string()),
            ("error_description".to_string(), description.to_string()),
        ];
        fields.extend(session_state.clone());
        let mut target = Self::redirect_target(
            &ask.base,
            &redirect_uri,
            state.as_deref(),
            &fields,
            Self::uses_fragment(types, mode),
        );
        let mut form: Option<Vec<(String, String)>> = None;
        if mode == "form_post" {
            let mut posted = vec![
                ("error".to_string(), error.to_string()),
                (
                    "error_description".to_string(),
                    sanitize_description(description),
                ),
            ];
            posted.extend(session_state.clone());
            if let Some(st) = state.as_ref() {
                posted.push(("state".into(), st.clone()));
            }
            posted.push(("iss".into(), ask.base.clone()));
            form = Some(posted);
        }
        if crate::jarm::is_jarm(mode) {
            let mut jf = vec![
                ("error".to_string(), error.to_string()),
                ("error_description".to_string(), description.to_string()),
                ("iss".to_string(), ask.base.clone()),
            ];
            jf.extend(session_state);
            if let Some(st) = state.as_ref() {
                jf.push(("state".into(), st.clone()));
            }
            match self
                .jarm_target(ask, &client_id, &redirect_uri, &jf, mode, types)
                .await
            {
                Ok((form_post, jwt, url)) => {
                    target = url;
                    if form_post {
                        form = Some(vec![("response".into(), jwt)]);
                    }
                }
                Err((c, why)) => {
                    return Answer::refusal(c, 400, "invalid_request", &why);
                }
            }
        }
        let after_s = self
            .settings
            .value_of("oauth2.errorPageAutoRedirectS")
            .as_int()
            .max(0);
        let after_s = if form.is_some() { 0 } else { after_s };
        let ui = s(q.get("ui_locales"));
        let html = self.pages.error_page(ask, &ui, &|t, catalogs| {
            let h = |key: &str, p: &[(&str, &str)]| {
                sts_http::error_page::html(t, key, p)
            };
            let label = h(
                "oauthPages.authorizeError.continue",
                &[("uri", &redirect_uri)],
            );
            let action = match form.as_ref() {
                Some(fields) => format!(
                    "<form method=\"post\" action=\"{}\">{}<p><button \
                     type=\"submit\" class=\"as-link\">{}</button></p></form>",
                    esc(&redirect_uri),
                    fields
                        .iter()
                        .map(|(n, v)| format!(
                            "<input type=\"hidden\" name=\"{}\" \
                             value=\"{}\">",
                            esc(n),
                            esc(v)
                        ))
                        .collect::<String>(),
                    label
                ),
                None => {
                    format!("<p><a href=\"{}\">{}</a></p>", esc(&target), label)
                }
            };
            let auto = if after_s > 0 {
                format!(
                    "<p class=\"sub\">{}</p>",
                    sts_http::error_page::html(
                        t,
                        "oauthPages.authorizeError.auto",
                        &[("seconds", &after_s.to_string())],
                    )
                )
            } else {
                String::new()
            };
            ErrorPageSpec {
                chooser: self.chooser_of(ask, t, catalogs),
                status: 400,
                title: sts_http::error_page::text(
                    t,
                    "oauthPages.authorizeError.title",
                    &[],
                ),
                error: error.to_string(),
                message: Self::refusal_message(t, code, error, q, page_key),
                after: format!(
                    "{}{}<p class=\"sub\">{}</p>",
                    action,
                    auto,
                    h("oauthPages.authorizeError.continueNote", &[])
                ),
                background: h(
                    "oauthPages.authorizeError.authenticateFirst",
                    &[],
                ),
                diagnostics: self.diagnostics(ask, t, q, error, description),
                extra_head: if after_s > 0 {
                    format!(
                        "<meta http-equiv=\"refresh\" content=\"{};url={}\">",
                        after_s,
                        esc(&target)
                    )
                } else {
                    String::new()
                },
            }
        });
        Self::page_answer(400, html)
    }

    /// `authorizeRequest()` after the vetting.
    async fn authorize(
        &self,
        ask: &AuthorizeAsk,
        q: Map<String, Json>,
        types: Vec<String>,
        client: Json,
    ) -> Answer {
        let client_id = s(q.get("client_id"));
        if let Some(h) = ask.hint.as_ref().filter(|h| h["ok"] != json!(true)) {
            let session = self.sign_on.session_of(&ask.request);
            return self
                .fail(
                    ask,
                    &q,
                    session.is_some(),
                    codes::STS_OAUTH_0566,
                    "invalid_request",
                    &format!("id_token_hint: {}", s(h.get("why"))),
                )
                .await;
        }
        let authn_error = s(q.get("authn_error"));
        if !authn_error.is_empty() {
            let session = self.sign_on.session_of(&ask.request);
            let d = s(q.get("authn_error_description"));
            return self
                .fail(
                    ask,
                    &q,
                    session.is_some(),
                    codes::STS_OAUTH_0166,
                    &authn_error,
                    if d.is_empty() {
                        "Authentication did not complete."
                    } else {
                        &d
                    },
                )
                .await;
        }
        let consent_error = s(q.get("consent_error"));
        if !consent_error.is_empty() {
            let session = self.sign_on.session_of(&ask.request);
            let d = s(q.get("consent_error_description"));
            return self
                .fail(
                    ask,
                    &q,
                    session.is_some(),
                    codes::STS_OAUTH_0167,
                    &consent_error,
                    if d.is_empty() {
                        "Consent was not given."
                    } else {
                        &d
                    },
                )
                .await;
        }
        let login_hint = s(q.get("login_hint"));
        let hinted = ask.hint.as_ref().filter(|h| h["ok"] == json!(true));
        let hint_sub = hinted.map(|h| s(h.get("sub"))).unwrap_or_default();
        let local_sub = match &self.pairwise {
            Some(p) if !hint_sub.is_empty() => match p.local_for(&hint_sub) {
                l if l.is_empty() => hint_sub.clone(),
                l => l,
            },
            _ => hint_sub.clone(),
        };
        self.sign_on.hint_account_with(
            &ask.request,
            &login_hint,
            &local_sub,
            &hinted
                .map(|h| s(h["claims"].get("sid")))
                .unwrap_or_default(),
        );
        let session = self.sign_on.session_of(&ask.request);
        let starts = self
            .clients
            .setting_for(&client_id, "oauth2.spInitiatedSso")
            .map(|v| v != Json::Bool(false))
            .unwrap_or_else(|| {
                !matches!(
                    self.settings.value_of("oauth2.spInitiatedSso"),
                    sts_core::settings::SettingValue::Bool(false)
                )
            });
        // Within the window of a launch it is that launch's answer, and
        // `with_consent()` spends it (#713).
        let launched = || {
            crate::launch::is_fresh(
                session.as_ref(),
                &client_id,
                (self.now_ms)() as i64 / 1000,
                crate::grants::setting_number(
                    &self.settings,
                    "oauth2.launchWindowS",
                ),
            )
        };
        if !starts && !launched() {
            return self.fail(ask, &q, session.is_some(), codes::STS_OAUTH_0959, "unauthorized_client", &format!(
                "Client \"{}\" is signed in to only from this identity provider (OpenID Connect Core section 4), and this request did not follow a launch of it.",
                client_id)).await;
        }
        let prompt = words(&s(q.get("prompt")));
        let hint_mismatch = hinted.is_some()
            && session.as_ref().is_some_and(|sn| {
                let local = s(sn.get("user").and_then(|u| u.get("sub")));
                let theirs = match &self.pairwise {
                    Some(p) => p
                        .subject_for(&client_id, &local, &s(sn.get("id")))
                        .unwrap_or(local),
                    None => local,
                };
                theirs != hint_sub
            });
        let outer = ask.jar.as_ref().map(|j| &j.outer).unwrap_or(&q);
        let hint_prompted = s(outer.get("hint_prompted")) == "1";
        if hint_mismatch
            && (prompt.iter().any(|p| p == "none") || hint_prompted)
        {
            return self.fail(ask, &q, session.is_some(), codes::STS_OAUTH_0567, "login_required",
                "The id_token_hint names a different person from the one signed in here, and prompt=none forbids asking them to sign in (OIDC Core section 3.1.2.1).").await;
        }
        let prompt_none = prompt.iter().any(|p| p == "none");
        // A REQUIRED DYNAMIC ROLE THE SESSION CHOSE NOTHING FOR (#1072):
        // single sign-on carries no new choice, so the person signs in
        // again, where the role step is drawn; prompt=none cannot ask.
        let role_owed = !prompt.iter().any(|p| p == "login")
            && session.as_ref().is_some_and(|held| {
                self.issuance.role_choice_owed(held, &client_id)
            });
        if role_owed && prompt_none {
            return self
                .fail(
                    ask,
                    &q,
                    session.is_some(),
                    codes::STS_XACML_0333,
                    "interaction_required",
                    "This application needs the person to choose a role when \
                     they sign in, and prompt=none forbids asking (OIDC Core \
                     section 3.1.2.6).",
                )
                .await;
        }
        let force =
            prompt.iter().any(|p| p == "login" || p == "select_account")
                || hint_mismatch
                || role_owed;
        // RFC 9470 (`step_up.ts`): acr_values, max_age and an essential acr
        // claims request — or the client's registered defaults — asked of
        // the session. Unmet with prompt=none, or again after the sign-in
        // it was sent round for (`step_up_honoured`), it is a refusal;
        // otherwise the person signs in again.
        let need = crate::step_up::requirement_of(&q, &client)
            .with_required(self.detail_acrs_of(&q));
        let honoured = s(outer.get(crate::step_up::HONOURED)) == "1";
        let mut reauth: Option<crate::step_up::Assessed> = None;
        if let (Some(held), false) = (&session, force) {
            if need.present {
                let assessed = crate::step_up::assess_session(
                    &need,
                    held,
                    honoured,
                    self.sign_on.pending_ttl_s(),
                    ((self.now_ms)() / 1000.0).floor(),
                );
                if !assessed.met {
                    if prompt_none || !assessed.retry {
                        let (code, error, description) =
                            crate::step_up::unmet_refusal(
                                &need,
                                &assessed,
                                prompt_none,
                            );
                        tracing::info!(
                            "oauth2: RFC 9470: an authorization request from \
                             \"{}\" was refused {}: {}",
                            client_id,
                            error,
                            description
                        );
                        return self
                            .fail(ask, &q, true, code, error, &description)
                            .await;
                    }
                    tracing::info!(
                        "oauth2: RFC 9470: the session does not meet the \
                         request from \"{}\" ({}), so the person is sent to \
                         sign in again.",
                        client_id,
                        assessed.reason
                    );
                    reauth = Some(assessed);
                }
            }
        }
        let force = force || reauth.is_some();
        if let (Some(session), false) = (&session, force) {
            let sid = s(session.get("id"));
            self.sign_on.note_presented(&sid, &ask.request, &client_id);
            return self.with_consent(ask, &q, &types, &client, session).await;
        }
        if prompt_none {
            if let Some(need) = self.sign_on.account_choice_needed(&ask.request)
            {
                if s(need.get("reason")) == "ambiguous" {
                    self.sign_on.note_account_ambiguous(
                        &ask.request,
                        "account_selection_required was answered",
                    );
                    return self.fail(ask, &q, session.is_some(), codes::STS_OAUTH_0960, "account_selection_required",
                        "The request names none of the accounts signed in here, and prompt=none forbids showing the account picker (OIDC Core section 3.1.2.6). Send login_hint or id_token_hint, or retry without prompt=none.").await;
                }
            }
            return self.fail(
                ask,
                &q,
                session.is_some(),
                codes::STS_OAUTH_0170,
                "login_required",
                "No session, and prompt=none forbids showing the login screen.",
            ).await;
        }
        let return_to = format!(
            "{}/oauth2/authorize?{}{}",
            crate::authorization_servers::path_of(
                &crate::authorization_servers::current()
            ),
            self.return_query(ask, &q),
            if hint_mismatch {
                "&hint_prompted=1"
            } else {
                ""
            }
        );
        let shown_scope = match s(q.get("scope")) {
            sc if sc.is_empty() => "(none requested)".to_string(),
            sc => sc,
        };
        let mut details = asked_for(ask, &q, &client_id, &shown_scope);
        let issuer_state = s(q.get("issuer_state"));
        if !issuer_state.is_empty() {
            details.push(
                json!({ "label": "issuer_state", "value": issuer_state }),
            );
        }
        // The person a verified id_token_hint names, where the request
        // hints at nobody itself.
        let hint = match (&self.consent, login_hint.is_empty()) {
            (Some(screen), true) if !local_sub.is_empty() => {
                screen.register.name_of(&local_sub)
            }
            _ => login_hint,
        };
        let begin = Begin {
            return_to,
            details: Json::Array(details),
            hint,
            account_choice: if prompt.iter().any(|p| p == "login") {
                "never".into()
            } else if prompt.iter().any(|p| p == "select_account") {
                "always".into()
            } else {
                String::new()
            },
            reauthentication: if session.is_none() {
                String::new()
            } else if prompt.iter().any(|p| p == "login") {
                "prompt_login".into()
            } else if reauth.as_ref().is_some_and(|a| a.reason == "max_age") {
                "max_age".into()
            } else {
                String::new()
            },
            force_mfa: need.screen_demand().0,
            force_key: need.screen_demand().1,
            phishing_class: need.phishing_class(),
            protocol: "OAuth 2.0 / OIDC".into(),
            application: client_id.clone(),
            ui_locales: s(q.get("ui_locales")),
            domain_hint: s(q.get("domain_hint")),
            ..Begin::default()
        };
        self.hand_over(ask, &q, session.is_some(), &begin).await
    }

    /// The consent decision for a signed-in person, then the response
    /// (`authorizeRequest()`'s consent block): what `consent.outstanding()`
    /// says needs an answer is asked on the screen, a public client's
    /// one-time Allow spent on the pass after it, and the scopes a global
    /// consent answered noted on the person's entry (#537).
    async fn with_consent(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        types: &[String],
        client: &Json,
        session: &Json,
    ) -> Answer {
        let _ = client;
        let client_id = s(q.get("client_id"));
        let user = session.get("user").cloned().unwrap_or(Json::Null);
        let username = s(user.get("username"));
        let wants_consent =
            words(&s(q.get("prompt"))).iter().any(|p| p == "consent");
        let details = self.details_of(q);
        if let Some(tokens) = &self.tokens {
            // Above consent, so nobody agrees to what will not be issued.
            let decided = tokens.rich().fine_grained(
                &json!(details),
                &crate::fine_grained::Asked {
                    stage: "authorize",
                    client: &client_id,
                    subject: &username,
                    subject_kind: "user",
                    grant_type: crate::fine_grained::grant_of(types),
                    is_dry_run: false,
                },
            );
            if let Err(no) = decided {
                return self
                    .fail(ask, q, true, no.code, no.at_the_front(), &no.why)
                    .await;
            }
        }
        let Some(screen) = self.consent.as_ref() else {
            if needs_consent(&details) {
                return self
                    .fail(
                        ask,
                        q,
                        true,
                        codes::STS_OAUTH_0169,
                        "server_error",
                        "The authorization_details need the person's consent, \
                         and there is no consent screen to ask on.",
                    )
                    .await;
            }
            self.spend_launch(session, &client_id);
            return self.issue(ask, q, types, session).await;
        };
        let register = &screen.register;
        let required = register.required();
        let digest = if required && register.always_asks(client_id.trim()) {
            crate::consent::ConsentRegister::scope_answer_digest_of(&s(
                q.get("scope")
            ))
        } else {
            String::new()
        };
        let answered = !digest.is_empty()
            && !wants_consent
            && register.consume_consented(&username, &client_id, &digest);
        let decision = if required {
            register.outstanding(
                &username,
                &client_id,
                &s(q.get("scope")),
                wants_consent,
                answered,
            )
        } else {
            crate::consent::Outstanding::default()
        };
        // Asked about EVERY time, and an Allow is spent here, on the pass
        // that follows it. Details no token could be addressed for are
        // refused first: that question has no answer.
        let asks = required && needs_consent(&details);
        if asks {
            if let Some(r) = self.unaddressable(ask, q, types, &details) {
                return self
                    .fail(ask, q, true, r.code, r.error, &r.description)
                    .await;
            }
        }
        let details_digest = if asks {
            digest_of(&details)
        } else {
            String::new()
        };
        let details_outstanding = !details_digest.is_empty()
            && !register.consume_consented(
                &username,
                &client_id,
                &details_digest,
            );
        if !decision.outstanding.is_empty() || details_outstanding {
            if words(&s(q.get("prompt"))).iter().any(|p| p == "none") {
                return self.fail(ask, q, true, codes::STS_OAUTH_0168, "consent_required", &format!(
                    "\"{}\" has not consented {} for the client \"{}\", and prompt=none forbids showing the consent screen. Retry without prompt=none, or consent the scope for every user of this application at /admin/consent — which is what an application that must never interrupt anybody is configured with. oauth2.consentRequired turns the screen off entirely.",
                    username,
                    decision.names().iter().map(|o| format!("\"{}\"", o))
                        .chain(details_outstanding.then(|| "this request's authorization_details (RFC 9396), which are asked about every time".to_string()))
                        .collect::<Vec<_>>().join(", "),
                    client_id)).await;
            }
            // THE SAME `returnTo` THE SIGN-IN HOP USES, `prompt` dropped.
            let return_to = format!(
                "{}/oauth2/authorize?{}",
                crate::authorization_servers::path_of(
                    &crate::authorization_servers::current()
                ),
                self.return_query(ask, q)
            );
            self.sign_on.hold_presentation(&s(session.get("id")));
            let already: Vec<Json> = decision
                .rows
                .iter()
                .filter(|r| !decision.outstanding.contains(r))
                .cloned()
                .collect();
            let shown_scope = match s(q.get("scope")) {
                sc if sc.is_empty() => "(none requested)".to_string(),
                sc => sc,
            };
            let (described, asked_digest) = match &self.tokens {
                Some(tokens) if details_outstanding => {
                    (tokens.rich().describe(&details), details_digest)
                }
                _ => (Vec::new(), String::new()),
            };
            // A public client's Allow on its scopes is spent by the next
            // pass, so it is recorded only where they are asked.
            let digest = if decision.outstanding.is_empty() {
                String::new()
            } else {
                digest
            };
            let info = json!({
                "returnTo": return_to,
                "username": username,
                "clientId": client_id,
                "clientName": self.clients.name_of(&client_id),
                "scopes": decision.outstanding,
                "resources": values(q.get("resource")),
                "authorizationDetails": described,
                "detailsDigest": asked_digest,
                "scopeAnswerDigest": digest,
                "rawAuthorizationDetails": [],
                "already": already,
                "protocol": "OAuth 2.0 / OIDC",
                "uiLocales": s(q.get("ui_locales")),
                "details": asked_for(ask, q, &client_id, &shown_scope),
            });
            if let Some(tokens) = &self.tokens {
                // Not counted: nobody has agreed to anything yet. The
                // screen and `/admin/consent` name the application by it.
                let scope = s(q.get("scope"));
                let seen = json!({
                    "kind": kind_of(&scope), "user": username,
                    "counts": false, "note": "asked a person for consent",
                    "fields": { "oauthScope": words(&scope) },
                });
                tokens.saw(&client_id, seen).await;
            }
            return match screen.begin(&info) {
                Ok(location) => {
                    // `authn.stepApplication()` names no application for a
                    // consent, so its hidden address carries no `app`.
                    Answer::redirect(&if self.mode.hides_step_ids() {
                        hide_step(&location, "")
                    } else {
                        location
                    })
                }
                Err(e) => {
                    tracing::error!(
                        "{}the authorization response could not be issued: {}",
                        sts_core::log::tag(codes::STS_OAUTH_0169),
                        e
                    );
                    self.fail(
                        ask,
                        q,
                        true,
                        codes::STS_OAUTH_0169,
                        "server_error",
                        &e,
                    )
                    .await
                }
            };
        }
        let applied: Vec<String> = decision
            .rows
            .iter()
            .filter(|r| {
                r["global"] == json!(true) && r["consented"] != json!(true)
            })
            .map(|r| s(r.get("scope")))
            .collect();
        register.note_applied(&username, &client_id, &applied);
        self.spend_launch(session, &client_id);
        self.issue(ask, q, types, session).await
    }

    /// The request's `authorization_details`. What does not parse is none
    /// here: `issue()` refuses it, and nobody is asked about it.
    fn details_of(&self, q: &Map<String, Json>) -> Vec<Json> {
        let client_id = s(q.get("client_id"));
        let asked = q.get("authorization_details");
        self.tokens
            .as_ref()
            .and_then(|tokens| tokens.rich().parse(asked, &client_id).ok())
            .flatten()
            .unwrap_or_default()
    }

    /// `detailAcrsOf()`: the levels the details' types need.
    fn detail_acrs_of(&self, q: &Map<String, Json>) -> Vec<String> {
        let details = self.details_of(q);
        match &self.tokens {
            Some(tokens) if !details.is_empty() => {
                tokens.rich().required_acrs_of(&details)
            }
            _ => Vec::new(),
        }
    }

    /// Why no audience can be found for these details. A `resource` that
    /// cannot be read is `issue()`'s to refuse, which it always does.
    fn unaddressable(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        types: &[String],
        details: &[Json],
    ) -> Option<crate::jwt_access_token::Refusal> {
        let client_id = s(q.get("client_id"));
        let scope = s(q.get("scope"));
        let resources =
            parse_resource_indicators(&values(q.get("resource"))).ok()?;
        let audience = self.audience_of(&json!(details));
        let split = !types.iter().any(|t| t == "token");
        self.plan(ask, &scope, &client_id, &resources, &audience, split)
            .refusal
    }

    fn audience_of(&self, details: &Json) -> DetailAudience {
        match &self.tokens {
            Some(tokens) => tokens.rich().audience_for(details),
            None => DetailAudience::default(),
        }
    }

    /// The audience plan of a request: of all its resources, and where that
    /// is refused and `split`, of the first one that has a plan by itself
    /// (each is redeemed for a token of its own).
    fn plan(
        &self,
        ask: &AuthorizeAsk,
        scope: &str,
        client_id: &str,
        resources: &[String],
        details: &DetailAudience,
        split: bool,
    ) -> crate::jwt_access_token::AudiencePlan {
        let of = |resources: &[String]| {
            crate::token_endpoint::plan_for(
                self.clients.as_ref(),
                &self.settings,
                &self.scopes,
                &ask.base,
                scope,
                client_id,
                resources,
                details,
            )
        };
        let whole = of(resources);
        if whole.refusal.is_none() || !split || resources.len() < 2 {
            return whole;
        }
        resources
            .iter()
            .map(|one| of(std::slice::from_ref(one)))
            .find(|plan| plan.refusal.is_none())
            .unwrap_or(whole)
    }

    /// The launch of this client is spent, where the session holds one.
    fn spend_launch(&self, session: &Json, client_id: &str) {
        let held = session["launches"].get(client_id);
        if held.is_some_and(|at| crate::js::truthy(Some(at))) {
            self.sign_on.take_launch(&s(session.get("id")), client_id);
        }
    }

    /// `authorizationReturnQuery(req, q)`: the request with `prompt`
    /// dropped, for the sign-in and consent hops to return to — or, for a
    /// JWT-secured one, the request object again as it arrived (with
    /// `client_id`), so the second pass verifies it a second time and
    /// `jar_prompt_honoured` says the first honoured its `prompt`.
    fn return_query(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
    ) -> String {
        // A REQUEST WITH acr_values OR max_age CARRIES `step_up_honoured=1`
        // BACK (RFC 9470), so the second pass refuses a requirement the
        // sign-in did not meet rather than sending the person round again.
        let stepping = crate::step_up::requirement_of(
            q,
            &self.clients.client_config_of(&s(q.get("client_id"))),
        )
        .with_required(self.detail_acrs_of(q))
        .present;
        let Some(jar) = ask.jar.as_ref() else {
            if stepping {
                let mut with = q.clone();
                with.insert(crate::step_up::HONOURED.into(), json!("1"));
                return query_string(&with, &["prompt"]);
            }
            return query_string(q, &["prompt"]);
        };
        let mut back = Map::new();
        back.insert("client_id".into(), json!(s(jar.outer.get("client_id"))));
        for name in ["request", "request_uri"] {
            if let Some(v) = jar.outer.get(name) {
                back.insert(name.into(), v.clone());
            }
        }
        if q.contains_key("prompt")
            || jar.outer.contains_key("jar_prompt_honoured")
        {
            back.insert("jar_prompt_honoured".into(), json!("1"));
        }
        if stepping {
            back.insert(crate::step_up::HONOURED.into(), json!("1"));
        }
        query_string(&back, &[])
    }

    /// `consent.globalConsentsOf(clientId)`: `oauthGlobalConsent` on the
    /// application's entry.
    fn global_consents_of(&self, client_id: &str) -> Vec<String> {
        self.clients.global_consents_of(client_id)
    }

    /// A pushed `request_uri` and a request object's `jti`, each used by
    /// exactly one authorization response (RFC 9126 section 4, RFC 9101):
    /// claimed first, and only the winner marks the record spent. Two
    /// responses at two nodes each read an unmarked record; the claim is
    /// atomic in the store, and one of them issues.
    async fn spend_request(
        &self,
        ask: &AuthorizeAsk,
        now: f64,
    ) -> Result<(), Answer> {
        let (Some(jar), Some(objects)) =
            (ask.jar.as_ref(), self.request_objects.as_ref())
        else {
            return Ok(());
        };
        let refuse = |code, status, error: &str, description: &str| {
            Err(self.refuse(code, status, error, description))
        };
        if let Some(pushed) = &jar.pushed {
            let uri = s(pushed.get("requestUri"));
            let lives = (crate::js::to_number(&pushed["expiresAt"]) - now)
                .max(0.0)
                + self.settings.value_of("oauth2.clockSkewS").as_int() as f64
                    * 1000.0;
            let claims = self.tokens.as_ref().map(|t| &t.claims);
            let claimed = match claims {
                Some(claims) => claims
                    .claim(
                        "oauth.par",
                        &uri,
                        &sts_core::realm::current_id(),
                        lives,
                    )
                    .await
                    .map(|c| release_unless_committed(claims, &c)),
                None => Err(ClaimRefused::Store(
                    "this endpoint has no claim store".into(),
                )),
            };
            match claimed {
                Ok(()) => {}
                Err(ClaimRefused::Held) => {
                    tracing::warn!("{}oauth2: an authorization response on a pushed request_uri was refused: another response was issued on it at the same moment.", sts_core::log::tag(codes::STS_OAUTH_0514));
                    return refuse(codes::STS_OAUTH_0514, 400, "invalid_request_uri", "the request_uri was already used: an authorization response was issued on it by another request at the same moment. A client \"MUST only use a request_uri value once\" (RFC 9126 section 4); push the request again.");
                }
                Err(ClaimRefused::Store(why)) => {
                    tracing::warn!("{}oauth2: an authorization response on a pushed request_uri was refused: the claim store could not be asked ({}).", sts_core::log::tag(codes::STS_OAUTH_0515), why);
                    return refuse(codes::STS_OAUTH_0515, 500, "server_error", "This authorization server could not record that the request_uri is being used, so it has issued nothing on it.");
                }
            }
            if !objects.pushed.spend(&uri) {
                tracing::debug!("oauth2: the pushed record was not marked.");
            }
        }
        if let Some(once) = &jar.once {
            let used = self.tokens.as_ref().and_then(|t| t.used.as_deref());
            if let Err((status, (code, error, description))) =
                objects.spend(once, used).await
            {
                return refuse(code, status, error, &description);
            }
        }
        Ok(())
    }

    // To the screen `begin` asks for.
    async fn hand_over(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        signed_in: bool,
        begin: &Begin,
    ) -> Answer {
        match self.hand_off.begin_authentication(begin, &ask.request) {
            Ok(location) => Answer::redirect(&if self.mode.hides_step_ids() {
                hide_step(&location, &begin.application)
            } else {
                location
            }),
            Err(e) => {
                tracing::error!(
                    "{}the authorization response could not be issued: {}",
                    sts_core::log::tag(codes::STS_OAUTH_0169),
                    e
                );
                self.fail(
                    ask,
                    q,
                    signed_in,
                    codes::STS_OAUTH_0169,
                    "server_error",
                    &e,
                )
                .await
            }
        }
    }

    // Back to the sign-in screen, and from there to this same request.
    async fn sign_in_again(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        client_id: &str,
        username: String,
    ) -> Answer {
        let server = crate::authorization_servers::current();
        let begin = Begin {
            return_to: format!(
                "{}/oauth2/authorize?{}",
                crate::authorization_servers::path_of(&server),
                self.return_query(ask, q),
            ),
            hint: username,
            protocol: "OAuth 2.0 / OIDC".into(),
            application: client_id.to_string(),
            ui_locales: s(q.get("ui_locales")),
            ..Begin::default()
        };
        self.hand_over(ask, q, true, &begin).await
    }

    /// `issueAuthorizationResponse()` for a signed-in person.
    async fn issue(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        types: &[String],
        session: &Json,
    ) -> Answer {
        let client_id = s(q.get("client_id"));
        let redirect_uri = s(q.get("redirect_uri"));
        let mode = s(q.get("response_mode"));
        let state = q.get("state").map(|v| s(Some(v)));
        let fragment = Self::uses_fragment(types, &mode);
        let back = async |code: ErrorCode, error: &str, description: &str| {
            self.redirect_back(
                ask,
                &redirect_uri,
                state.as_deref(),
                vec![
                    ("error".into(), error.to_string()),
                    ("error_description".into(), description.to_string()),
                ],
                fragment,
                &mode,
                &client_id,
                &s(q.get("scope")),
                &s(q.get("ui_locales")),
            )
            .await
            .marked(code)
        };
        let front_channel =
            types.iter().any(|t| t == "token" || t == "id_token");
        if front_channel && self.tokens.is_none() {
            return back(
                codes::STS_OAUTH_0162,
                "unsupported_response_type",
                &format!(
                    "response_type \"{}\" is not supported.",
                    s(q.get("response_type"))
                ),
            )
            .await;
        }
        let user = session.get("user").cloned().unwrap_or(Json::Null);
        let username = s(user.get("username"));
        let signed_in =
            session.get("authenticated") != Some(&Json::Bool(false));
        let view = sts_authn::record::view(session.as_object());
        let session_id = view.id.clone();
        // RFC 9470 section 5: a request that named classes is answered with
        // the one it is met by, and any other with the authentication's own.
        let asked = crate::step_up::requirement_of(
            q,
            &self.clients.client_config_of(&client_id),
        );
        let acr = Some(&asked.acr_values)
            .filter(|asked| !asked.is_empty())
            .and_then(|asked| crate::step_up::satisfied_acr(asked, session))
            .or_else(|| view.assurance_level.clone());
        let mut scope = s(q.get("scope"));
        // offlineAccessScope(): kept only with a code and consent to it.
        if words(&scope).iter().any(|w| w == "offline_access") {
            let without = words(&scope)
                .into_iter()
                .filter(|w| w != "offline_access")
                .collect::<Vec<_>>()
                .join(" ");
            let prompted =
                words(&s(q.get("prompt"))).iter().any(|p| p == "consent");
            let consented = !prompted
                && (self
                    .global_consents_of(&client_id)
                    .iter()
                    .any(|g| g == "offline_access")
                    || self.consent.as_ref().is_some_and(|c| {
                        c.register.consents_of(&username).iter().any(|g| {
                            g.client == client_id && g.scope == "offline_access"
                        })
                    }));
            if !types.iter().any(|t| t == "code") || (!prompted && !consented) {
                tracing::info!(
                    "oauth2: offline_access was asked for by \"{}\" without prompt=consent and without a recorded consent to it, and is ignored (OIDC Core section 11); the refresh token issued is an online one.",
                    client_id);
                scope = without;
            }
        }
        let resources =
            match parse_resource_indicators(&values(q.get("resource"))) {
                Ok(r) => r,
                Err(e) => {
                    return back(codes::STS_OAUTH_0154, "invalid_target", &e)
                        .await
                }
            };
        let reserved =
            protocol_scopes(&self.settings, &self.scopes.credential_scopes);
        let found = audience_scopes(
            self.clients.as_ref(),
            &reserved,
            &scope,
            &client_id,
        );
        let refused = permission_refusal(
            &found,
            &self.settings,
            &self.mode,
            &client_id,
            "",
        );
        if !refused.is_empty() {
            return back(codes::STS_OAUTH_0155, "invalid_scope", &refused)
                .await;
        }
        if let Some(r) = self.scopes.refusal(&scope, &client_id) {
            return back(r.code, "invalid_scope", &r.description).await;
        }
        // Node asks it inside `asksForGated(scope)`, which the console's
        // admin scopes always are; the port says whether it is the console.
        let authority = session
            .get("events")
            .and_then(Json::as_array)
            .and_then(|e| e.last())
            .map(|e| s(e.get("authority").and_then(|a| a.get("kind"))))
            .unwrap_or_default();
        self.gated.note_console_sign_in(
            &username,
            signed_in,
            &client_id,
            view.methods.as_deref().unwrap_or(&[]),
            &authority,
        );
        if self.gated.asks_for_gated(&scope) {
            let narrowed = self.gated.narrow(
                &scope,
                &IssuanceSubject {
                    application: false,
                    name: username.clone(),
                    authenticated: signed_in,
                },
                &client_id,
                "authorization_code",
                &session_id,
            );
            if narrowed.get("emptied") == Some(&Json::Bool(true)) {
                return back(
                    codes::STS_ADMIN_0822,
                    "invalid_scope",
                    &s(narrowed.get("why")),
                )
                .await;
            }
            scope = s(narrowed.get("scope"));
        }
        let asked = q.get("authorization_details");
        let parsed = match &self.tokens {
            Some(tokens) => tokens.rich().parse(asked, &client_id),
            None => Ok(None),
        };
        let details = match parsed {
            Ok(None) => Json::Null,
            Ok(Some(details)) => json!(details),
            Err((code, why)) => {
                return back(code, "invalid_authorization_details", &why).await
            }
        };
        // THE CODE IS WHAT IS ASKED ABOUT, whatever the response type is: a
        // rule that decides the code flow decides the implicit one.
        let caps = match self.issuance.check(&crate::issuance::Question {
            kind: crate::issuance::Kind::AuthorizationCode,
            application: &client_id,
            subject: &IssuanceSubject {
                application: false,
                name: username.clone(),
                authenticated: signed_in,
            },
            scope: &scope,
            grant: "authorization_code",
            act: &Json::Null,
            session_id: &session_id,
            device: &Json::Null,
        }) {
            Ok(caps) => caps,
            Err(refused) => {
                // A SESSION ON A MECHANISM THE CLIENT DOES NOT ALLOW (#457,
                // #475) IS A SIGN-IN, NOT AN ERROR: the person is here, and
                // the screen offers only what is allowed.
                if let Some(again) =
                    refused.sign_in_again.as_ref().filter(|_| signed_in)
                {
                    let prompt = s(q.get("prompt"));
                    let none = prompt.split_whitespace().any(|p| p == "none");
                    let code = again.code(none);
                    if none {
                        return back(code, "login_required", &refused.why)
                            .await;
                    }
                    tracing::info!(
                        "oauth2: \"{client_id}\" allows signing in with {}, \
                         and the session of \"{username}\" used none of \
                         them; sent to sign in again.",
                        again.allowed.join(", ")
                    );
                    return self
                        .sign_in_again(ask, q, &client_id, username)
                        .await
                        .marked(code);
                }
                return back(
                    refused.authorization_code,
                    "access_denied",
                    &refused.why,
                )
                .await;
            }
        };
        let audience = self.audience_of(&details);
        let split = !types.iter().any(|t| t == "token");
        let plan =
            self.plan(ask, &scope, &client_id, &resources, &audience, split);
        if types.iter().any(|t| t == "token") {
            if let Some(r) =
                crate::sender_constraints::browser_access_token_refusal(
                    &self.settings,
                )
            {
                return back(r.code, r.error, &r.description).await;
            }
            if let Some(r) = self
                .tokens
                .as_ref()
                .filter(|_| plan.refusal.is_none())
                .and_then(|t| {
                    t.admin_api_refusal(
                        &client_id,
                        &plan.audiences,
                        &ask.base,
                        false,
                    )
                })
            {
                return back(r.code, r.error, &r.description).await;
            }
        }
        if let Some(r) = plan.refusal {
            return back(r.code, r.error, &r.description).await;
        }
        // OIDC Core 5.5's claims request, parsed while the client is still
        // being talked to (`parseClaimsRequest(query.claims)`), and carried
        // by the code (`requested_claims`).
        let claims_request = match self
            .tokens
            .as_ref()
            .and_then(|t| t.requested.as_ref())
            .map(|r| r.parse(q.get("claims")))
        {
            Some(Err(why)) => {
                return back(codes::STS_OAUTH_0157, "invalid_request", &why)
                    .await
            }
            Some(Ok(Some(parsed))) => parsed,
            _ => Json::Null,
        };
        // Core 5.2 (#1328): an ill-formed tag is skipped, and a list that
        // parses to nothing is the parameter being absent.
        let claims_locales = match sts_http::i18n::ui_locales(
            &values(q.get("claims_locales")).join(" "),
        ) {
            tags if tags.is_empty() => Json::Null,
            tags => json!(tags),
        };
        let now = (self.now_ms)();
        if let Some((code, description)) = self.grants.check_transaction_values(
            self.bcp_enabled(),
            &Json::Object(q.clone()),
            &client_id,
            now,
        ) {
            return back(code, "invalid_request", &description).await;
        }
        // SPENT BEFORE ANYTHING IS MINTED, and below every refusal above: a
        // request refused is not also a `request_uri` thrown away.
        if let Err(refused) = self.spend_request(ask, now).await {
            return refused;
        }
        if let Some(tokens) = &self.tokens {
            // Counted: a sign-on was accepted for this application.
            let seen = json!({
                "kind": kind_of(&scope), "sessionId": session_id,
                "user": username,
                "note": "issued an authorization response",
                "fields": {
                    "appRedirectUriObserved": redirect_uri,
                    "oauthResponseTypeObserved": types.join(" "),
                    "oauthScope": words(&scope),
                },
            });
            tokens.saw(&client_id, seen).await;
        }
        let sub = s(user.get("sub"));
        self.sign_on.note_client(
            &session_id,
            &client_id,
            &crate::jwt_access_token::JwtAccessTokens::new(
                self.settings.clone(),
            )
            .issuer_for(&ask.base),
            &sub,
        );
        let mut out: Vec<(String, String)> = Vec::new();
        let mut completed = true;
        if types.iter().any(|t| t == "code") {
            let code = (self.random_id)(24);
            let key = sts_crypto::secrets::credential_digest(&code)
                .unwrap_or_default();
            let ttl = self.grants.code_ttl_ms();
            let method = s(q.get("code_challenge_method"));
            let record = json!({
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scope,
                "grant_management": null,
                "nonce": q.get("nonce").cloned().unwrap_or(Json::Null),
                "user": user,
                "auth_time": view.auth_time,
                "amr": view.methods,
                "acr": acr,
                "session_id": session_id,
                "session_authenticated": signed_in,
                "authorization_server": crate::authorization_servers::current(),
                "resources": resources,
                "code_challenge": q.get("code_challenge").cloned().unwrap_or(Json::Null),
                "code_challenge_method": if method.is_empty() { "plain".to_string() } else { method },
                "dpop_jkt": s(q.get("dpop_jkt")),
                "attested_jkt": "",
                "authorization_details": details,
                "claims": claims_request,
                "claims_locales": claims_locales,
                // `oauth21.codeRecordFields()`: a code with no challenge
                // got past `pkceDecision()` only by the nonce exemption.
                "pkce_exempt": if self.settings.value_of("oauth2.oauth21").as_bool()
                    && s(q.get("code_challenge")).is_empty()
                {
                    "oidc-nonce"
                } else {
                    ""
                },
                "granted_at": now as i64,
                "ttlMs": ttl as i64,
                "expires": (now + ttl) as i64,
            });
            self.grants.codes.set(&key, strip_undefined(record));
            out.push(("code".into(), code));
            completed = false;
        }
        if let (true, Some(tokens)) = (front_channel, self.tokens.as_ref()) {
            let code = out
                .iter()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let made = tokens
                .front_channel(
                    &ask.base,
                    &crate::token_endpoint::FrontChannel {
                        user: user.clone(),
                        client_id: client_id.clone(),
                        scope: scope.clone(),
                        resources: resources.clone(),
                        details: details.clone(),
                        session_id: session_id.clone(),
                        session_authenticated: signed_in,
                        auth_time: crate::js::to_number(&json!(view.auth_time)),
                        amr: json!(view.methods),
                        acr: json!(acr),
                        nonce: s(q.get("nonce")),
                        grant: if code.is_empty() {
                            "implicit".into()
                        } else {
                            "hybrid (authorization endpoint)".into()
                        },
                        code,
                        state: state.clone(),
                        with_access: types.iter().any(|t| t == "token"),
                        with_id: types.iter().any(|t| t == "id_token"),
                        scope_claims: types.len() == 1,
                        claims: claims_request.clone(),
                        claims_locales: claims_locales.clone(),
                        // Asked of the code; what is minted here is held to
                        // the same.
                        caps,
                    },
                )
                .await;
            match made {
                Err(a) => {
                    let body = a.json_body().cloned().unwrap_or(Json::Null);
                    return back(
                        a.code.unwrap_or(codes::STS_OAUTH_0169),
                        &s(body.get("error")),
                        &s(body.get("error_description")),
                    )
                    .await;
                }
                Ok(made) => {
                    if !made.access_token.is_empty() {
                        out.push(("access_token".into(), made.access_token));
                        out.push(("token_type".into(), "Bearer".into()));
                        out.push((
                            "expires_in".into(),
                            made.expires_in.to_string(),
                        ));
                        if !made.scope.is_empty() {
                            out.push(("scope".into(), made.scope));
                        }
                    }
                    if !made.id_token.is_empty() {
                        out.push(("id_token".into(), made.id_token));
                    }
                }
            }
        }
        self.grants.remember_transaction_values(
            self.bcp_enabled(),
            &Json::Object(q.clone()),
            &client_id,
            completed,
            now,
        );
        self.redirect_back(
            ask,
            &redirect_uri,
            state.as_deref(),
            out,
            fragment,
            &mode,
            &client_id,
            &s(q.get("scope")),
            &s(q.get("ui_locales")),
        )
        .await
    }
}

/// `JSON.stringify` drops an `undefined` member: a code record's absent
/// `nonce` and `code_challenge` are left out, as Node's are (`amr` and
/// `acr` are `null` there, and kept).
fn strip_undefined(mut record: Json) -> Json {
    if let Some(o) = record.as_object_mut() {
        for k in ["nonce", "code_challenge"] {
            if o.get(k).is_some_and(Json::is_null) {
                o.remove(k);
            }
        }
    }
    record
}

/// `StepAddress.hide(location, authn.stepApplication)` (#1454): in
/// product a sign-in step's id leaves the address for its fragment, the
/// application it is for named in `app`. Node does it to every redirect
/// in `app.js`; here to the hand-off's, the one redirect of this endpoint
/// that names a step (the realm's prefix is put on by the HTTP layer
/// after).
#[tracing::instrument(level = "debug")]
pub fn hide_step(location: &str, application: &str) -> String {
    let (path, query) = match location.split_once('?') {
        Some(pq) => pq,
        None => return location.to_string(),
    };
    let is_step = (path.starts_with("/authn/")
        && !path.starts_with("/authn/spnego")
        && path.len() > "/authn/".len()
        && path["/authn/".len()..].bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'/'
                || b == b'-'
        }))
        || path == "/oauth2/consent";
    let (name, rest) = query.split_once('=').unwrap_or(("", ""));
    let id = rest.split(['&', '#']).next().unwrap_or("");
    if !is_step
        || !["authn", "mfa", "change", "consent"].contains(&name)
        || id.is_empty()
        || query.contains('#')
    {
        return location.to_string();
    }
    format!(
        "{}{}#{}",
        path,
        if application.is_empty() {
            String::new()
        } else {
            format!(
                "?app={}",
                sts_authn::account_sets::encode_uri_component(application)
            )
        },
        query
    )
}

fn is_loopback(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "127.0.0.1" || h == "::1" || h == "[::1]" || h == "localhost"
}

/// `PAR_NOT_PARAMETERS`: client authentication, never kept.
const PAR_NOT_PARAMETERS: [&str; 3] =
    ["client_secret", "client_assertion", "client_assertion_type"];

/// `PAR_PRIVATE_FIELDS`: what only this service puts on a request.
const PAR_PRIVATE_FIELDS: [&str; 5] = crate::request_object::ROUND_TRIP_FIELDS;

impl AuthorizationEndpoint {
    /// `parRequest()`'s refusals after the vetting, in Node's order: the
    /// resource indicators (`STS-OAUTH-0154`), an ungranted permission
    /// (`STS-OAUTH-0155`), a scope the client may not be issued
    /// (`scopeRefusal()`), and the access token's audience plan — on a
    /// code with several resources refused only where none of them alone
    /// could be issued a token (#607). `authorization_details` and
    /// fine-grained authorization are this slice's later work.
    fn push_refusal(
        &self,
        ask: &AuthorizeAsk,
        q: &Map<String, Json>,
        client_id: &str,
    ) -> Option<(sts_core::errors::ErrorCode, &'static str, String)> {
        let scope = match s(q.get("scope")) {
            v if v.is_empty() => "openid".to_string(),
            v => v,
        };
        let resources =
            match parse_resource_indicators(&values(q.get("resource"))) {
                Ok(r) => r,
                Err(e) => {
                    return Some((codes::STS_OAUTH_0154, "invalid_target", e))
                }
            };
        let reserved =
            protocol_scopes(&self.settings, &self.scopes.credential_scopes);
        let found = audience_scopes(
            self.clients.as_ref(),
            &reserved,
            &scope,
            client_id,
        );
        let refused = permission_refusal(
            &found,
            &self.settings,
            &self.mode,
            client_id,
            "",
        );
        if !refused.is_empty() {
            return Some((codes::STS_OAUTH_0155, "invalid_scope", refused));
        }
        if let Some(r) = self.scopes.refusal(&scope, client_id) {
            return Some((r.code, "invalid_scope", r.description));
        }
        let audience = self.audience_of(&json!(self.details_of(q)));
        let split = !s(q.get("response_type"))
            .split_whitespace()
            .any(|t| t == "token");
        let plan =
            self.plan(ask, &scope, client_id, &resources, &audience, split);
        plan.refusal.map(|r| (r.code, r.error, r.description))
    }

    /// `POST /oauth2/par` (`parRequest()`, RFC 9126 section 2): the client
    /// authenticated as at the token endpoint, the parameters — or a
    /// request object, verified — vetted as the authorization endpoint
    /// vets them, and kept under a `request_uri`. `201 { request_uri,
    /// expires_in }`, or the refusal as JSON.
    ///
    /// A `DPoP` proof sent with the push (RFC 9449 section 10.1) is
    /// verified against this endpoint's URL, its `jti` reserved across the
    /// cluster, and binds the code as `dpop_jkt` does; the two must name one
    /// key. After the vetting, the push is refused for the authorization
    /// endpoint's reasons — the resource indicators, an ungranted
    /// permission, a scope the client may not be issued, and an access
    /// token no audience could take — rather than when the `request_uri`
    /// is used.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn push(
        &self,
        ask: &AuthorizeAsk,
        tokens: &crate::token_endpoint::TokenEndpoint,
        authorization: &str,
        peer: Option<crate::client_auth::PeerCertificate>,
        dpop: Option<&str>,
    ) -> Answer {
        let refuse = |status: u16, error: &str, description: &str, code| {
            tracing::info!(
                "par: a push was refused {} {}: {}",
                status,
                error,
                description
            );
            let mut a = Answer::refusal(code, status, error, description);
            a.set("Cache-Control", "no-store");
            a
        };
        let Some(objects) = self.request_objects.as_ref() else {
            return refuse(404, "invalid_request", "This authorization server does not offer pushed authorization requests (oauth2.pushedAuthorizationRequests is off), and its metadata carries no pushed_authorization_request_endpoint. Send the authorization request to the authorization endpoint instead.", codes::STS_OAUTH_0400);
        };
        if !self
            .settings
            .value_of("oauth2.pushedAuthorizationRequests")
            .as_bool()
        {
            return refuse(404, "invalid_request", "This authorization server does not offer pushed authorization requests (oauth2.pushedAuthorizationRequests is off), and its metadata carries no pushed_authorization_request_endpoint. Send the authorization request to the authorization endpoint instead.", codes::STS_OAUTH_0400);
        }
        let max = self.settings.value_of("oauth2.parMaxBodyBytes").as_int();
        if max > 0 && ask.body.len() as i64 > max {
            return refuse(413, "invalid_request", &format!(
                "The pushed authorization request is {} bytes, and this authorization server accepts at most {} (oauth2.parMaxBodyBytes; RFC 9126 section 2.3).",
                ask.body.len(), max), codes::STS_OAUTH_0402);
        }
        let kind = ask
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if kind != "application/x-www-form-urlencoded" {
            return refuse(400, "invalid_request", &format!(
                "A pushed authorization request is sent as application/x-www-form-urlencoded (RFC 9126 section 2), and this one is \"{}\".",
                if kind.is_empty() { "(no Content-Type)" } else { &kind }), codes::STS_OAUTH_0403);
        }
        let folded = crate::js::fold(&crate::js::form_decode(&ask.body));
        let body = match crate::model::check("par", &folded, "body") {
            Ok(b) => b,
            Err(r) => {
                return refuse(
                    400,
                    "invalid_request",
                    &r.detail,
                    codes::STS_OAUTH_0403,
                )
            }
        };
        let client = crate::token_endpoint::client_from(authorization, &body);
        let client_id = client.client_id.clone();
        let named = s(body.get("client_id"));
        if !named.is_empty() && !client_id.is_empty() && named != client_id {
            return refuse(400, "invalid_request", &format!(
                "The pushed request names client_id \"{}\" and its client authentication names \"{}\". A pushed authorization request is bound to the client that authenticated (RFC 9126 section 2.2), so the two must be the same client.",
                named, client_id), codes::STS_OAUTH_0406);
        }
        if client_id.is_empty() {
            return refuse(400, "invalid_request", "A pushed authorization request requires client_id (RFC 9126 section 2.1: \"as a required authorization request parameter, it is similarly required in a pushed authorization request\"), and this one carries none — no client_id parameter, no Authorization: Basic header and no client assertion.", codes::STS_OAUTH_0405);
        }
        if let Err(no) =
            ask.federation.register(ask, &client_id, &body, true).await
        {
            return refuse(no.status, &no.error, &no.description, no.code);
        }
        let registered = self.clients.client_config_of(&client_id);
        if !self.mode.issues_to_unregistered_applications()
            && self.clients.registered_by(&client_id).is_empty()
        {
            return refuse(401, "invalid_client", &format!(
                "The client \"{}\" is not registered in this realm. In product mode this authorization server serves only a client registered ahead of time (the console, /admin-api, RFC 7591, an LDAP add under ou=applications or an OpenID Federation); one that was only seen is not registered.",
                client_id), codes::STS_OAUTH_0947);
        }
        // THE PUSH LIMIT, section 2.3's 429: every push is counted, refused
        // or not, because each one that succeeds holds a row. The address's
        // is ten times the client's, so that one address serving several
        // clients is not one client's allowance.
        if let Some(limits) = tokens.limits.as_ref() {
            let per_client = self
                .settings
                .value_of("oauth2.parRequestsPerMinute")
                .as_int()
                .max(1);
            let address = ask.request.address.as_str();
            let realm = sts_core::realm::current_id();
            let realm = if realm.is_empty() { "default" } else { &realm };
            if let Some(limited) = limits
                .attempt_within(
                    &format!("par-push:{realm}"),
                    address,
                    &format!("{client_id}|{address}"),
                    (per_client, per_client.saturating_mul(10)),
                )
                .await
            {
                let mut a = refuse(429, "invalid_request", &format!(
                    "Too many pushed authorization requests from client \"{}\" at this address (oauth2.parRequestsPerMinute; RFC 9126 section 2.3). {}",
                    client_id, limited.detail), codes::STS_OAUTH_0407);
                a.set("Retry-After", &limited.retry_after_s.to_string());
                return a;
            }
        }
        // --- 3. A DPoP PROOF, checked against THIS endpoint's URL.
        let mut dpop_jkt = String::new();
        if dpop.is_some() {
            let checked = crate::dpop_reservation::verify_reserved(
                tokens.claims.as_ref(),
                tokens.dpop.as_ref(),
                dpop,
                &crate::dpop::ProofRequest {
                    htm: "POST",
                    htu: &format!("{}/oauth2/par", ask.base),
                    access_token: None,
                    expected_jkt: None,
                    now: tokens.clock.now_s(),
                },
            )
            .await;
            match checked {
                Ok(proof) => dpop_jkt = proof.jkt,
                Err(f) if f.need_nonce => {
                    let mut a = refuse(
                        400,
                        "use_dpop_nonce",
                        "Authorization server requires nonce in DPoP proof",
                        f.code,
                    );
                    if let Ok(n) = tokens.dpop.issue_nonce() {
                        a.set("DPoP-Nonce", &n);
                    }
                    return a;
                }
                Err(f) => {
                    return refuse(
                        400,
                        "invalid_dpop_proof",
                        &f.description,
                        f.code,
                    )
                }
            }
        }
        let (authenticated, method) = match tokens
            .authenticate_push(&ask.base, authorization, &body, peer)
            .await
        {
            Ok(v) => v,
            Err(mut a) => {
                a.set("Cache-Control", "no-store");
                return a;
            }
        };
        if !s(body.get("request_uri")).is_empty() {
            return refuse(400, "invalid_request", "A pushed authorization request may not carry request_uri (RFC 9126 section 2.1: \"it MUST NOT be provided\") — the request_uri is what this endpoint answers with.", codes::STS_OAUTH_0404);
        }
        let issuer = crate::jwt_access_token::JwtAccessTokens::new(
            self.settings.clone(),
        )
        .issuer_for(&ask.base);
        let mut params = Map::new();
        let mut source = "form";
        let mut alg = String::new();
        let mut once = None;
        if !s(body.get("request")).is_empty() {
            let outside: Vec<String> = body
                .keys()
                .filter(|n| {
                    *n != "request"
                        && *n != "client_id"
                        && !PAR_NOT_PARAMETERS.contains(&n.as_str())
                })
                .cloned()
                .collect();
            if !outside.is_empty() {
                return refuse(400, "invalid_request", &format!(
                    "This push carries a request object and also {}. RFC 9126 section 3: beside `request`, the form body holds only what client authentication needs, and every authorization request parameter MUST be a claim of the request object.",
                    outside.join(", ")), codes::STS_OAUTH_0409);
            }
            match objects.verify_object(
                &s(body.get("request")),
                &registered,
                &client_id,
                &Map::new(),
                &issuer,
                &ask.base,
            ) {
                Err((code, error, description)) => {
                    return refuse(400, error, &description, code)
                }
                Ok((p, a, o)) => {
                    let claims_client =
                        crate::js::segment_json(&s(body.get("request")), 1)
                            .ok()
                            .and_then(|c| c.get("client_id").cloned());
                    if authenticated && claims_client.is_none() {
                        return refuse(400, "invalid_request_object", &format!(
                            "The pushed request object carries no client_id claim, and client \"{}\" authenticated: RFC 9126 section 3 requires the authenticated client_id to match the client_id claim of the request object.",
                            client_id), codes::STS_OAUTH_0424);
                    }
                    params = p;
                    alg = a;
                    once = o;
                    source = "request";
                }
            }
        } else {
            if objects.signed_required(&registered, &client_id, &ask.base) {
                return refuse(400, "invalid_request", "This push carries plain parameters, and a signed request object is required here (RFC 9101 section 10.5 — oauth2.requireSignedRequestObject, this client's require_signed_request_object or this authorization server's metadata). RFC 9126 section 2.3: such a client \"MUST\" push a `request` object.", codes::STS_OAUTH_0415);
            }
            for (name, value) in &body {
                if !PAR_NOT_PARAMETERS.contains(&name.as_str())
                    && name != "request"
                {
                    params.insert(name.clone(), value.clone());
                }
            }
        }
        for name in PAR_PRIVATE_FIELDS {
            params.remove(name);
        }
        params.insert("client_id".into(), json!(client_id));
        if !dpop_jkt.is_empty() {
            let named = s(params.get("dpop_jkt"));
            if !named.is_empty() && named != dpop_jkt {
                return refuse(400, "invalid_dpop_proof", &format!(
                    "The push carries a DPoP proof for the key {} and dpop_jkt \"{}\". RFC 9449 section 10.1: where both are sent they must name the same key.",
                    dpop_jkt, named), codes::STS_OAUTH_0417);
            }
            params.insert("dpop_jkt".into(), json!(dpop_jkt));
        }
        let relax =
            authenticated && self.on("oauth2.parAllowUnregisteredRedirectUris");
        let q = match self.vet(ask, &params, relax, true) {
            Ok((q, _, _)) => q,
            Err(e) => {
                let v = e.1;
                return refuse(400, v.error, &v.description, v.code);
            }
        };
        let redirect_relaxed = relax
            && self
                .check_redirect_uri(
                    &registered,
                    &client_id,
                    &s(q.get("redirect_uri")),
                )
                .is_err();
        let asked = q.get("authorization_details");
        let details = match tokens.rich().parse(asked, &client_id) {
            Ok(details) => json!(details.unwrap_or_default()),
            Err((code, why)) => {
                return refuse(400, "invalid_authorization_details", &why, code)
            }
        };
        if let Some((code, error, description)) =
            self.push_refusal(ask, &q, &client_id)
        {
            return refuse(400, error, &description, code);
        }
        // Nobody has signed in yet, so the question names no subject.
        let decided = tokens.rich().fine_grained(
            &details,
            &crate::fine_grained::Asked {
                stage: "par",
                client: &client_id,
                grant_type: crate::fine_grained::grant_of(&words(&s(
                    q.get("response_type")
                ))),
                ..crate::fine_grained::Asked::default()
            },
        );
        if let Err(no) = decided {
            let (status, error) = no.at_the_back();
            return refuse(status, error, &no.why, no.code);
        }
        if let Some(o) = once.as_ref() {
            if let Err((status, (code, error, description))) =
                objects.spend(o, tokens.used.as_deref()).await
            {
                return refuse(status, error, &description, code);
            }
        }
        let kind = kind_of(&s(q.get("scope")));
        match objects.pushed.push(&crate::par::Push {
            client_id: client_id.clone(),
            authorization_server: crate::authorization_servers::current(),
            params: q,
            client_authenticated: authenticated,
            method,
            source: source.into(),
            alg,
            dpop_jkt,
            redirect_relaxed,
        }) {
            Err((code, error, description)) => {
                refuse(503, error, &description, code)
            }
            Ok((request_uri, expires_in)) => {
                let seen = json!({
                    "kind": kind, "counts": false,
                    "note": "pushed an authorization request",
                });
                tokens.saw(&client_id, seen).await;
                let mut a = Answer::new(
                    201,
                    Body::Json(json!({ "request_uri": request_uri,
                                       "expires_in": expires_in })),
                );
                a.set("Content-Type", "application/json; charset=utf-8");
                a.set("Cache-Control", "no-store");
                a
            }
        }
    }
}
