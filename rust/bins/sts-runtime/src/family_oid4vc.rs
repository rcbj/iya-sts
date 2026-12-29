// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The OpenID4VC family on the wire: OpenID4VCI 1.0, OpenID4VP 1.0, the
//! realm's DID documents and the status lists (`oid4vc/*.ts`). What a
//! request means is `sts-oid4vc`'s; this is where its ports meet the
//! runtime's directory, registers, keys and stores.

#[cfg(test)]
mod admin_tests;
mod claims_admin;
mod dids_admin;
pub(crate) mod fetched;
mod issuer;
pub(crate) mod keys;
#[cfg(test)]
mod ldp_tests;
pub(crate) mod person_dids;
pub(crate) mod ports;
mod publish;
mod redeemed;
mod sign_in;
mod sign_out;
mod status_admin;
mod stores;
mod token_lists;
mod trusted_list;
mod vc_api;
mod verifier;
mod verifier_config;
mod verifier_ports;
#[cfg(test)]
mod verifier_tests;
pub(crate) mod wallet;
#[cfg(test)]
mod wire_tests;
#[cfg(test)]
pub(crate) use stores::example_row;

use std::sync::{Arc, Weak};

use axum::extract::Request as HttpRequest;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value as Json};
use sts_core::errors::ErrorCode;
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::{Answered, Retiring};
use sts_oid4vc::algorithms::Algorithms;
use sts_oid4vc::ports::SystemRandom;
use sts_trust::rules::Rules;

use crate::access_token_status::{AGGREGATION_PATH, LIST_PATH};
use crate::admin_families::views::with_protocol_endpoints;
use crate::family::{Family, Opened, Shared};
use keys::Keys;
pub(crate) use keys::RealmJose;
pub use stores::SelectedClaims;
use stores::{Once, Stores};

pub(crate) const JSON: &str = "application/json";
const NO_STORE: (&str, &str) = ("cache-control", "no-store");

/// A request as it arrived.
#[derive(Clone)]
pub struct Arrived {
    pub method: String,
    pub path: String,
    pub query: String,
    /// The realm's segment, taken off before the routes are matched.
    pub prefix: String,
    /// `baseUrlOf(req)`, the realm's prefix included.
    pub base: String,
    pub headers: HeaderMap,
    pub address: String,
    pub body: String,
    /// The connection's client certificate, DER.
    pub certificate: Option<Vec<u8>>,
}

impl Arrived {
    fn header(&self, name: &str) -> &str {
        let held = self.headers.get(name);
        held.and_then(|v| v.to_str().ok()).unwrap_or("")
    }

    fn param(&self, name: &str) -> Option<String> {
        sts_oauth::js::form_decode(&self.query)
            .into_iter()
            .find(|(held, _)| held == name)
            .map(|(_, value)| value)
    }

    /// `x5u`'s origin: the base with no realm on it.
    fn origin(&self) -> String {
        let base = self.base.as_str();
        base.strip_suffix(&self.prefix).unwrap_or(base).to_string()
    }
}

/// An answer, its content type with it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn answer(
    status: u16,
    content_type: &str,
    headers: &[(&str, &str)],
    body: impl Into<axum::body::Bytes>,
    text: bool,
) -> Response {
    let mut all = HeaderMap::new();
    for (name, value) in headers.iter().chain([&("content-type", content_type)])
    {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            all.insert(name, value);
        }
    }
    let status = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    sts_http::express::send(status, all, body, text)
}

/// A refusal, recorded under its code and sent without it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refused(
    status: u16,
    code: ErrorCode,
    error: &str,
    description: &str,
    headers: &[(&str, &str)],
) -> Response {
    let body = json!({ "error": error, "error_description": description });
    let out = answer(status, JSON, headers, body.to_string(), true);
    sts_http::mark(out, code)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn compact(status: u16, body: &Json) -> Response {
    answer(status, JSON, &[NO_STORE], body.to_string(), true)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn pretty(status: u16, content_type: &str, body: &Json) -> Response {
    let text = serde_json::to_string_pretty(body).unwrap_or_default();
    answer(status, content_type, &[NO_STORE], text, true)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn plain(
    status: u16,
    code: Option<ErrorCode>,
    headers: &[(&str, &str)],
    said: &str,
) -> Response {
    let out = answer(status, "text/plain", headers, said.to_string(), true);
    match code {
        Some(code) => sts_http::mark(out, code),
        None => out,
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn now_ms() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

/// OpenID4VC.
pub struct Vc {
    /// The register of what this realm issued.
    issues: ports::Issues,
    pub(crate) shared: Arc<Shared>,
    pub(crate) stores: Arc<Stores>,
    pub(crate) keys: Arc<Keys>,
    pub(crate) once: Once,
    pub(crate) algorithms: Algorithms,
    pub(crate) people: ports::Directory,
    lists: publish::ServedLists,
    /// The trusted list is signed by one request at a time.
    listing: tokio::sync::Mutex<()>,
    /// The credentials the VC API gave a status.
    api_issued: vc_api::Issued,
    fetched: fetched::Fetched,
    rules: Arc<Rules>,
    me: Weak<Vc>,
}

impl Vc {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let d = &shared.deps;
        let stores = Stores::new(
            d.settings.clone(),
            d.selected.clone(),
            &d.lifecycle,
            &d.handles,
        );
        let fetched = fetched::Fetched::default();
        fetched.register(&d.caches);
        let api_issued = vc_api::Issued::new(&d.lifecycle, &d.handles);
        api_issued.register(&d.caches);
        let keys = Keys::over(d);
        let stores = Arc::new(stores);
        let offers = Arc::new(redeemed::Redeemed {
            settings: d.settings.clone(),
            mode: d.mode.clone(),
            stores: stores.clone(),
            once: Once(d.claims.clone()),
        });
        if d.oauth.tokens.offers.set(offers).is_err() {
            tracing::debug!("the token endpoint has its offers already");
        }
        let algorithms = Algorithms::new(
            d.settings.clone(),
            Arc::new(RealmJose(d.settings.clone())),
        );
        let wallet = wallet::Wallet {
            settings: d.settings.clone(),
            mode: d.mode.clone(),
            stores: stores.clone(),
            once: Once(d.claims.clone()),
            algorithms: algorithms.clone(),
            issues: ports::Issues(d.artifacts.clone()),
        };
        let wallet = Arc::new(wallet);
        let ends: Arc<dyn sts_logout::ports::Oid4vcPort> = wallet.clone();
        d.logout_wallet.set(&ends);
        if shared.wallet.set(wallet).is_err() {
            tracing::debug!("the portal has its wallet already");
        }
        let vc = Arc::new_cyclic(|me| Vc {
            me: me.clone(),
            stores,
            issues: ports::Issues(d.artifacts.clone()),
            keys,
            once: Once(d.claims.clone()),
            algorithms,
            people: ports::Directory::new(d),
            lists: publish::ServedLists::default(),
            listing: tokio::sync::Mutex::default(),
            api_issued,
            fetched,
            rules: Arc::new(Rules::new(
                d.settings.clone(),
                d.mode.clone(),
                d.registry.clone(),
            )),
            shared: shared.clone(),
        });
        let verifier = Arc::downgrade(&vc);
        let told = move |base: &str| {
            verifier
                .upgrade()
                .and_then(|vc| vc.federation_metadata(base))
        };
        if shared.verifier.set(Box::new(told)).is_err() {
            tracing::debug!("oid4vp: the verifier's metadata is offered.");
        }
        vc
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn text(&self, key: &str) -> String {
        self.shared.deps.settings.value_of(key).as_str().to_string()
    }

    fn arrived(&self, request: &HttpRequest) -> Arrived {
        let http = &self.shared.deps.http;
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        Arrived {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            query: request.uri().query().unwrap_or("").to_string(),
            prefix: http.registry().current_prefix(),
            base: sts_authn_api::router::base_of(
                &self.shared.deps.settings,
                &headers,
                over_tls,
                &http.registry().current_prefix(),
            ),
            address: http.client_address_of(&headers, peer.as_ref()),
            headers,
            body: found
                .get::<sts_http::body::ParsedBody>()
                .and_then(|b| b.text.clone())
                .unwrap_or_default(),
            certificate: crate::family::presented_certificate(found),
        }
    }

    /// Work that reads or writes the registers: on a blocking thread, in
    /// this request's realm, log and unit of work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn blocking<T: Send + 'static>(
        &self,
        address: &str,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        let around = sts_http::call_log::carried();
        let one = realm::current();
        let address = address.to_string();
        let done = self.shared.deps.threads.blocking.run(move || {
            let mut out = None;
            let mut work = Some(work);
            let mut run = || out = work.take().map(|work| work());
            realm::run_sync(one, || {
                sts_audit::AuditLog::with_source(&address, || match around {
                    Some(around) => around(&mut run),
                    None => run(),
                });
            });
            out
        });
        match done.await {
            Ok(Some(out)) => Ok(out),
            Ok(None) => Err("the work was not done".to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// `stats.recordAuthentication()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn record(&self, address: &str, record: Json) {
        let records = self.shared.deps.records.clone();
        let done = self.blocking(address, move || {
            records.record_authentication(&record, None);
        });
        if let Err(e) = done.await {
            tracing::error!("an authentication was not recorded: {e}");
        }
    }

    /// A member of an application's entry, as text.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn application(&self, id: &str) -> Option<Json> {
        if id.is_empty() {
            return None;
        }
        let (shared, id) = (self.shared.clone(), id.to_string());
        let read = move || {
            shared.door.refresh();
            shared.registers.apps.get(&id)
        };
        self.blocking("", read).await.unwrap_or_else(|e| {
            tracing::error!("an application was not read: {e}");
            None
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn random(&self) -> SystemRandom {
        SystemRandom
    }
}

type Answering =
    std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send>>;
type Handler = fn(Arc<Vc>, Arrived) -> Answering;

macro_rules! at {
    ($me:expr, $work:path) => {{
        let work: Handler =
            |me, arrived| Box::pin(async move { $work(&me, &arrived).await });
        let me = $me.clone();
        move |request: HttpRequest| {
            let me = me.clone();
            async move {
                me.shared.deps.oauth.reload_directory();
                me.shared.door.refresh();
                me.shared.deps.oauth.ensure_keys().await;
                let arrived = me.arrived(&request);
                work(me, arrived).await.into_response()
            }
        }
    }};
}

impl Family for Vc {
    fn name(&self) -> &'static str {
        "oid4vc"
    }

    // Its two `:action` routes are told apart after a slash.
    fn administers(&self, name: &str) -> bool {
        name.split('/').next() == Some(self.name())
    }

    fn opened(&self, services: &Opened) {
        self.keys.opened(services);
        services.authn.set_wallet(Arc::new(sign_in::SignInDoor {
            vc: self.me.clone(),
            signin: services.authn.signin.clone(),
        }));
    }

    fn waits<'a>(
        &'a self,
        operation: &str,
        base: &'a str,
    ) -> Option<Retiring<'a>> {
        (operation == "getMdocIaca")
            .then(|| Box::pin(self.console_iaca(base)) as Retiring<'a>)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use crate::oauth::unrouted;
        use axum::routing::{get, post};
        let me = &self;
        let mut all = axum::Router::new();
        const ISSUER: &str = "/.well-known/openid-credential-issuer";
        const JWT_ISSUER: &str = "/.well-known/jwt-vc-issuer";
        macro_rules! route {
            ($verb:ident, $path:expr, $work:path) => {
                all =
                    all.route($path, $verb(at!(me, $work)).fallback(unrouted));
            };
        }
        route!(get, ISSUER, Vc::issuer_metadata);
        route!(get, &format!("{ISSUER}/{{*path}}"), Vc::issuer_metadata_at);
        route!(get, JWT_ISSUER, Vc::jwt_issuer);
        route!(get, &format!("{JWT_ISSUER}/{{*path}}"), Vc::jwt_issuer_at);
        route!(get, "/oid4vci/mdoc-iaca", Vc::mdoc_iaca);
        route!(get, "/oid4vci/trusted-list", Vc::trusted_list);
        route!(get, "/oid4vci/credential-offer/{id}", Vc::offer);
        route!(post, "/oid4vci/nonce", Vc::nonce);
        route!(post, "/oid4vci/credential", Vc::credential);
        route!(post, "/oid4vci/deferred_credential", Vc::deferred);
        route!(post, "/oid4vci/notification", Vc::notification);
        route!(get, "/bbs/keys/{id}", Vc::bbs_key);
        route!(get, "/.well-known/did.json", Vc::did_document);
        route!(get, "/did.json", Vc::did_document);
        const LINKAGE: &str = "/.well-known/did-configuration.json";
        route!(get, LINKAGE, Vc::did_configuration);
        route!(get, "/applications/{id}/did.json", Vc::application_did);
        route!(get, "/users/{rid}/did.json", Vc::person_did);
        route!(get, AGGREGATION_PATH, Vc::access_token_lists);
        route!(get, LIST_PATH, Vc::access_token_list);
        route!(get, "/oid4vci/status-lists", Vc::status_aggregation);
        route!(get, "/oid4vci/status-lists/1", Vc::token_status_list);
        route!(get, "/oid4vci/status-lists/mdoc", Vc::mdoc_status_list);
        const BITS: &str = "/oid4vci/status-lists/bitstring/{purpose}";
        route!(get, BITS, Vc::bitstring_status_list);
        route!(get, "/oid4vp/request/{id}", Vc::request_object);
        const HELD: &str = "/oid4vp/verifier-certificate";
        route!(get, HELD, Vc::verifier_certificate);
        route!(post, "/oid4vp/response", Vc::vp_response);
        const ISSUE: &str = "/vc-api/issuers/{issuer}/credentials/issue";
        const PROVE: &str = "/vc-api/holders/{holder}/presentations/prove";
        const CHECK_VC: &str = "/vc-api/credentials/verify";
        const CHECK_VP: &str = "/vc-api/presentations/verify";
        route!(post, ISSUE, Vc::vc_api_issue);
        route!(get, "/vc-api/issuers", Vc::vc_api_issuers);
        route!(post, CHECK_VC, Vc::vc_api_verify_credential);
        route!(post, CHECK_VP, Vc::vc_api_verify_presentation);
        route!(post, PROVE, Vc::vc_api_prove);
        route!(post, "/vc-api/credentials/derive", Vc::vc_api_derive);
        route!(post, "/vc-api/credentials/status", Vc::vc_api_change_status);
        route!(get, "/vc-api/resolve", Vc::vc_api_resolve);
        route!(get, "/vc-api/dereference", Vc::vc_api_dereference);
        all
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.family == dids_admin::FAMILY {
            return Some(self.person_dids_admin(asked));
        }
        if !asked.action.is_empty() {
            return match asked.family {
                "oid4vc/verifier-request" => {
                    Some(self.verifier_request_action(asked))
                }
                "oid4vc/verifications" => {
                    Some(self.verifications_action(asked))
                }
                "oid4vc/vc-status" => Some(self.status_action(asked)),
                "oid4vc/credential-claims" => {
                    Some(self.credential_claims_action(asked))
                }
                _ => None,
            };
        }
        let body = match asked.operation_id {
            "getLastCredentialRequest" => self.last_request(),
            "getCredentialNotification" => {
                return Some(self.notification_view(asked));
            }
            "getVerifierRequest" => self.verifier_request(),
            "getVerifications" => return Some(self.verifications(asked)),
            "getCredentialStatus" => return Some(self.status_view(asked)),
            "getCredentialClaims" => self.credential_claims(asked),
            _ => return None,
        };
        Some(Answered {
            status: 200,
            body: with_protocol_endpoints(body, asked),
            code: None,
        })
    }
}

/// The last segment of a path, percent-decoded.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn last_segment(path: &str) -> String {
    let raw = path.rsplit('/').next().unwrap_or("");
    sts_http::cors::percent_decode_strict(raw).unwrap_or_default()
}
