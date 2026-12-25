// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SAML 2.0 IN THE RUNTIME (`saml/saml2_sso.ts`): `sts-saml`'s libraries
//! over the central sign-in service, the application register and the
//! issuance gate.
//!
//! | Module | What |
//! |---|---|
//! | [`parties`] | the service providers: their entries, addresses, certificates |
//! | [`sso`] | the Single Sign-On service, and the unsolicited sign-in |
//! | [`issue`] | the assertion, the Response, and their delivery |
//! | [`logout`] | Single Logout, and what a sign-out sends each provider |
//! | [`refresh`] | a service provider's metadata, fetched and consumed |
//! | [`soap`] | artifact resolution and the attribute authority |
//! | [`saml11`] | SAML 1.1, over the same parts |
//! | [`admin`] | the operations of its console page |
//! | [`describe`] | the pages that say what an endpoint takes |
//!
//! **A WHOLE FLOW RUNS ON ONE BLOCKING THREAD** (`Shared::waiting`), in the
//! order Node wrote it: it reads and writes the directory, and waits for a
//! claim and for a signature, which is made on a crypto thread.

use std::sync::Arc;

use axum::extract::Request as HttpRequest;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, Claim, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js;
use sts_crypto::xml_composites::{XmlComposites, XmlSurface};
use sts_logout::ports::Saml2Port;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::ApplicationRegistry;
use sts_saml::metadata::{Endpoints, METADATA_PATH};
use sts_saml::signing_failure::SigningFailure;

use crate::application_documents::DocumentConsumer;
use crate::browser_sso::{BrowserSso, Refused, Visit};
use crate::family::{Family, FamilyDeps, Shared};
use crate::family_kerberos::KerberosFamily;
use crate::family_oid4vc::{answer, now_ms, ports::Directory};
use crate::saml::SamlStack;
use crate::saml::View;

pub(crate) mod admin;
mod describe;
#[cfg(test)]
mod document_tests;
pub(crate) mod issue;
mod logout;
mod parties;
pub(crate) mod refresh;
mod saml11;
mod soap;
mod sso;

pub(crate) const SSO_PATH: &str = "/saml2/sso";
pub(crate) const SLO_PATH: &str = "/saml2/slo";
pub(crate) const ARS_PATH: &str = "/saml2/ars";
pub(crate) const AA_PATH: &str = "/saml2/aa";
pub(crate) const UNSOLICITED_PATH: &str = "/saml2/unsolicited";
const PROTOCOL: &str = "SAML 2.0";
/// The attribute a Response's destination is registered under.
const ACS: &str = "samlAssertionConsumerService";
/// `SamlProperties.CLAIM_SKEW_MS`.
pub(crate) const CLAIM_SKEW_MS: i64 = 60_000;

pub(crate) type Fields = Map<String, Json>;

/// A term of `models/protocols/saml.tsp`.
// A hot path, a table read: no span.
fn binding(name: &str) -> &'static str {
    sts_saml::model::term("saml2.binding", name)
}

// A hot path, a table read: no span.
fn status(name: &str) -> &'static str {
    sts_saml::model::term("saml2.status", name)
}

// A hot path, a table read: no span.
fn name_id_format(name: &str) -> &'static str {
    sts_saml::model::term("saml2.nameIdFormat", name)
}

/// `String(value || '')`.
// A hot path, a read of one member: no span.
fn text(v: &Json) -> String {
    if js::truthy(v) {
        js::string(v)
    } else {
        String::new()
    }
}

/// `Number(row.field)`: no such field is not a number.
fn number_of(value: Option<&Json>) -> f64 {
    value.map_or(f64::NAN, js::number)
}

fn truthy_of(value: Option<&Json>) -> bool {
    value.is_some_and(js::truthy)
}

/// The first value of an attribute that holds one or several.
// A hot path, a read of one member: no span.
pub(crate) fn first(fields: &Fields, name: &str) -> String {
    sts_saml::sp_metadata::first_of(fields.get(name))
}

/// What a page says of a refusal, beside its words in the catalog.
#[derive(Default)]
pub(crate) struct Said<'a> {
    pub status: u16,
    pub code: Option<ErrorCode>,
    pub title: &'a str,
    pub detail: String,
    /// `samlErrors.background.<key>`.
    pub background: &'a str,
    pub page_key: &'a str,
    /// Only the case's own background is drawn.
    pub case_only: bool,
    pub sp: &'a str,
    pub acs: &'a str,
    pub binding: &'a str,
    /// `None`: the request's own.
    pub relay_state: Option<&'a str>,
}

/// Which service provider a path's last segment names.
pub(crate) struct Scoped {
    pub entity_id: String,
    pub known: bool,
}

/// SAML 2.0, built.
pub(crate) struct Saml {
    pub(crate) shared: Arc<Shared>,
    pub(crate) browser: Arc<BrowserSso>,
    pub(crate) metadata: Arc<refresh::Metadata>,
    pub(crate) stack: Arc<SamlStack>,
    people: Directory,
}

pub(crate) type Handler<T> = fn(&Arc<T>, &Visit, &str) -> Response;

/// What serves a route: a version of SAML, over the parts both stand on.
pub(crate) trait Served: Send + Sync + 'static {
    fn saml(&self) -> &Saml;
}

impl Served for Saml {
    fn saml(&self) -> &Saml {
        self
    }
}

impl Saml {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn families(
        saml: &Arc<Saml>,
        kerberos: Arc<KerberosFamily>,
    ) -> [Arc<dyn Family>; 4] {
        [
            Arc::new(SamlFamily(saml.clone())),
            saml11::Saml11::family(saml.clone()),
            crate::family_ws_federation::WsFederation::family(saml.clone()),
            crate::family_ws_trust::WsTrust::family(saml.clone(), kerberos),
        ]
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(shared: Arc<Shared>) -> Arc<Saml> {
        let me = Arc::new(Saml {
            browser: Arc::new(BrowserSso::new(shared.clone())),
            metadata: refresh::Metadata::declare(shared.clone()),
            stack: shared.deps.saml.clone(),
            people: Directory::new(&shared.deps),
            shared,
        });
        let port: Arc<dyn Saml2Port> = me.clone();
        me.shared.deps.logout_saml2.set(&port);
        let documents: Arc<dyn DocumentConsumer> = me.metadata.clone();
        me.shared.deps.application_documents.set(&documents);
        me
    }

    // A hot path, a read of one field: no span.
    pub(crate) fn deps(&self) -> &FamilyDeps {
        &self.shared.deps
    }

    // A hot path, a read of one field: no span.
    pub(crate) fn apps(&self) -> &Arc<ApplicationRegistry> {
        &self.shared.registers.apps
    }

    // `config.value(key)` of the realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn number(&self, key: &str) -> f64 {
        js::number(&self.apps().setting_for("", key))
    }

    /// `applications.settingFor(sp, key)`, as a truth.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn on(&self, sp: &str, key: &str) -> bool {
        js::truthy(&self.apps().setting_for(sp, key))
    }

    /// `idpEntityId()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn entity_id(&self, visit: &Visit) -> String {
        crate::saml::issuer_of(&self.deps().settings, &visit.base)
    }

    /// `endpointsFor(base, sp)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn endpoints(&self, base: &str, sp: &str) -> Endpoints {
        let slug = if sp.is_empty() {
            String::new()
        } else {
            parties::slug_of(sp)
        };
        sts_saml::metadata::endpoints_for(base, &slug)
    }

    /// Waits for what is asynchronous, on this blocking thread. `/logout`
    /// asks for a session's logout links on a thread of the runtime's own,
    /// whose other work goes elsewhere meanwhile.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn wait<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> T {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(work)
        })
    }

    /// A signature is made on a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn sign<T: Send + 'static>(
        &self,
        code: ErrorCode,
        what: &str,
        work: impl FnOnce() -> Result<T, SigningFailure> + Send + 'static,
    ) -> Result<T, SigningFailure> {
        self.wait(self.deps().threads.crypto.run(work))
            .unwrap_or_else(|e| {
                Err(SigningFailure::refuse(code, what, &e.to_string()))
            })
    }

    /// `clusterClaims.claim()`: one use of a value.
    #[tracing::instrument(level = "debug", skip(self, value))]
    pub(crate) fn claim(
        &self,
        scope: &str,
        value: &str,
        ttl_ms: i64,
    ) -> Result<Claim, ClaimRefused> {
        let realm = sts_core::realm::current_id();
        self.wait(self.deps().claims.claim(
            scope,
            value,
            &realm,
            ttl_ms.max(0) as f64,
        ))
    }

    /// Whether this request is the one that answers a held row with a
    /// sign-in. The row is let go of too, but every request that read it
    /// first still holds a copy, here or at another node: a browser that
    /// comes back twice at once is given one assertion. Nothing was given
    /// where the answer is not committed, and it may come again.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub(crate) fn answers_held(
        &self,
        scope: &str,
        row: &Json,
    ) -> Result<(), ClaimRefused> {
        let expires = row["expires"].as_i64().unwrap_or_default();
        let left = (expires - now_ms()).max(0) + CLAIM_SKEW_MS;
        let claim = self.claim(scope, &text(&row["id"]), left)?;
        release_unless_committed(&self.deps().claims, &claim);
        Ok(())
    }

    /// What the realm holds a partner's XML signature to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn xml_policy(&self) -> sts_crypto::xmldsig::XmlPolicy {
        crate::saml::xml_policy(&self.deps().settings, &self.deps().mode)
    }

    /// The composites SAML 2.0 may use here (#2696).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn xml_composites(&self) -> XmlComposites {
        XmlComposites::from_settings(&self.deps().settings, XmlSurface::Saml2)
    }

    /// `certificate_trust.applies(use)`: the full checks hold here.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn paranoid(&self, purpose: &str) -> bool {
        let realm = sts_core::realm::current_id();
        self.deps().trust.rules.applies(purpose, Some(&realm))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn audit(&self, row: Json) {
        self.deps().audit.audit(&row);
    }

    /// `samlError()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn error(&self, visit: &Visit, said: &Said<'_>) -> Response {
        let params = visit.params();
        let given = |name: &str| {
            let held = params.iter().find(|(n, _)| n == name);
            held.map(|(_, v)| v.clone()).unwrap_or_default()
        };
        let sp = match said.sp {
            "" => given("providerId"),
            sp => sp.to_string(),
        };
        let relay = match said.relay_state {
            Some(relay) => relay.to_string(),
            None => match given("RelayState") {
                relay if relay.is_empty() => given("target"),
                relay => relay,
            },
        };
        let username = self
            .browser
            .session(visit)
            .map(|s| text(&s["user"]["username"]))
            .unwrap_or_default();
        let mut background = Vec::new();
        if !said.case_only || said.background.is_empty() {
            background.push("saml2".to_string());
        }
        if !said.background.is_empty() {
            background.push(said.background.to_string());
        }
        self.browser.refusal(
            visit,
            &Refused {
                status: said.status,
                code: said.code,
                namespace: "samlErrors",
                title: if said.status == 503 {
                    "busy"
                } else if visit.path.contains(SLO_PATH) {
                    "signOut"
                } else {
                    "signIn"
                },
                page_key: said.page_key,
                params: &[],
                background,
                diagnostics: vec![
                    ("entityId", sp),
                    ("acsUrl", said.acs.to_string()),
                    ("binding", said.binding.to_string()),
                    ("relayState", relay),
                    ("signedInAs", username),
                    ("summary", said.title.to_string()),
                    ("detail", said.detail.clone()),
                ],
            },
        )
    }

    /// `signingFailedPage()`: nothing went to the service provider.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn unsigned(
        &self,
        visit: &Visit,
        failure: &SigningFailure,
        said: Said<'_>,
    ) -> Response {
        self.error(
            visit,
            &Said {
                status: 500,
                code: Some(failure.code),
                title: &format!("The {} could not be signed", failure.what),
                detail: format!(
                    "This identity provider could not sign the {}, so it sent \
                     nothing to the service provider. Why is in the log, \
                     under the code the failure was recorded with.",
                    failure.what
                ),
                background: "signingFailed",
                page_key: "signingFailed",
                case_only: true,
                ..said
            },
        )
    }

    /// `refusedRepeat()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn refused_repeat(&self, visit: &Visit) -> Option<Response> {
        let name = visit.repeated()?;
        Some(self.error(
            visit,
            &Said {
                status: 400,
                code: Some(codes::STS_CORE_0173),
                title: "A parameter was given more than once",
                detail: format!(
                    "The request gives \"{name}\" more than once, in the \
                     query string, in the body, or in both. A SAML binding \
                     defines one value of each parameter."
                ),
                ..Said::default()
            },
        ))
    }

    /// The page an endpoint answers a person with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn page(
        &self,
        title: &str,
        inner: &str,
        html_attributes: &str,
    ) -> Response {
        answer(
            200,
            "text/html",
            &[("cache-control", "no-store")],
            sts_saml::binding::page(title, inner, html_attributes),
            true,
        )
    }

    /// `serveMetadata()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn metadata(self: &Arc<Self>, visit: &Visit, segment: &str) -> Response {
        let scoped = self.scoped(segment);
        let place = format!("{METADATA_PATH}/{{sp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        if !scoped.entity_id.is_empty() {
            self.record(json!({
                "identifier": scoped.entity_id,
                "kind": "saml2-service-provider",
                "protocol": PROTOCOL,
                "counts": false,
                "note": if scoped.known {
                    "its identity provider metadata was fetched"
                } else {
                    "first seen when its identity provider metadata was \
                     asked for"
                },
                "fields": { "samlEntityId": scoped.entity_id },
            }));
        }
        self.document("saml2", visit, &scoped.entity_id)
    }

    /// `metadataForAsync(base, sp)`, answered: the one signed document both
    /// versions of SAML publish, scoped to a partner or not.
    #[tracing::instrument(level = "debug", skip(self, visit))]
    pub(crate) fn document(
        &self,
        surface: &'static str,
        visit: &Visit,
        sp: &str,
    ) -> Response {
        let (mut declared, mut slug) = (String::new(), String::new());
        if !sp.is_empty() {
            declared = first(&self.fields_of(sp), "samlSpAuthnRequestsSigned");
            slug = parties::slug_of(sp);
        }
        let view = View::Saml { slug, declared };
        self.described(surface, visit, view, "application/samlmetadata+xml")
    }

    /// `WsFederation.sendMetadata()`'s document: the same one, with the
    /// WS-Federation role in it (#524).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn federation_document(&self, visit: &Visit) -> Response {
        self.described("wsfed", visit, View::Federation, "application/xml")
    }

    fn described(
        &self,
        surface: &'static str,
        visit: &Visit,
        view: View,
        content_type: &str,
    ) -> Response {
        let (stack, base) = (self.stack.clone(), visit.base.clone());
        let issuer = self.entity_id(visit);
        let made = self.sign(
            codes::STS_SAML_0014,
            "SAML identity provider metadata",
            move || stack.metadata_for(surface, &base, &issuer, &view),
        );
        match made {
            Ok(document) => answer(
                200,
                content_type,
                &[("cache-control", "no-store")],
                document,
                true,
            ),
            Err(failure) => crate::saml::metadata_signing_failed(failure.code),
        }
    }
}

// A route's work: on a blocking thread, with its cookies on the answer.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn at<T: Served>(
    me: &Arc<T>,
    arrival: bool,
    work: Handler<T>,
) -> impl Fn(
    HttpRequest,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Response> + Send>,
> + Clone
       + Send
       + Sync
       + 'static {
    let me = me.clone();
    move |request: HttpRequest| {
        let me = me.clone();
        Box::pin(async move {
            me.saml().deps().oauth.reload_directory();
            me.saml().deps().oauth.ensure_keys().await;
            // Every document here carries the certificate of its signer.
            me.saml().stack.certified().await;
            let visit = me.saml().browser.visit(&request).await;
            let segment = last_segment(&visit.path);
            let client = request
                .extensions()
                .get::<sts_tls::ConnectionFacts>()
                .cloned();
            let address = visit.request.address.clone();
            let shared = me.saml().shared.clone();
            let mut visit = visit;
            visit.client = me.saml().deps().trust.client_of(client).await;
            let done = shared.waiting(address, move || {
                if arrival {
                    me.saml().browser.arrive(&visit);
                }
                let answered = work(&me, &visit, &segment);
                visit.finish(answered)
            });
            match done.await {
                Ok(answered) => answered,
                Err(e) => {
                    tracing::error!(
                        "{}saml2: a request was not answered: {e}",
                        sts_core::log::tag(codes::STS_CORE_0001)
                    );
                    sts_http::mark(
                        answer(
                            500,
                            "text/plain",
                            &[("cache-control", "no-store")],
                            "The request could not be answered.\n",
                            true,
                        ),
                        codes::STS_CORE_0001,
                    )
                }
            }
        })
    }
}

// What follows `/saml2/<endpoint>/`, decoded; '' for the unscoped endpoint.
fn last_segment(path: &str) -> String {
    let raw = path.split('/').nth(3).unwrap_or("");
    sts_http::cors::percent_decode_strict(raw)
        .unwrap_or_else(|| raw.to_string())
}

struct SamlFamily(Arc<Saml>);

impl Family for SamlFamily {
    fn name(&self) -> &'static str {
        "saml2"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.0.administer(asked)
    }

    fn jobs(self: Arc<Self>) -> Vec<sts_cluster::schedule::JobSpec> {
        vec![self.0.metadata.job()]
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let me = &self.0;
        let none = crate::oauth::unrouted;
        let both = |path: &str| [path.to_string(), format!("{path}/{{sp}}")];
        let http = &me.deps().http;
        let mut router = me.browser.router().merge(me.describe_routes()).route(
            sts_saml::binding::AUTOPOST_PATH,
            get(|| async {
                crate::saml::script(sts_saml::binding::AUTOPOST_SCRIPT)
            })
            .fallback(none),
        );
        for path in both(METADATA_PATH) {
            router = router.route(
                &path,
                get(at(me, false, Saml::metadata)).fallback(none),
            );
        }
        for path in both(SSO_PATH) {
            http.declare_repeat_door(axum::http::Method::GET, &path);
            http.declare_repeat_door(axum::http::Method::POST, &path);
            router = router.route(
                &path,
                get(at(me, true, Saml::single_sign_on))
                    .post(at(me, true, Saml::single_sign_on))
                    .fallback(none),
            );
        }
        for path in both(UNSOLICITED_PATH) {
            http.declare_repeat_door(axum::http::Method::GET, &path);
            router = router.route(
                &path,
                get(at(me, false, Saml::unsolicited)).fallback(none),
            );
        }
        for path in both(SLO_PATH) {
            http.declare_repeat_door(axum::http::Method::GET, &path);
            http.declare_repeat_door(axum::http::Method::POST, &path);
            router = router.route(
                &path,
                get(at(me, false, Saml::single_logout))
                    .post(at(me, false, Saml::single_logout))
                    .fallback(none),
            );
        }
        for path in both(AA_PATH) {
            router = router.route(
                &path,
                post(at(me, false, Saml::attribute_query)).fallback(none),
            );
        }
        router
            .route(
                ARS_PATH,
                get(at(me, false, Saml::describe_ars))
                    .post(at(me, false, Saml::resolve_artifact))
                    .fallback(none),
            )
            .route(
                &format!("{ARS_PATH}/{{sp}}"),
                post(at(me, false, Saml::resolve_artifact)).fallback(none),
            )
    }
}
