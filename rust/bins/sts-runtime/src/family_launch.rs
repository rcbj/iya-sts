// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /launch/{app}` (`launch/launch.ts`, `common/launch_links.ts`): one
//! link per application that starts a sign-in at this identity provider,
//! for an application that opted in.
//!
//! OPENID CONNECT IS STARTED AT THE CLIENT (Core section 4): the person is
//! signed in, the launch is noted on their session, and the browser is sent
//! to the client's `initiate_login_uri`. No token leaves here.
//!
//! NOT CONNECTED: SAML 2.0, SAML 1.1 and WS-Federation, whose own endpoints
//! for this are not in the runtime. Everything `/launch` checks is checked,
//! and then the person is told to start at the application.

use std::sync::Arc;

use axum::extract::{Path, Request as HttpRequest};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_http::error_page::{self, DiagnosticRow, ErrorPageSpec};
use sts_oauth::signin::Begin;
use sts_registers::applications::checks::uris;
use sts_registers::applications::record::{values_of, Fields};
use sts_registers::applications::write::observed_return_addresses;

use crate::family::{Family, Shared};
use crate::family_page::{put, Arrived};
use crate::oauth::unrouted;

const PATH: &str = "/launch/{app}";
const REDIRECT_URI: &str = "oauthRedirectUri";

/// One protocol a launch can start (`LaunchLinks.PROTOCOLS`).
struct Protocol {
    id: &'static str,
    label: &'static str,
    /// What switches it on: the setting, and the entry's own attribute.
    setting: &'static str,
    attribute: &'static str,
    /// The address it cannot be started without.
    needs: &'static str,
}

const PROTOCOLS: [Protocol; 4] = [
    Protocol {
        id: "saml2",
        label: "SAML 2.0",
        setting: "saml2.idpInitiatedSso",
        attribute: "saml2IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "saml11",
        label: "SAML 1.1",
        setting: "saml11.idpInitiatedSso",
        attribute: "saml11IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "wsfed",
        label: "WS-Federation",
        setting: "wsfed.idpInitiatedSso",
        attribute: "wsfedIdpInitiatedSso",
        needs: "wsfedReplyUrl",
    },
    Protocol {
        id: "oidc",
        label: "OpenID Connect",
        setting: "oauth2.thirdPartyInitiatedLogin",
        attribute: "oauthThirdPartyInitiatedLogin",
        needs: "oauthInitiateLoginUri",
    },
];

/// Why a launch starts nothing: the page's answer.
struct Refused {
    code: ErrorCode,
    status: u16,
    title: &'static str,
    detail: String,
    protocol: String,
}

impl Refused {
    fn new(
        code: ErrorCode,
        status: u16,
        title: &'static str,
        detail: String,
    ) -> Refused {
        Refused {
            code,
            status,
            title,
            detail,
            protocol: String::new(),
        }
    }

    fn of(self, protocol: &str) -> Refused {
        Refused {
            protocol: protocol.to_string(),
            ..self
        }
    }
}

/// What the link asked.
struct Asked {
    protocol: String,
    target: String,
    /// The portal's "sign in again" (#1072).
    fresh: bool,
}

impl Asked {
    fn of(query: &str) -> Asked {
        let query = sts_mgmt_api::request::parse_query(query);
        let one = |name: &str| match query.get(name) {
            None | Some(Json::Null) => String::new(),
            Some(value) => sts_registers::js::string(value),
        };
        Asked {
            protocol: one("protocol"),
            target: one("target"),
            fresh: one("reauthenticate") == "1",
        }
    }
}

/// An application as the register gives it.
struct Application {
    identifier: String,
    view: Json,
    fields: Fields,
}

fn first(fields: &Fields, name: &str) -> String {
    let held = values_of(fields.get(name));
    held.first().map_or("", String::as_str).trim().to_string()
}

impl Application {
    // `initiateLoginUriOf()`, held to its rule again: a write over LDAP is
    // not checked.
    fn initiate_login_uri(&self) -> String {
        let uri = first(&self.fields, "oauthInitiateLoginUri");
        match uris::initiate_login_uri_problem(&uri) {
            Some(_) => String::new(),
            None => uri,
        }
    }

    // `homePageOf()`.
    fn home_page(&self) -> String {
        let uri = first(&self.fields, "appHomePageUrl");
        match uris::home_page_problem(&uri) {
            Some(_) => String::new(),
            None => uri,
        }
    }

    // `protocolsOf()`: a plain OAuth client is one once it has an address
    // a sign-in can be started at.
    fn protocols(&self) -> Vec<&'static Protocol> {
        let declared = |family: &str| {
            ["allowedProtocols", "recordedProtocols"].iter().any(|set| {
                values_of(self.view.get(*set))
                    .iter()
                    .any(|one| one == family)
            })
        };
        PROTOCOLS
            .iter()
            .filter(|row| {
                declared(row.id)
                    || row.id == "oidc"
                        && declared("oauth2")
                        && !self.initiate_login_uri().is_empty()
            })
            .collect()
    }

    fn without_observed(
        &self,
        attribute: &str,
        held: Vec<String>,
    ) -> Vec<String> {
        let observed = observed_return_addresses(&self.fields);
        let seen = |value: &String| {
            observed
                .iter()
                .any(|o| o.attribute == attribute && o.value == *value)
        };
        held.into_iter().filter(|value| !seen(value)).collect()
    }

    // `registeredTarget()`: the registered https address a target names, in
    // the entry's own spelling. One that was only ever observed is not
    // registered, in any mode.
    fn registered_target(&self, target: &str) -> Option<String> {
        let parsed = |text: &str| url::Url::parse(text).ok();
        let asked = parsed(target)?;
        let redirects = values_of(self.fields.get(REDIRECT_URI))
            .iter()
            .map(|one| one.trim().to_string())
            .collect();
        self.without_observed(REDIRECT_URI, redirects)
            .into_iter()
            .chain([self.initiate_login_uri(), self.home_page()])
            .filter(|one| is_https(one))
            .find(|one| parsed(one).as_ref() == Some(&asked))
    }
}

fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

// `thirdPartyLoginUrl()`: each member replaces one the client's own address
// carried.
fn third_party_login_url(
    initiate: &str,
    members: &[(&str, &str)],
) -> Option<String> {
    let mut url = url::Url::parse(initiate).ok()?;
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    for (name, value) in members.iter().filter(|(_, v)| !v.is_empty()) {
        match pairs.iter().position(|(n, _)| n == name) {
            Some(at) => {
                pairs[at].1 = value.to_string();
                let mut seen = 0;
                pairs.retain(|(n, _)| {
                    seen += usize::from(n == name);
                    n != name || seen == 1
                });
            }
            None => pairs.push((name.to_string(), value.to_string())),
        }
    }
    url.query_pairs_mut().clear().extend_pairs(pairs);
    Some(url.to_string())
}

// `noteLaunch()`. A launch in the second one was taken in is a new one, so
// it is noted just after it.
fn note_launch(
    session: &mut serde_json::Map<String, Json>,
    client: &str,
    now: i64,
) {
    let taken = session
        .get("launchesTaken")
        .and_then(|all| all[client].as_i64())
        .unwrap_or(0);
    let again = taken != 0 && (taken - 2..=taken).contains(&now);
    let at = if again { taken + 1 } else { now };
    let mut launches = session
        .get("launches")
        .and_then(Json::as_object)
        .cloned()
        .unwrap_or_default();
    launches.insert(client.to_string(), json!(at));
    session.insert("launches".into(), Json::Object(launches));
}

fn go(to: &str) -> Response {
    let mut sent = sts_http::redirect_with(StatusCode::SEE_OTHER, to);
    put(sent.headers_mut(), "Cache-Control", "no-store", true);
    sent
}

fn application_of(view: Json) -> Application {
    Application {
        identifier: sts_registers::js::or_empty(view.get("identifier")),
        fields: view["fields"].as_object().cloned().unwrap_or_default(),
        view,
    }
}

/// `homePageOf(entry)`: where it is one a browser may be sent to.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn home_page(app: &Json) -> String {
    application_of(app.clone()).home_page()
}

/// The protocols an application may be started in, with each one's name:
/// switched on, lacking nothing, and of a family `allowed` names.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn offered(
    shared: &Arc<Shared>,
    app: &Json,
    allowed: &[&str],
) -> Vec<(&'static str, &'static str)> {
    let door = Launch {
        shared: shared.clone(),
    };
    let app = application_of(app.clone());
    app.protocols()
        .into_iter()
        .filter(|row| {
            allowed.contains(&row.id)
                || row.id == "oidc" && allowed.contains(&"oauth2")
        })
        .filter(|row| door.enabled(&app, row))
        .filter(|row| !door.is_missing_address(&app, row))
        .map(|row| (row.id, row.label))
        .collect()
}

/// `launchUrl(base, identifier, protocol)`.
#[tracing::instrument(level = "debug")]
pub(crate) fn link(base: &str, identifier: &str, protocol: &str) -> String {
    let part = sts_mgmt_api::request::encode_component;
    format!(
        "{base}/launch/{}?protocol={}",
        part(identifier),
        part(protocol)
    )
}

/// The door.
pub struct Launch {
    shared: Arc<Shared>,
}

impl Launch {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(Launch { shared })
    }

    fn application(&self, identifier: &str) -> Option<Application> {
        let apps = &self.shared.registers.apps;
        let view = apps.get(identifier).filter(|_| !identifier.is_empty())?;
        Some(application_of(view))
    }

    // `enabled()`: the entry's attribute, else the realm's setting.
    fn enabled(&self, app: &Application, row: &Protocol) -> bool {
        let apps = &self.shared.registers.apps;
        apps.setting_for(&app.identifier, row.setting) == true
    }

    // `missingOf()`. Metadata may name the address, for SAML.
    fn is_missing_address(&self, app: &Application, row: &Protocol) -> bool {
        if row.id == "oidc" {
            return app.initiate_login_uri().is_empty();
        }
        let apps = &self.shared.registers.apps;
        let known = apps.return_addresses_of(&app.fields, row.needs);
        let known = values_of(known.get("registered"));
        if row.id == "wsfed" {
            return app.without_observed(row.needs, known).is_empty();
        }
        let metadata = ["samlSpMetadata", "samlSpMetadataUrl"]
            .iter()
            .any(|name| !values_of(app.fields.get(*name)).is_empty());
        known.is_empty() && !metadata
    }

    // `chooseProtocol()`: the link's own, or the one switched on, or the
    // entry's `appLaunchProtocol` among several.
    fn choose(
        &self,
        app: &Application,
        asked: &str,
    ) -> Result<&'static Protocol, Refused> {
        let possible = app.protocols();
        if !asked.is_empty() {
            let Some(row) = PROTOCOLS.iter().find(|row| row.id == asked) else {
                return Err(Refused::new(
                    codes::STS_LAUNCH_0002,
                    400,
                    "Not a protocol a sign-in can be started in",
                    format!(
                        "protocol=\"{asked}\": a launch starts saml2, \
                         saml11, wsfed or oidc."
                    ),
                )
                .of(asked));
            };
            if !possible.iter().any(|one| one.id == row.id) {
                return Err(Refused::new(
                    codes::STS_LAUNCH_0003,
                    404,
                    "This application does not sign in that way",
                    format!(
                        "The application is not declared for {}.",
                        row.label
                    ),
                )
                .of(asked));
            }
            return Ok(row);
        }
        let on: Vec<_> = possible
            .into_iter()
            .filter(|row| self.enabled(app, row))
            .collect();
        let named = first(&app.fields, "appLaunchProtocol");
        match on.as_slice() {
            [] => Err(Refused::new(
                codes::STS_LAUNCH_0005,
                403,
                "This application cannot be started from here",
                "Identity-provider-initiated sign-in is off for this \
                 application. Start the sign-in at the application."
                    .to_string(),
            )),
            [one] => Ok(*one),
            several => several
                .iter()
                .find(|row| row.id == named)
                .copied()
                .ok_or_else(|| {
                    let ids: Vec<_> = several.iter().map(|r| r.id).collect();
                    Refused::new(
                        codes::STS_LAUNCH_0004,
                        409,
                        "Which protocol?",
                        format!(
                            "Identity-provider-initiated sign-in is on for \
                             this application in {}. Name one with \
                             ?protocol=, or set appLaunchProtocol on the \
                             application.",
                            ids.join(", ")
                        ),
                    )
                }),
        }
    }

    // `launch()`.
    fn launch(
        &self,
        arrived: &Arrived,
        identifier: &str,
        asked: &Asked,
    ) -> Result<Response, Refused> {
        let Some(app) = self.application(identifier) else {
            return Err(Refused::new(
                codes::STS_LAUNCH_0001,
                404,
                "No such application",
                format!(
                    "There is no application \"{identifier}\" in this realm."
                ),
            ));
        };
        let row = self.choose(&app, &asked.protocol)?;
        if !self.enabled(&app, row) {
            return Err(Refused::new(
                codes::STS_LAUNCH_0005,
                403,
                "This application cannot be started from here",
                format!(
                    "Identity-provider-initiated sign-in is off for this \
                     application in {} ({}, else {}). Start the sign-in at \
                     the application.",
                    row.label, row.attribute, row.setting
                ),
            )
            .of(row.id));
        }
        if self.is_missing_address(&app, row) {
            return Err(Refused::new(
                codes::STS_LAUNCH_0006,
                409,
                "There is nowhere to send you",
                format!(
                    "The application has no registered {}, so a {} sign-in \
                     started here has nowhere to go.",
                    row.needs, row.label
                ),
            )
            .of(row.id));
        }
        if row.id != "oidc" {
            tracing::warn!(
                "launch: \"{}\" was not started in {}: this runtime does \
                 not answer the endpoint it starts at.",
                app.identifier,
                row.label
            );
            return Err(Refused::new(
                codes::STS_LAUNCH_0005,
                403,
                "This application cannot be started from here",
                format!(
                    "A {} sign-in is not started here yet. Start the \
                     sign-in at the application.",
                    row.label
                ),
            )
            .of(row.id));
        }
        // An address nobody registered is refused and not dropped, so
        // whoever built the link learns it was not used.
        let landing = if asked.target.is_empty() {
            app.home_page()
        } else {
            let found = app.registered_target(&asked.target);
            found.ok_or_else(|| {
                tracing::info!(
                    "launch: refused \"{}\" in OpenID Connect — the target \
                     is not a registered address.",
                    app.identifier
                );
                Refused::new(
                    codes::STS_LAUNCH_0007,
                    400,
                    "That address is not registered",
                    "A launch of this application may send you on only to \
                     an https address registered on it (oauthRedirectUri, \
                     oauthInitiateLoginUri or appHomePageUrl), and the link \
                     named another. Remove target from the link, or \
                     register the address."
                        .to_string(),
                )
                .of("oidc")
            })?
        };
        self.launch_oidc(arrived, &app, &landing, asked.fresh)
    }

    // `launchOidc()`.
    fn launch_oidc(
        &self,
        arrived: &Arrived,
        app: &Application,
        landing: &str,
        fresh: bool,
    ) -> Result<Response, Refused> {
        let deps = &self.shared.deps;
        let client = &app.identifier;
        let request = arrived.session_request();
        let nowhere = |detail: &str| {
            Refused::new(
                codes::STS_LAUNCH_0006,
                409,
                "There is nowhere to send you",
                detail.to_string(),
            )
            .of("oidc")
        };
        let Some(session) = deps.sessions.session_of(&request, false) else {
            return self.sign_in(arrived, app, &request).map_err(|why| {
                tracing::error!("launch: no sign-in was started: {why}");
                nowhere("The sign-in screen could not be reached.")
            });
        };
        let username = session["user"]["username"].as_str().unwrap_or("");
        let realm = realm::current();
        let issuer = sts_oauth::jwt_access_token::JwtAccessTokens::new(
            deps.settings.clone(),
        )
        .issuer_for(&arrived.base);
        let landing = Some(landing).filter(|to| is_https(to)).unwrap_or("");
        let to = third_party_login_url(
            &app.initiate_login_uri(),
            &[
                ("iss", &issuer),
                ("login_hint", username),
                ("tenant", &realm.id),
                ("domain_hint", &deps.registry.domain_of(&realm)),
                ("target_link_uri", landing),
                ("prompt", if fresh { "login" } else { "" }),
            ],
        )
        .filter(|_| !issuer.is_empty())
        .ok_or_else(|| {
            nowhere("The client has no usable initiate_login_uri.")
        })?;
        let now = chrono::Utc::now().timestamp();
        let sid = session["id"].as_str().unwrap_or("");
        let noted = deps.sessions.note_session_changed(sid, |row| {
            note_launch(row, client, now);
        });
        if !noted {
            tracing::info!(
                "launch: the session \"{client}\" was launched on ended \
                 meanwhile."
            );
        }
        tracing::info!(
            "launch: \"{client}\" in OpenID Connect for \"{username}\"; the \
             authorization request is answered for {} s.",
            deps.settings.value_of("oauth2.launchWindowS").as_int()
        );
        Ok(arrived.leaving(deps, &to).unwrap_or_else(|| go(&to)))
    }

    // Through the sign-in every protocol uses, and back here. The sign-in is
    // the fresh one, so the way back does not ask for another.
    fn sign_in(
        &self,
        arrived: &Arrived,
        app: &Application,
        request: &sts_authn::ports::Request,
    ) -> Result<Response, String> {
        let deps = &self.shared.deps;
        let kept = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(
                url::form_urlencoded::parse(arrived.query.as_bytes())
                    .filter(|(name, _)| name != "reauthenticate"),
            )
            .finish();
        let return_to = if kept.is_empty() {
            arrived.path.clone()
        } else {
            format!("{}?{kept}", arrived.path)
        };
        let name = app.view["name"].as_str().filter(|name| !name.is_empty());
        let begin = Begin {
            return_to,
            application: app.identifier.clone(),
            protocol: "OpenID Connect".to_string(),
            details: json!([{
                "label": "Application",
                "value": name.unwrap_or(&app.identifier),
                "note": "started here — OpenID Connect Core section 4; the \
                         application continues the sign-in.",
            }]),
            ..Begin::default()
        };
        let hand_off = &deps.oauth.authorize.hand_off;
        let to = hand_off.begin_authentication(&begin, request)?;
        let call = sts_authn_api::flow::Call {
            request: request.clone(),
            base: arrived.base.clone(),
            prefix: arrived.prefix.clone(),
        };
        Ok(go(&deps.signin.location_of(&call, &to)))
    }

    // `refuse()`: the person followed a link and nobody is waiting for an
    // answer, so the page is the whole of it.
    fn refuse(
        &self,
        arrived: &Arrived,
        identifier: &str,
        asked: &Asked,
        why: &Refused,
    ) -> Response {
        let deps = &self.shared.deps;
        let session = deps
            .sessions
            .session_of(&arrived.session_request(), false)
            .unwrap_or_default();
        let username = session["user"]["username"].as_str().unwrap_or("");
        let t = arrived.translator(deps, "", identifier, username);
        let words = |key: &str| error_page::text(&t, key, &[]);
        let diagnostics = [
            ("launchErrors.application", identifier),
            ("launchErrors.protocol", &asked.protocol),
            ("launchErrors.target", &asked.target),
            ("errorPages.signedInAs", username),
            ("errorPages.summary", why.title),
            ("errorPages.detail", &why.detail),
        ]
        .into_iter()
        .map(|(label, value)| DiagnosticRow {
            label: words(label),
            value: value.to_string(),
        })
        .collect();
        let sentence = format!("launchErrors.refusal.{}", why.code.as_str());
        let page = arrived.error(
            deps,
            &t,
            ErrorPageSpec {
                status: why.status,
                title: words("launchErrors.title"),
                message: error_page::sentence(
                    &t,
                    &[sentence, "launchErrors.refusal.general".to_string()],
                    &[("app", identifier), ("protocol", &why.protocol)],
                ),
                background: error_page::html(
                    &t,
                    "launchErrors.background",
                    &[],
                ),
                diagnostics,
                ..ErrorPageSpec::default()
            },
        );
        sts_http::mark(page, why.code)
    }

    async fn answer(
        self: Arc<Self>,
        identifier: String,
        request: HttpRequest,
    ) -> Response {
        let arrived = Arrived::of(&self.shared.deps, &request);
        let address = arrived.address.clone();
        let door = self.clone();
        let done = self.shared.waiting(address, move || {
            let asked = Asked::of(&arrived.query);
            door.launch(&arrived, &identifier, &asked)
                .unwrap_or_else(|why| {
                    door.refuse(&arrived, &identifier, &asked, &why)
                })
        });
        done.await.unwrap_or_else(|why| {
            tracing::error!(
                "{}launch: the request was not answered: {why}",
                tag(codes::STS_CORE_0143)
            );
            let failed = sts_http::express::error_page(500);
            sts_http::mark(failed, codes::STS_CORE_0143)
        })
    }
}

impl Family for Launch {
    fn name(&self) -> &'static str {
        "launch"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let page = get(move |Path(app): Path<String>, request| {
            self.clone().answer(app, request)
        })
        .fallback(unrouted);
        axum::Router::new()
            .route(PATH, page.clone())
            .route(&format!("{PATH}/"), page)
    }
}

#[cfg(test)]
#[path = "family_launch_tests.rs"]
mod tests;
