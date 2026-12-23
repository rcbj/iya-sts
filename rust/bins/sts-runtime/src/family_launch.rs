// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/launch/{app}` (`launch/launch.ts`, #426): the one link that starts a
//! sign-in at this identity provider, whichever protocol the application
//! speaks. SAML and WS-Federation go on to their own endpoint, which signs
//! the person in; OpenID Connect has no unsolicited answer, so the person
//! is signed in here, the launch is written on the session, and the browser
//! goes to the client's `initiate_login_uri` (Core section 4).
//!
//! IT IS OFF UNTIL AN APPLICATION OPTS IN, and a refusal is a page: there
//! is no relying party yet that a protocol's error could go to.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_oauth::signin::Begin;
use sts_registers::applications::record::values_of;

use crate::browser_sso::{Refused, Visit};
use crate::family::Family;
use crate::family_saml::{at, Saml, Served};
use crate::launch_links::{self as links, Protocol, PROTOCOLS};

const LAUNCH_PATH: &str = "/launch/{app}";

pub(crate) struct Launch {
    saml: Arc<Saml>,
}

impl Served for Launch {
    fn saml(&self) -> &Saml {
        &self.saml
    }
}

struct LaunchFamily(Arc<Launch>);

impl Family for LaunchFamily {
    fn name(&self) -> &'static str {
        "launch"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let launch = at(&self.0, false, |me, visit, _| {
            let raw = visit.path.strip_prefix("/launch/").unwrap_or("");
            let app = sts_http::cors::percent_decode_strict(raw)
                .unwrap_or_else(|| raw.to_string());
            me.launch(visit, &app)
        });
        axum::Router::new()
            .route(LAUNCH_PATH, get(launch).fallback(crate::oauth::unrouted))
    }
}

/// Why there is no launch.
struct No<'a> {
    code: ErrorCode,
    status: u16,
    title: &'a str,
    detail: String,
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap_or("")
}

fn param(query: &str, name: &str) -> String {
    sts_oauth::js::form_decode(query)
        .into_iter()
        .find(|(held, _)| held == name)
        .map(|(_, value)| value)
        .unwrap_or_default()
}

fn off(detail: String) -> No<'static> {
    No {
        code: codes::STS_LAUNCH_0005,
        status: 403,
        title: "This application cannot be started from here",
        detail,
    }
}

/// `LaunchLinks.noteLaunch()`. A launch in the second of the last one taken
/// is moved past it: the merge of two copies of a session treats a launch
/// no later than its take as spent.
fn note_launch(session: &mut Map<String, Json>, client: &str, now_s: i64) {
    let taken = session
        .get("launchesTaken")
        .and_then(|t| t[client].as_i64())
        .unwrap_or(0);
    let at = match taken {
        t if t > 0 && now_s <= t && now_s >= t - 2 => t + 1,
        _ => now_s,
    };
    let mut launches = session
        .get("launches")
        .and_then(Json::as_object)
        .cloned()
        .unwrap_or_default();
    launches.insert(client.to_string(), json!(at));
    session.insert("launches".to_string(), Json::Object(launches));
}

impl Launch {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn family(saml: Arc<Saml>) -> Arc<dyn Family> {
        Arc::new(LaunchFamily(Arc::new(Launch { saml })))
    }

    // `refuse()`.
    fn refuse(
        &self,
        visit: &Visit,
        app: &str,
        protocol: &str,
        no: &No<'_>,
    ) -> Response {
        let session = self.saml.browser().session(visit);
        let username = session
            .map(|s| text(&s["user"]["username"]).to_string())
            .unwrap_or_default();
        self.saml.browser().refusal(
            visit,
            &Refused {
                status: no.status,
                code: Some(no.code),
                namespace: "launchErrors",
                title: "",
                page_key: "",
                params: &[("app", app), ("protocol", protocol)],
                background: vec![String::new()],
                diagnostics: vec![
                    ("launchErrors.application", app.to_string()),
                    ("launchErrors.protocol", param(&visit.query, "protocol")),
                    ("launchErrors.target", param(&visit.query, "target")),
                    ("signedInAs", username),
                    ("summary", no.title.to_string()),
                    ("detail", no.detail.clone()),
                ],
            },
        )
    }

    // `chooseProtocol(view, asked)`.
    fn choose(
        &self,
        view: &Json,
        asked: &str,
    ) -> Result<&'static Protocol, No<'static>> {
        let possible = links::protocols_of(view);
        if !asked.is_empty() {
            let Some(row) = PROTOCOLS.iter().find(|p| p.id == asked) else {
                return Err(No {
                    code: codes::STS_LAUNCH_0002,
                    status: 400,
                    title: "Not a protocol a sign-in can be started in",
                    detail: format!(
                        "protocol=\"{asked}\": a launch starts saml2, \
                         saml11, wsfed or oidc."
                    ),
                });
            };
            if !possible.iter().any(|p| p.id == row.id) {
                return Err(No {
                    code: codes::STS_LAUNCH_0003,
                    status: 404,
                    title: "This application does not sign in that way",
                    detail: format!(
                        "The application is not declared for {}.",
                        row.label
                    ),
                });
            }
            return Ok(row);
        }
        let apps = self.saml.apps();
        let on: Vec<_> = possible
            .into_iter()
            .filter(|p| links::enabled(apps, text(&view["identifier"]), p))
            .collect();
        let named = values_of(view["fields"].get("appLaunchProtocol"));
        let named = named.first().map_or("", String::as_str);
        match on.as_slice() {
            [] => Err(off("Identity-provider-initiated sign-in is off for \
                           this application. Start the sign-in at the \
                           application."
                .to_string())),
            [one] => Ok(one),
            several => match several.iter().find(|p| p.id == named) {
                Some(one) => Ok(one),
                None => Err(No {
                    code: codes::STS_LAUNCH_0004,
                    status: 409,
                    title: "Which protocol?",
                    detail: format!(
                        "Identity-provider-initiated sign-in is on for this \
                         application in {}. Name one with ?protocol=, or set \
                         appLaunchProtocol on the application.",
                        several
                            .iter()
                            .map(|p| p.id)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                }),
            },
        }
    }

    // `launch(req, res)`.
    fn launch(&self, visit: &Visit, app: &str) -> Response {
        let asked = param(&visit.query, "protocol");
        let apps = self.saml.apps();
        let view = match app {
            "" => None,
            app => apps.get(app),
        };
        let Some(view) = view else {
            let no = No {
                code: codes::STS_LAUNCH_0001,
                status: 404,
                title: "No such application",
                detail: format!(
                    "There is no application \"{app}\" in this realm."
                ),
            };
            return self.refuse(visit, app, "", &no);
        };
        let row = match self.choose(&view, &asked) {
            Ok(row) => row,
            Err(no) => return self.refuse(visit, app, &asked, &no),
        };
        let identifier = text(&view["identifier"]);
        if !links::enabled(apps, identifier, row) {
            let no = off(format!(
                "Identity-provider-initiated sign-in is off for this \
                 application in {} ({}, else {}). Start the sign-in at the \
                 application.",
                row.label, row.attribute, row.setting
            ));
            return self.refuse(visit, app, row.id, &no);
        }
        let missing = links::missing_of(apps, &view, row);
        if !missing.is_empty() {
            let no = No {
                code: codes::STS_LAUNCH_0006,
                status: 409,
                title: "There is nowhere to send you",
                detail: format!(
                    "The application has no registered {}, so a {} sign-in \
                     started here has nowhere to go.",
                    missing.join(", "),
                    row.label
                ),
            };
            return self.refuse(visit, app, row.id, &no);
        }
        let target = param(&visit.query, "target");
        // "SIGN IN AGAIN" (#1072): each protocol's own fresh sign-in.
        let fresh = param(&visit.query, "reauthenticate") == "1";
        if row.id != "oidc" {
            let there =
                links::endpoint_url(&visit.base, &view, row.id, &target, fresh);
            tracing::info!(
                "launch: \"{identifier}\" in {}, to {there}.",
                row.label
            );
            return see_other(&there);
        }
        // A TARGET IS ONE OF THE CLIENT'S REGISTERED ADDRESSES OR IT IS
        // REFUSED (#714), in every mode and before any sign-in.
        let landing = links::registered_target(&view, &target);
        if !target.is_empty() && landing.is_empty() {
            let no = No {
                code: codes::STS_LAUNCH_0007,
                status: 400,
                title: "That address is not registered",
                detail: "A launch of this application may send you on only to \
                         an https address registered on it (oauthRedirectUri, \
                         oauthInitiateLoginUri or appHomePageUrl), and the \
                         link named another. Remove target from the link, or \
                         register the address."
                    .to_string(),
            };
            return self.refuse(visit, app, row.id, &no);
        }
        self.launch_oidc(visit, &view, &landing, fresh)
    }

    // To the sign-in screen, and back here without `reauthenticate`: the
    // sign-in this starts IS the fresh one.
    fn sign_in_first(&self, visit: &Visit, view: &Json) -> Response {
        let app = text(&view["identifier"]);
        let kept: Vec<(String, String)> =
            sts_oauth::js::form_decode(&visit.query)
                .into_iter()
                .filter(|(name, _)| name != "reauthenticate")
                .collect();
        let mut back = visit.path.clone();
        if !kept.is_empty() {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(kept)
                .finish();
            back = format!("{back}?{query}");
        }
        let name = match text(&view["name"]) {
            "" => app,
            name => name,
        };
        let begin = Begin {
            return_to: back,
            application: app.to_string(),
            protocol: "OpenID Connect".to_string(),
            details: json!([{
                "label": "Application",
                "value": name,
                "note": "started here — OpenID Connect Core section 4; the \
                         application continues the sign-in.",
            }]),
            ..Begin::default()
        };
        match self.saml.browser().begin(&begin, visit) {
            Ok(place) => see_other(&place),
            Err(why) => {
                tracing::error!("launch: no screen could be begun: {why}");
                self.nowhere(visit, app, "The sign-in could not be started.")
            }
        }
    }

    fn nowhere(&self, visit: &Visit, app: &str, detail: &str) -> Response {
        let no = No {
            code: codes::STS_LAUNCH_0006,
            status: 409,
            title: "There is nowhere to send you",
            detail: detail.to_string(),
        };
        self.refuse(visit, app, "oidc", &no)
    }

    // `launchOidc()`.
    fn launch_oidc(
        &self,
        visit: &Visit,
        view: &Json,
        landing: &str,
        fresh: bool,
    ) -> Response {
        let client = text(&view["identifier"]);
        let Some(session) = self.saml.browser().session(visit) else {
            return self.sign_in_first(visit, view);
        };
        let deps = self.saml.deps();
        let id = realm::current_id();
        let domain = deps
            .registry
            .get(&id)
            .map(|realm| deps.registry.domain_of(&realm))
            .unwrap_or_default();
        let username = text(&session["user"]["username"]);
        let home;
        let target = match landing {
            "" => {
                home = links::home_page(view);
                home.as_str()
            }
            landing => landing,
        };
        let url = links::third_party_login_url(
            &links::initiate_login_uri(view),
            &links::ThirdParty {
                issuer: &crate::saml::issuer_of(&deps.settings, &visit.base),
                username,
                tenant: &id,
                domain: &domain,
                target,
                fresh,
            },
        );
        let Some(url) = url else {
            return self.nowhere(
                visit,
                client,
                "The client has no usable initiate_login_uri.",
            );
        };
        let now_s = crate::family_oid4vc::now_ms() / 1000;
        let noted = deps
            .sessions
            .note_session_changed(text(&session["id"]), |row| {
                note_launch(row, client, now_s)
            });
        if !noted {
            // Ended while this was answered, on another node or here: the
            // person signs in, and is not launched on a session that is gone.
            return self.sign_in_first(visit, view);
        }
        tracing::info!(
            "launch: \"{client}\" in OpenID Connect for \"{username}\"; the \
             authorization request is answered for {} s.",
            deps.settings.value_of("oauth2.launchWindowS").as_int()
        );
        let mut out = self.saml.browser().redirect(visit, 303, &url);
        out.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        out
    }
}

fn see_other(place: &str) -> Response {
    let mut out = sts_http::redirect_with(StatusCode::SEE_OTHER, place);
    out.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_launch_in_the_second_of_the_last_take_is_moved_past_it() {
        let held = |taken: i64| {
            json!({ "launchesTaken": { "a": taken } })
                .as_object()
                .cloned()
                .unwrap()
        };
        for (taken, now, kept) in [
            (100, 100, 101),
            (100, 98, 101),
            (100, 97, 97),
            (100, 140, 140),
        ] {
            let mut row = held(taken);
            note_launch(&mut row, "a", now);
            assert_eq!(row["launches"]["a"], json!(kept), "{taken} {now}");
        }
        let mut row = held(100);
        note_launch(&mut row, "b", 100);
        assert_eq!(row["launches"], json!({ "b": 100 }));
    }
}
