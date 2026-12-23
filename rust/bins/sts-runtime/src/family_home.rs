// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FRONT DOOR BESIDE ITS SHELL (`home/home.ts`): `/home-api`, the view
//! its page is drawn from, the project's logo, and `GET /realms`, the trust
//! realm directory. `/`, `/home.js` and `/home.css` are the static surfaces'
//! (`sts_http::surfaces`).
//!
//! Every link is a path: this runtime has no custom listener an application
//! could be on.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::Request as HttpRequest;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_http::footer;

use crate::family::{Family, Shared};
use crate::family_page::{put, Arrived};
use crate::oauth::unrouted;

const INDEX_PATH: &str = "/home-api";
const FRONT_PATH: &str = "/home-api/front";
const LOGO_PATH: &str = "/logo.png";
const REPOSITORY: &str = "https://github.com/rcbj/iya-sts";
/// `HomeProperties.LOGO_WIDTH` and `LOGO_HEIGHT`: the file's own size.
const LOGO_SIZE: (u32, u32) = (906, 269);

/// The front door.
pub struct Home {
    shared: Arc<Shared>,
    /// `None` where the file could not be read.
    logo: Option<Bytes>,
}

fn sent(body: &Json) -> Response {
    let text = serde_json::to_string_pretty(body).unwrap_or_default();
    let mut answer = Response::new(axum::body::Body::from(text));
    let headers = answer.headers_mut();
    put(
        headers,
        "Content-Type",
        "application/json; charset=utf-8",
        true,
    );
    put(headers, "Cache-Control", "no-store", true);
    answer
}

impl Home {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let file =
            sts_http::files::WebRoot::from_env().join("home/assets/logo.png");
        let logo = match std::fs::read(&file) {
            Ok(bytes) => Some(Bytes::from(bytes)),
            Err(e) => {
                tracing::error!(
                    "{}home: the logo could not be read from {}: {e}. The \
                     front page is served without it and {LOGO_PATH} will \
                     answer 404.",
                    tag(codes::STS_CORE_0037),
                    file.display()
                );
                None
            }
        };
        Arc::new(Home { shared, logo })
    }

    // `apiIndex()`.
    fn index() -> Json {
        json!({
            "api": "IYA STS front door",
            "operations": [
                {
                    "method": "GET", "path": INDEX_PATH,
                    "operationId": "getIndex", "access": "public",
                    "mirrors": null,
                    "summary": "Lists every operation of this API",
                },
                {
                    "method": "GET", "path": FRONT_PATH,
                    "operationId": "getFront", "access": "public",
                    "mirrors": "GET /",
                    "summary": "The front page's view: the name, the \
                                version, the mode's two facts, the image \
                                and the six links",
                },
            ],
        })
    }

    // `frontView()`: facts and no words, which the browser draws.
    fn front(&self) -> Json {
        let deps = &self.shared.deps;
        let surfaces = &deps.surfaces.shells().surfaces;
        let version = &surfaces.version;
        let (number, build) = if deps.mode.publishes_build_detail() {
            (version.version.clone(), footer::build_info(version))
        } else {
            Default::default()
        };
        let drawn =
            self.logo.is_some() && surfaces.branding.theme().logo.is_none();
        let logo = drawn.then(|| {
            json!({
                "src": LOGO_PATH, "width": LOGO_SIZE.0, "height": LOGO_SIZE.1,
            })
        });
        let project = |id: &str, href: &str| json!({ "id": id, "href": href, "external": true });
        let own = |id: &str, href: &str| json!({ "id": id, "external": false, "href": href });
        json!({
            "ok": true,
            "view": {
                "name": "IYA STS", "version": number, "build": build,
                "mode": {
                    "verifiesCredentials": deps.mode.verifies_credentials(),
                    "gatesConsole": deps.mode.gates_console(),
                },
                "logo": logo,
                "links": [
                    project("repo", REPOSITORY),
                    project("issues", &format!("{REPOSITORY}/issues")),
                    project("docs", sts_http::surfaces::DOCS_URL),
                    own("console", "/admin"),
                    own("portal", "/portal"),
                    own("report", "/report"),
                ],
            },
        })
    }

    // `GET /logo.png`.
    fn logo(&self) -> Response {
        let Some(bytes) = &self.logo else {
            let mut none = sts_http::typed_text(
                "text/plain; charset=utf-8",
                "The logo could not be read from disk at startup. The \
                 service log says why; nothing else about this service is \
                 affected.\n",
            );
            *none.status_mut() = StatusCode::NOT_FOUND;
            return sts_http::mark(none, codes::STS_CORE_0038);
        };
        let mut answer = Response::new(axum::body::Body::from(bytes.clone()));
        let headers = answer.headers_mut();
        let image = HeaderValue::from_static("image/png");
        headers.insert(header::CONTENT_TYPE, image);
        put(headers, "Cache-Control", "public, max-age=3600", true);
        answer
    }

    // `GET /realms`, which is asked for by a client that has yet to find a
    // realm: it says what a realm is and where, and never what is set in it.
    fn realms(&self, base: &str, prefix: &str) -> Json {
        let deps = &self.shared.deps;
        let registry = &deps.registry;
        let root = base.strip_suffix(prefix).unwrap_or(base);
        let realms: Vec<Json> = registry
            .list()
            .iter()
            .map(|one| {
                let under = registry.prefix_of(one);
                json!({
                    "id": one.id, "name": one.name,
                    "description": one.description, "builtin": one.builtin,
                    "pathPrefix": under,
                    "baseUrl": format!("{root}{under}"),
                    "estLabelUrl": registry
                        .est_label_path(one)
                        .map(|path| format!("{root}{path}")),
                })
            })
            .collect();
        json!({
            "pathSegment": registry.path_segment(),
            "enabled": deps.settings.value_of("realms.enabled").as_bool(),
            "active": registry.active(),
            "current": realm::current_id(),
            "realms": realms,
            "support": sts_mgmt_api::tables::tables().realm_support,
        })
    }

    // What names the product is not there in a realm that leaves it out.
    fn hidden(&self) -> bool {
        self.shared
            .deps
            .surfaces
            .shells()
            .surfaces
            .rules
            .hides_product()
    }
}

impl Family for Home {
    fn name(&self) -> &'static str {
        "home"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        type Answers = fn(&Home) -> Response;
        let pages: [(&str, Answers); 3] = [
            (INDEX_PATH, |_| sent(&Home::index())),
            (FRONT_PATH, |home| sent(&home.front())),
            (LOGO_PATH, Home::logo),
        ];
        let mut all = axum::Router::new();
        for (path, answer) in pages {
            let home = self.clone();
            let page = get(move |request: HttpRequest| async move {
                if home.hidden() {
                    return unrouted(request).await;
                }
                answer(&home)
            });
            all = all
                .route(path, page.clone().fallback(unrouted))
                .route(&format!("{path}/"), page.fallback(unrouted));
        }
        let directory = get(move |request: HttpRequest| async move {
            let at = Arrived::of(&self.shared.deps, &request);
            sent(&self.realms(&at.base, &at.prefix))
        });
        all.route("/realms", directory.clone().fallback(unrouted))
            .route("/realms/", directory.fallback(unrouted))
    }
}

#[cfg(test)]
#[path = "family_home_tests.rs"]
mod tests;
