// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A BROWSER IS SHOWN (`federation_pages.ts`, and `refusalPage()` of
//! `federation_sp.ts`). A page of this service's own is the static surface's
//! shell, which draws a view in the reader's language. An answer at the
//! assertion consumer service is drawn here: that address is a
//! specification's, and works with no script.

use std::sync::{Arc, OnceLock};

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_federation::record::Record;
use sts_federation::relying::{Refused, Said};
use sts_federation::surface;
use sts_http::error_page::{self, DiagnosticRow, ErrorPageSpec};
use sts_http::express::escape_html;
use sts_http::i18n::{self, Translator};
use sts_http::scripts::{integrity_of, ScriptSet};
use sts_http::shell::{self, ServeOptions};
use sts_registers::people::encode_uri_component;

use super::wire::Arrived;
use crate::family::FamilyDeps;

/// `FRAGMENT_SCRIPT`: what a partner put after the `#` is posted here, and
/// taken out of the address.
pub(super) const FRAGMENT_SCRIPT: &str = r##"(function () {
  var form = document.getElementById("fed-fragment");
  var hash = String(window.location.hash || "").replace(/^#/, "");
  if (!form || !hash) { return; }
  hash.split("&").forEach(function (pair) {
    if (!pair) { return; }
    var at = pair.indexOf("=");
    var name = at < 0 ? pair : pair.slice(0, at);
    var value = at < 0 ? "" : pair.slice(at + 1);
    var input = document.createElement("input");
    input.type = "hidden";
    input.name = decodeURIComponent(name.replace(/\+/g, " "));
    input.value = decodeURIComponent(value.replace(/\+/g, " "));
    form.appendChild(input);
  });
  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, "", window.location.pathname +
                                window.location.search);
  }
  form.submit();
})();
"##;

const PAGE_CSS: &str = "body{font-family:system-ui,-apple-system,\"Segoe UI\",\
    Arial,sans-serif;background:#f4f4f7;margin:0;padding:2rem;color:#222;\
    line-height:1.45}h1{font-size:1.3em;margin:0 0 4px;color:#12107c}\
    .note{color:#666;font-size:.9em}.bad{color:#b00020}";

fn fragment_integrity() -> &'static str {
    static MADE: OnceLock<String> = OnceLock::new();
    MADE.get_or_init(|| integrity_of(FRAGMENT_SCRIPT.as_bytes()))
}

// The parameters of a message, as the catalogs take them.
fn as_text(params: &[(&'static str, Json)]) -> Vec<(&'static str, String)> {
    params
        .iter()
        .map(|(name, value)| (*name, sts_registers::js::string(value)))
        .collect()
}

/// The pages of one request.
pub(super) struct Pages<'a> {
    pub deps: &'a FamilyDeps,
    pub arrived: &'a Arrived,
}

impl Pages<'_> {
    /// A sentence in English, which is how it is recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn english(&self, said: &Said) -> String {
        match said {
            Said::Text(text) => text.clone(),
            Said::Message(key, params) => {
                let surfaces = &self.deps.surfaces.shells().surfaces;
                let en = ["en".to_string()];
                let t = surfaces.catalogs.translator(&en, "en");
                let params = as_text(params);
                let params: Vec<(&str, &str)> =
                    params.iter().map(|(n, v)| (*n, v.as_str())).collect();
                t.text(key, &params)
            }
        }
    }

    /// `FederationPages.send()`: a view in the surface's shell. `person` is
    /// who just signed in, or ''.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(
        &self,
        status: u16,
        view: Json,
        application: &str,
        person: &str,
    ) -> Response {
        let mut state = json!({ "view": view });
        let own = (!person.is_empty())
            .then(|| self.deps.signin.facts.preferred_language_of(person))
            .flatten()
            .filter(|own| own["value"].as_str().is_some_and(|v| !v.is_empty()));
        if let Some(own) = own {
            state["preferredLanguage"] = own;
        }
        let headers = &self.arrived.headers;
        let drawn = self.deps.surfaces.shells().federation(
            headers,
            "",
            &state,
            application,
            person,
        );
        let options = ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..ServeOptions::default()
        };
        with_status(status, shell::serve(headers, drawn, &options))
    }

    /// `refusedView()`, drawn.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refused_view(&self, id: &str, no: &Refused) -> Response {
        let mut view = json!({
            "kind": "refused",
            "what": self.english(&no.what),
            "why": self.english(&no.why),
            "relationship": id,
        });
        for (name, said) in [("whatMessage", &no.what), ("whyMessage", &no.why)]
        {
            if let Said::Message(key, params) = said {
                let mut message = json!({ "key": key });
                for (param, value) in params {
                    message["params"][*param] = value.clone();
                }
                view[name] = message;
            }
        }
        self.view(no.status, view, "", "")
    }

    // `PageLocale.translatorFor()`.
    fn translator(&self, application: &str, person: &str) -> Translator<'_> {
        let surfaces = &self.deps.surfaces.shells().surfaces;
        let own = (!person.is_empty())
            .then(|| self.deps.signin.facts.preferred_language_of(person))
            .flatten()
            .map(|own| {
                let value = own["value"].as_str().unwrap_or("").to_string();
                (value, own["populated"] == true)
            });
        let wanted = i18n::preferences(&i18n::Preferences {
            ui_locales: String::new(),
            own,
            chooser: shell::cookie_of(&self.arrived.headers, "sts_lang"),
            accept_language: self.arrived.header("accept-language"),
        });
        let last = surfaces.locales.default_locale_for(application, person);
        surfaces.catalogs.translator(&wanted, &last)
    }

    /// `refusalPage()`. `record` is absent for a relationship there is none
    /// of, and `id` is then what was asked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refusal(
        &self,
        id: &str,
        record: Option<&Record>,
        no: &Refused,
    ) -> Response {
        let asked = self.arrived.params();
        let request = self.arrived.session_request();
        let person = self
            .deps
            .sessions
            .session_of(&request, false)
            .and_then(|s| s["user"]["username"].as_str().map(String::from))
            .unwrap_or_default();
        let t = self.translator(id, &person);
        let named = record.map_or("", |r| r.text("fedName"));
        let partner = if named.is_empty() { id } else { named };
        let sent = |name: &str| {
            asked
                .get(name)
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string()
        };
        let row = |key: &str, value: String| DiagnosticRow {
            label: error_page::text(&t, key, &[]),
            value,
        };
        let mut diagnostics = vec![
            row("errorPages.relationship", id.to_string()),
            row("errorPages.partner", named.to_string()),
            row("errorPages.relayState", sent("RelayState")),
            row("errorPages.state", sent("state")),
            row("errorPages.wctx", sent("wctx")),
            row("errorPages.signedInAs", person.clone()),
        ];
        diagnostics.extend(no.rows.iter().map(|one| match one.key {
            Some(key) => row(key, one.value.clone()),
            None => DiagnosticRow {
                label: one.label.clone(),
                value: one.value.clone(),
            },
        }));
        let (what, why) = (self.english(&no.what), self.english(&no.why));
        diagnostics.push(row("errorPages.summary", what));
        diagnostics.push(row("errorPages.detail", why));
        let html = |key: &str| error_page::html(&t, key, &[]);
        let mut background = html("federationErrors.background");
        if !id.is_empty() {
            background.push(' ');
            background.push_str(&html("federationErrors.recorded"));
        }
        let surfaces = &self.deps.surfaces.shells().surfaces;
        let here = format!("{}{}", self.arrived.prefix, self.arrived.url());
        let spec = ErrorPageSpec {
            chooser: error_page::chooser(&t, &surfaces.catalogs, &here),
            status: no.status,
            title: error_page::text(&t, "federationErrors.title", &[]),
            error: no.error.clone(),
            message: error_page::sentence(
                &t,
                &[
                    format!("federationErrors.refusal.{}", no.code),
                    "federationErrors.refusal.general".to_string(),
                ],
                &[("partner", partner)],
            ),
            background,
            diagnostics,
            ..ErrorPageSpec::default()
        };
        let drawn = error_page::document(
            &t,
            &spec,
            sts_http::call_log::reserve_incident(),
            &error_page::iso_now(),
            &self.arrived.prefix,
            &sts_http::footer::facts(
                &surfaces.version,
                Some(surfaces.rules.clone()),
            ),
        );
        unkept(with_status(no.status, sts_http::html(drawn)))
    }

    /// `postBindingPage()`: a request the person's browser posts to the
    /// partner. It has no script, so it is a button.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn posted(
        &self,
        record: &Record,
        message: &str,
        handle: &str,
        application: &str,
    ) -> Response {
        const TO: &str = "handoff.federation.continueTo";
        let t = self.translator(application, "");
        let key = |name: &str| format!("{TO}.{name}");
        let action = record.text("fedSsoUrl");
        let partner = [("partner", record.label())];
        let kept: Vec<String> = self
            .arrived
            .query
            .iter()
            .filter(|(name, _)| {
                ["returnTo", "return_to", "authn", "application"]
                    .contains(&name.as_str())
            })
            .map(|(name, value)| {
                format!("{name}={}", encode_uri_component(value))
            })
            .collect();
        let mark = if kept.is_empty() { "" } else { "?" };
        let here = format!(
            "{}{}{mark}{}",
            self.arrived.prefix,
            self.arrived.path,
            kept.join("&")
        );
        let surfaces = &self.deps.surfaces.shells().surfaces;
        let chooser = error_page::chooser(&t, &surfaces.catalogs, &here);
        let message = STANDARD.encode(message);
        let inputs: String =
            [("SAMLRequest", message.as_str()), ("RelayState", handle)]
                .iter()
                .map(|(name, value)| {
                    format!(
                        "<input type=\"hidden\" name=\"{name}\" \
                         value=\"{}\">",
                        escape_html(value)
                    )
                })
                .collect();
        let html = |name: &str, params: &[(&str, &str)]| {
            error_page::html(&t, &key(name), params)
        };
        let drawn = format!(
            "<!DOCTYPE html>\n<html{}><head><meta charset=\"utf-8\"><meta \
             name=\"viewport\" content=\"width=device-width,\
             initial-scale=1\"><title>{}</title><style>{PAGE_CSS}</style>\
             </head><body>{chooser}<h1>{}</h1><p>{} {}</p>\
             <p class=\"note\">{}</p><form method=\"post\" action=\"{}\" \
             id=\"federation-post-form\">{inputs}<button type=\"submit\">\
             {}</button></form></body></html>",
            error_page::html_attributes(&t),
            escape_html(&error_page::text(&t, &key("title"), &partner)),
            html("title", &partner),
            html("lead", &[("url", action)]),
            html(
                "postsTwo",
                &[("first", "SAMLRequest"), ("second", "RelayState")]
            ),
            html("note", &[]),
            escape_html(action),
            error_page::html(&t, "handoff.federation.continueToIdp", &[]),
        );
        unkept(sts_http::html(drawn))
    }

    /// `fragmentPage()`: the page whose script brings what is after the `#`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fragment(&self, record: &Record) -> Response {
        let mut scripts = ScriptSet::new();
        let src = format!(
            "{}{}",
            self.arrived.prefix,
            surface::path("fragmentScript")
        );
        let tag = scripts.tag(&escape_html(&src), fragment_integrity(), false);
        let partner = escape_html(record.label());
        let drawn = format!(
            "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,\
             initial-scale=1\"><title>Signing in</title><style>{PAGE_CSS}\
             </style></head><body><h1>Signing in</h1><p class=\"note\">The \
             answer from {partner} is in this page's address, where only \
             this page's script can read it.</p><form id=\"fed-fragment\" \
             method=\"post\"></form><noscript><p class=\"bad\">This step \
             needs its script: the partner sent its answer in the URL \
             fragment, which a browser never sends to a server, and no form \
             can carry it without one.</p></noscript>{tag}</body></html>"
        );
        let policy = sts_http::csp::content_security_policy(&[(
            "script-src",
            Some(&scripts.sources()),
        )]);
        let mut out = unkept(sts_http::html(drawn));
        if let Ok(policy) = HeaderValue::from_str(&policy) {
            out.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, policy);
        }
        out
    }
}

/// `GET /federation/fragment.js`.
#[tracing::instrument(level = "debug")]
pub(super) fn fragment_script() -> Response {
    let mut out =
        Response::new(axum::body::Body::from(FRAGMENT_SCRIPT.as_bytes()));
    out.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    unkept(out)
}

/// The bytes of the script, for its integrity value.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn register_script(deps: &FamilyDeps) {
    let bytes = axum::body::Bytes::from_static(FRAGMENT_SCRIPT.as_bytes());
    deps.surfaces.shells().surfaces.scripts.register(
        surface::path("fragmentScript"),
        Arc::new(move || Some(bytes.clone())),
    );
}

fn with_status(status: u16, mut out: Response) -> Response {
    *out.status_mut() = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    unkept(out)
}

fn unkept(mut out: Response) -> Response {
    out.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    out
}
