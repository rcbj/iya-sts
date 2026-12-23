// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FAMILY'S OWN PAGE: the request as such a door reads it, the page's
//! language, the shared error page (`common/error_page.ts`), and the notice
//! before a redirect that leaves this service (`common/redirect_notice.ts`).

use axum::extract::Request as HttpRequest;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use sts_authn::ports as authn;
use sts_http::error_page::{self, ErrorPageSpec};
use sts_http::express;
use sts_http::i18n::{self, Translator};
use sts_http::shell;

use crate::family::FamilyDeps;

const NOTICE_CSS: &str = "body{font-family:system-ui,sans-serif;margin:2rem;\
    max-width:40rem;color:#222}code{font-family:ui-monospace,Menlo,monospace;\
    font-size:.85rem;background:#f4f4f8;padding:.1rem .25rem;\
    border-radius:3px;word-break:break-all}a{margin-right:1rem}button{font:\
    inherit;padding:.4rem .9rem;margin-right:1rem}";

/// Sets a header, or adds a line of it. A value no header can carry is
/// logged and left out.
#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn put(
    headers: &mut HeaderMap,
    name: &str,
    value: &str,
    alone: bool,
) {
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
        Err(e) => tracing::warn!("the header {name} was not sent: {e}"),
    }
}

/// A request to a door that answers pages.
pub(crate) struct Arrived {
    pub headers: HeaderMap,
    /// Its path below the realm's prefix.
    pub path: String,
    pub query: String,
    pub address: String,
    /// The realm's base address, and its prefix.
    pub base: String,
    pub prefix: String,
    /// It came over TLS, as far as this service is told.
    pub secure: bool,
}

impl Arrived {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn of(deps: &FamilyDeps, request: &HttpRequest) -> Arrived {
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
            path: request.uri().path().to_string(),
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

    /// A header's bytes as Node reads them, one character each.
    // A hot path, a header read: no span.
    pub(crate) fn header(&self, name: &str) -> String {
        self.headers.get(name).map_or_else(String::new, |value| {
            value.as_bytes().iter().copied().map(char::from).collect()
        })
    }

    // The address it was asked at, below the realm's prefix.
    fn url(&self) -> String {
        match self.query.as_str() {
            "" => self.path.clone(),
            query => format!("{}?{query}", self.path),
        }
    }

    /// The request as the session core reads it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn session_request(&self) -> authn::Request {
        let request = authn::Request {
            cookie: self.header("cookie"),
            user_agent: self.header("user-agent"),
            skipped: self.header("secure-session-skipped"),
            address: self.address.clone(),
            url: self.url(),
            ..authn::Request::default()
        };
        request.accounts.lock().response_open = true;
        request
    }

    /// `PageLocale.forPage()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn translator<'a>(
        &self,
        deps: &'a FamilyDeps,
        ui_locales: &str,
        application: &str,
        person: &str,
    ) -> Translator<'a> {
        let surfaces = &deps.surfaces.shells().surfaces;
        let own = (!person.is_empty())
            .then(|| deps.signin.facts.preferred_language_of(person))
            .flatten()
            .map(|own| {
                let value = own["value"].as_str().unwrap_or("").to_string();
                (value, own["populated"] == true)
            });
        let wanted = i18n::preferences(&i18n::Preferences {
            ui_locales: ui_locales.to_string(),
            own,
            chooser: shell::cookie_of(&self.headers, "sts_lang"),
            accept_language: self.header("accept-language"),
        });
        let last = surfaces.locales.default_locale_for(application, person);
        surfaces.catalogs.translator(&wanted, &last)
    }

    /// `ErrorPage.send()`, with this request's own address to come back to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn error(
        &self,
        deps: &FamilyDeps,
        t: &Translator<'_>,
        mut spec: ErrorPageSpec,
    ) -> Response {
        let surfaces = &deps.surfaces.shells().surfaces;
        let here = format!("{}{}", self.prefix, self.url());
        spec.chooser = error_page::chooser(t, &surfaces.catalogs, &here);
        let drawn = error_page::document(
            t,
            &spec,
            sts_http::call_log::reserve_incident(),
            &error_page::iso_now(),
            &self.prefix,
            &sts_http::footer::facts(
                &surfaces.version,
                Some(surfaces.rules.clone()),
            ),
        );
        page_of(
            StatusCode::from_u16(spec.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            drawn,
        )
    }

    /// `RedirectNotice.redirect()`: the page that asks before the browser
    /// is sent to an address outside this service, or `None` where the
    /// redirect is sent as it is.
    ///
    /// NOTHING IS REMEMBERED: the box that keeps a Continue for the session
    /// posts to `/authn/leaving`, which this runtime does not answer, so
    /// Continue is the plain link Node draws where it cannot be kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn leaving(
        &self,
        deps: &FamilyDeps,
        url: &str,
    ) -> Option<Response> {
        let settings = &deps.settings;
        if !settings
            .value_of("security.protocolLeavingNotice")
            .as_bool()
            || !self.is_navigation()
            || !self.leaves(deps, url)
        {
            return None;
        }
        let t = self.translator(deps, "", "", "");
        let say = |key: &str| {
            error_page::html(&t, &format!("handoff.common.leaving.{key}"), &[])
        };
        let go = continue_href(url).map_or_else(String::new, |href| {
            format!("<a href=\"{}\">{}</a> ", escape(&href), say("continue"))
        });
        let drawn = format!(
            "<!doctype html><html{}><head><meta charset=\"utf-8\"><title>{}\
             </title><style>{NOTICE_CSS}</style></head><body><h1>{}</h1><p>\
             {}</p><p>{}</p><p>{go}<a href=\"{}\">{}</a></p></body></html>",
            error_page::html_attributes(&t),
            escape(&error_page::text(&t, "handoff.common.leaving.title", &[])),
            say("heading"),
            error_page::html(
                &t,
                "handoff.common.leaving.lead",
                &[("url", url)]
            ),
            say("held"),
            escape(&format!("{}/", self.prefix)),
            say("cancel"),
        );
        Some(page_of(StatusCode::OK, drawn))
    }

    // `browserDocument()`: a program that sends no `Sec-Fetch-*` is not
    // asked, and nor is a frame.
    fn is_navigation(&self) -> bool {
        let dest = self.header("sec-fetch-dest").to_lowercase();
        let mode = self.header("sec-fetch-mode").to_lowercase();
        dest == "document" || (dest.is_empty() && mode == "navigate")
    }

    // `leaves()`.
    fn leaves(&self, deps: &FamilyDeps, url: &str) -> bool {
        // A browser drops a tab or a newline after the slash and reads a
        // backslash as another, so either is an address and not a path.
        let url = url.trim();
        let path = url.strip_prefix('/').is_some_and(|rest| {
            !rest
                .trim_start_matches(['\t', '\n', '\r'])
                .starts_with(['/', '\\'])
        });
        if url.is_empty() || path {
            return false;
        }
        let bases = ["global.publicBaseUrl", "debugger.publicBaseUrl"]
            .map(|key| deps.settings.value_of(key).as_str().to_string());
        let own = shell::origins_of(&[&self.base, &bases[0], &bases[1]]);
        shell::origins_of(&[url])
            .first()
            .is_none_or(|to| to == "null" || !own.contains(to))
    }
}

// `continueHref()`: an address that would run in the page is shown and is
// no link.
fn continue_href(url: &str) -> Option<String> {
    let raw = url.trim_start_matches(|c| c <= ' ');
    let Ok(parsed) = url::Url::parse(raw) else {
        // A relative address has no scheme to run.
        let first = raw.find([':', '/', '?', '#']);
        let schemed = first.is_some_and(|at| raw[at..].starts_with(':'));
        return (!raw.is_empty() && !schemed).then(|| raw.to_string());
    };
    let unsafe_scheme =
        matches!(parsed.scheme(), "javascript" | "data" | "vbscript");
    (!unsafe_scheme).then(|| raw.to_string())
}

/// `helpers.xmlEscape()`: an apostrophe is `&apos;`.
// A hot path, one per value drawn: no span.
pub(crate) fn escape(text: &str) -> String {
    express::escape_html(text).replace("&#39;", "&apos;")
}

/// A page, never stored.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn page_of(status: StatusCode, drawn: String) -> Response {
    let mut sent = sts_http::html(drawn);
    *sent.status_mut() = status;
    put(sent.headers_mut(), "Cache-Control", "no-store", true);
    sent
}
