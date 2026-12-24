// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /oauth2/check_session`: the OP iframe of OpenID Connect Session
//! Management 1.0 (section 3.2, [`sts_oauth::session_management`]).
//!
//! It exists to be framed, by the realm's registered relying parties and
//! nobody else, so its policy is made through the second door of
//! `sts_http::csp`: `frame-ancestors` names the origins of the realm's
//! registered redirect URIs, or `'none'`, and `script-src` the hash of the
//! page's one script. `X-Frame-Options`, which can name nobody, is left
//! out by the HTTP layer for such a policy.
//!
//! Off, it is a 404 of its own that names the setting, not the one an
//! unrouted path answers, which the endpoint drift check reads.

use std::sync::Arc;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use sts_core::errors::codes;
use sts_http::csp::framed_content_security_policy;
use sts_oauth::session_management::{enabled, Iframe, IFRAME_PATH, OFF};

use crate::oauth::{unrouted, OAuthStack};

impl OAuthStack {
    /// The route.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn check_session_route(
        self: &Arc<Self>,
        routes: axum::Router,
    ) -> axum::Router {
        let me = self.clone();
        routes.route(
            IFRAME_PATH,
            axum::routing::get(move || {
                let me = me.clone();
                async move { me.check_session() }
            })
            .fallback(unrouted),
        )
    }

    /// The page, or why there is none.
    #[tracing::instrument(level = "debug", skip_all)]
    fn check_session(&self) -> Response {
        if !enabled(&self.authorize.settings) {
            let mut off = sts_http::text(OFF);
            *off.status_mut() = StatusCode::NOT_FOUND;
            no_store(&mut off);
            return sts_http::mark(off, codes::STS_OAUTH_0601);
        }
        self.reload_directory();
        let iframe = Iframe::of(self.sessions.multiple_accounts());
        let origins = self.authorize.clients.redirect_origins_of_realm();
        let origins: Vec<&str> = origins.iter().map(String::as_str).collect();
        let policy = framed_content_security_policy(
            &origins,
            &[
                ("script-src", Some(iframe.script_source.as_str())),
                ("style-src", None),
            ],
        );
        let mut page = sts_http::html(iframe.page.as_str());
        no_store(&mut page);
        match HeaderValue::from_str(&policy) {
            Ok(v) => {
                page.headers_mut()
                    .insert(header::CONTENT_SECURITY_POLICY, v);
            }
            // What every response has is the stricter one.
            Err(e) => tracing::warn!("oauth2: the OP iframe's policy: {e}"),
        }
        page
    }
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}
