// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE HTTP LAYER ASKS THE SIGN-IN SERVICE: whose browser a request
//! came from, for its audit row and for the diagnostics of an error page
//! (`audit.setActorResolver()`, `setActorSessionResolver()`), and which
//! application a pending step is for, for the address of its screen
//! (`authn.stepApplication()`).

use std::sync::Arc;

use axum::http::{header, HeaderMap};
use sts_authn::ports::Request;
use sts_authn::Sessions;
use sts_authn_api::flow::SignIn;

/// The sign-in service, as the HTTP layer reads it.
pub struct Who {
    pub sessions: Arc<Sessions>,
    pub signin: Arc<SignIn>,
}

impl sts_http::call_log::ActorResolver for Who {
    // Asked of every request's row, a hot path: no span. It makes nothing
    // and expires nothing.
    fn actor_of(&self, headers: &HeaderMap) -> (String, String) {
        let text = |name: header::HeaderName| {
            let held = headers.get(name).and_then(|v| v.to_str().ok());
            held.unwrap_or("").to_string()
        };
        let cookie = text(header::COOKIE);
        if cookie.is_empty() {
            return Default::default();
        }
        let request = Request {
            cookie,
            user_agent: text(header::USER_AGENT),
            ..Request::default()
        };
        (
            self.sessions.audit_actor_of(&request),
            self.sessions.audit_actor_session_of(&request),
        )
    }
}

impl sts_http::step_address::StepApplications for Who {
    // Asked of a redirect to a screen, a hot path: no span.
    fn application_of(&self, name: &str, id: &str) -> String {
        let stores = &self.signin.stores;
        let found = match name {
            "authn" => stores.pending.get(id),
            "mfa" => stores.mfa.get(id).map(|step| step["authn"].clone()),
            "change" => stores
                .password_change
                .get(id)
                .map(|step| step["authn"].clone()),
            _ => None,
        };
        found
            .as_ref()
            .and_then(|record| record["application"].as_str())
            .unwrap_or_default()
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value as Json};
    use std::collections::HashMap;
    use sts_http::step_address::StepApplications as _;

    #[tokio::test]
    async fn a_step_names_its_application_and_nothing_else() {
        let settings = sts_core::settings::Settings::new(
            Json::Object(Default::default()),
            HashMap::new(),
        );
        let stack = crate::stack::Stack::build(Arc::new(settings)).unwrap();
        let who = Who {
            sessions: stack.signin.sessions.clone(),
            signin: stack.signin.signin.clone(),
        };
        let stores = &who.signin.stores;
        stores.pending.set("p1", json!({ "application": "urn:a" }));
        stores
            .mfa
            .set("m1", json!({ "authn": { "application": "urn:b" } }));
        assert_eq!(who.application_of("authn", "p1"), "urn:a");
        assert_eq!(who.application_of("mfa", "m1"), "urn:b");
        assert_eq!(who.application_of("authn", "m1"), "");
        assert_eq!(who.application_of("consent", "p1"), "");
    }
}
