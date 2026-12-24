// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/oauth2/register` on the runtime: where a registration is written, how
//! the document at a `sector_identifier_uri` is fetched, and the routes, at
//! the realm's authorization server and at each named one.

use std::sync::{Arc, OnceLock};

use axum::extract::{Path, Request};
use axum::response::Response;
use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_http::HttpLayer;
use sts_oauth::authorization_servers as named;
use sts_oauth::registration::{Documents, RegistrationAsk, Registrations};
use sts_oauth::token_endpoint::Awaited;
use sts_registers::applications::registration::{By, StatementFacts};
use sts_registers::applications::ApplicationRegistry;

use crate::family::Shared;
use crate::oauth::{unrouted, OAuthStack};

type Meta = Map<String, Json>;

/// The register's writes, made under the directory's lock. The register is
/// built after the authorization server is, so it is given later; until
/// then nothing is registered.
#[derive(Default)]
pub(crate) struct Writes(OnceLock<Arc<Shared>>);

impl Writes {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn through(&self, shared: Arc<Shared>) {
        if self.0.set(shared).is_err() {
            tracing::debug!("the registration endpoint writes already");
        }
    }

    async fn act<T: Send + 'static>(
        &self,
        work: impl Fn(&ApplicationRegistry) -> T + Send + 'static,
    ) -> Result<T, String> {
        let shared = self
            .0
            .get()
            .ok_or("the application register is not built yet")?;
        let one = shared.clone();
        shared
            .waiting(String::new(), move || {
                one.door.act(
                    |_| Ok(work(&one.registers.apps)),
                    || "the directory never held still",
                )
            })
            .await?
            .map_err(|why| why.to_string())
    }
}

impl Registrations for Writes {
    fn register(
        &self,
        client_id: String,
        record: Meta,
        statement: Option<StatementFacts>,
    ) -> Awaited<'_, Result<bool, String>> {
        Box::pin(self.act(move |apps| {
            apps.register(&client_id, &record, By::Itself(statement.as_ref()))
        }))
    }

    fn update(
        &self,
        client_id: String,
        record: Meta,
        statement: Option<StatementFacts>,
    ) -> Awaited<'_, Result<bool, String>> {
        Box::pin(self.act(move |apps| {
            apps.update_registration(&client_id, &record, statement.as_ref())
        }))
    }

    fn forget(&self, client_id: String) -> Awaited<'_, Result<bool, String>> {
        Box::pin(self.act(move |apps| apps.forget_registration(&client_id)))
    }

    fn withdraw(&self, token: String) -> Awaited<'_, Result<(), String>> {
        Box::pin(self.act(move |apps| {
            let whose = apps.revoke_registration_access_token(&token);
            tracing::debug!(withdrawn = !whose.is_empty(), "oauth2: a token");
        }))
    }
}

/// Fetched through the one outbound door.
pub(crate) struct Fetched {
    pub(crate) trust: Arc<crate::trust::Trust>,
    pub(crate) settings: Arc<Settings>,
}

impl Documents for Fetched {
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
        accept: &'a str,
    ) -> Awaited<'a, Result<Vec<u8>, String>> {
        Box::pin(crate::family_oid4vc::fetched::fetch_published(
            &self.trust.outbound,
            &self.settings,
            uri,
            accept,
        ))
    }
}

/// `parseBody()`: a JSON document by its content type, or a form's fields.
fn body_of(content_type: &str, body: &str) -> Meta {
    if !content_type.to_lowercase().contains("json") {
        return sts_oauth::js::form_decode(body)
            .into_iter()
            .map(|(name, value)| (name, Json::from(value)))
            .collect();
    }
    match serde_json::from_str(body) {
        Ok(Json::Object(document)) => document,
        Ok(_) => Meta::new(),
        Err(e) => {
            tracing::info!(
                "{}the request body is not JSON: {e}",
                tag(codes::STS_CORE_0026)
            );
            Meta::new()
        }
    }
}

impl OAuthStack {
    async fn registration_ask(
        &self,
        http: &HttpLayer,
        request: Request,
    ) -> RegistrationAsk {
        self.reload_directory();
        // Read before anything is waited for: a request's own body is not
        // to be shared with another thread.
        let (base, headers, _, body) = self.arrived(http, &request);
        drop(request);
        self.ensure_keys().await;
        let header = |name: &str| {
            let held = headers.get(name).and_then(|v| v.to_str().ok());
            held.unwrap_or_default().to_string()
        };
        let own = named::path_of(&named::current());
        RegistrationAsk {
            realm_base: base
                .strip_suffix(own.as_str())
                .unwrap_or(&base)
                .to_string(),
            authorization: header("authorization"),
            body: body_of(&header("content-type"), &body),
            base,
        }
    }

    async fn register_client(
        self: Arc<Self>,
        http: Arc<HttpLayer>,
        request: Request,
    ) -> Response {
        let ask = self.registration_ask(&http, request).await;
        Box::pin(self.registration.create(&ask))
            .await
            .into_response()
    }

    async fn registered_client(
        self: Arc<Self>,
        http: Arc<HttpLayer>,
        client_id: String,
        request: Request,
    ) -> Response {
        let method = request.method().clone();
        let ask = self.registration_ask(&http, request).await;
        let on = &self.registration;
        let answer = if method == axum::http::Method::PUT {
            Box::pin(on.update(&ask, &client_id)).await
        } else if method == axum::http::Method::DELETE {
            on.delete(&ask, &client_id).await
        } else {
            on.show(&ask, &client_id).await
        };
        answer.into_response()
    }

    /// `/oauth2/register` and `/oauth2/register/{client_id}`, at the
    /// realm's authorization server and at a named one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn registration_routes(
        self: &Arc<Self>,
        http: &Arc<HttpLayer>,
        routes: axum::Router,
    ) -> axum::Router {
        let of = || (self.clone(), http.clone());
        let (me, h) = of();
        let create = move |r: Request| me.clone().register_client(h.clone(), r);
        let (me, h) = of();
        let manage = move |Path(id): Path<String>, r: Request| {
            me.clone().registered_client(h.clone(), id, r)
        };
        let (me, h) = of();
        let create_at = move |Path(server): Path<String>, r: Request| {
            let (one, h) = (me.clone(), h.clone());
            me.clone()
                .for_profile(server, move || one.register_client(h, r))
        };
        let (me, h) = of();
        let manage_at = move |Path((server, id)): Path<(String, String)>,
                              r: Request| {
            let (one, h) = (me.clone(), h.clone());
            me.clone()
                .for_profile(server, move || one.registered_client(h, id, r))
        };
        routes
            .route(
                "/oauth2/register",
                axum::routing::post(create).fallback(unrouted),
            )
            .route(
                "/oauth2/register/{client_id}",
                axum::routing::get(manage.clone())
                    .put(manage.clone())
                    .delete(manage)
                    .fallback(unrouted),
            )
            .route(
                "/{as}/oauth2/register",
                axum::routing::post(create_at).fallback(unrouted),
            )
            .route(
                "/{as}/oauth2/register/{client_id}",
                axum::routing::get(manage_at.clone())
                    .put(manage_at.clone())
                    .delete(manage_at)
                    .fallback(unrouted),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_a_document_a_form_or_nothing() {
        let named = |type_, text| Json::Object(body_of(type_, text));
        let one = serde_json::json!({ "client_name": "A test" });
        assert_eq!(
            named("application/JSON", r#"{"client_name":"A test"}"#),
            one
        );
        assert_eq!(
            named("application/x-www-form-urlencoded", "client_name=A+test"),
            one
        );
        for text in ["[1]", "null", "{", ""] {
            assert_eq!(named("application/json", text), serde_json::json!({}));
        }
    }
}
