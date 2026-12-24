// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The certificate authority in the runtime (#444 phase 6): `common/pki.js`
//! started over the store, `pki/pki_service.ts`'s routes on the main port
//! and on the plain-HTTP revocation listener (`pki.httpPort`).
//!
//! **WHERE THE ROWS LIVE.** Where key material persists (product, a
//! store, a key-encryption key) the `pki:<scope>` rows are the keystore's,
//! read at the store's start and SEALED back by [`AuthorityRows`], in the
//! transaction of the operation that changed them or behind where there is
//! none, merged under the row's lock ([`Rules`]) — so a hierarchy a 1.x Node install
//! stored is the one this runtime issues under, and Node reads what it
//! writes. Anywhere else the hierarchy is this process's memory and is
//! built at every start, as Node's is in development.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use serde_json::Value as Json;
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::settings::Settings;
use sts_core::unit;
use sts_pki::authority::config::base_dn_of_domain;
use sts_pki::authority::merge;
use sts_pki::authority::surface::{self, Answer};
use sts_pki::authority::{Authority, PkiConfig, RowStore};
use sts_store::authority_rows::{AuthorityRows, HierarchyRules, Merged};
use sts_store::key_sets::KeySets;
use sts_threads::crypto::CryptoPool;
use tokio::sync::Notify;

use crate::crl_directory::{CrlNumbers, Saved};

/// `common/pki_merge.js` as the keystore asks for it.
struct Rules;

impl HierarchyRules for Rules {
    #[tracing::instrument(level = "debug", skip_all)]
    fn merge(
        &self,
        base: Option<&Json>,
        mine: &Json,
        theirs: Option<&Json>,
    ) -> Merged {
        let now = sts_core::time::now_ms_f64() as i64;
        let out = merge::merge(base, mine, theirs, now);
        Merged {
            row: out.row,
            lost: out.lost,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn standing(&self, was: &Json, mine: &Json) -> Option<Json> {
        merge::standing_revocations(was, mine)
    }

    // A row may not publish a certificate its own CRL calls revoked
    // (`dropRevocationsOfLiveTiers()`).
    #[tracing::instrument(level = "debug", skip_all)]
    fn clean(&self, row: &mut Json) -> usize {
        merge::live_again(row).len()
    }
}

/// The rows, saying when one changed: the listeners name this service's
/// authorities to their clients (`keystore.onPkiChange()`).
struct Followed {
    rows: Arc<AuthorityRows>,
    news: News,
}

#[derive(Clone)]
struct News {
    changed: Arc<Notify>,
    /// Moved on when a scope's Issuing CAs are other ones than before
    /// (`key_certification.rs`).
    branches: Arc<AtomicU64>,
    /// Whose lists the directory's copies are to be looked at for.
    saved: Arc<Saved>,
}

impl News {
    fn say(&self, other_issuing: bool) {
        if other_issuing {
            self.branches.fetch_add(1, Ordering::AcqRel);
        }
        self.changed.notify_one();
    }
}

impl RowStore for Followed {
    fn get(&self, scope: &str) -> Option<Json> {
        self.rows.get(scope)
    }

    fn look(&self, scope: &str, at: &mut dyn FnMut(&Json)) {
        self.rows.look(scope, at);
    }

    fn changing(&self, scope: &str) -> bool {
        self.rows.changing(scope)
    }

    fn forget(&self, scope: &str) {
        self.rows.forget(scope);
        self.news.say(true);
    }

    fn attach(&self, scope: &str, row: Option<&Json>) {
        let mut before = None;
        // Looked at, not got: the row being written was made from the one
        // got last.
        self.rows.look(scope, &mut |row| {
            before = row.get("issuing").cloned();
        });
        let other = before.as_ref() != row.and_then(|r| r.get("issuing"));
        self.rows.attach(scope, row);
        // Nobody is told of what an operation may still take back.
        let (news, scope) = (self.news.clone(), scope.to_string());
        unit::after_commit(move || {
            news.say(other);
            news.saved.note(&scope);
        });
    }

    fn scopes(&self) -> Vec<String> {
        self.rows.scopes()
    }

    fn persists(&self) -> bool {
        self.rows.persists()
    }
}

/// The authority over the stack's keystore, or over memory.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authority(
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    sets: Option<Arc<KeySets>>,
    registry: Arc<RealmRegistry>,
    changed: Arc<Notify>,
    branches: Arc<AtomicU64>,
    saved: Arc<Saved>,
) -> Arc<Authority> {
    // Read at each use: a realm's own `pki.*` settings, an override made a
    // moment ago and a realm created since the start all count.
    let read = move || {
        let mut config = PkiConfig::from_settings(&settings, &mode);
        for realm in registry.list() {
            if !realm.domain.is_empty() {
                config
                    .distribution
                    .realm_base_dns
                    .insert(realm.id.clone(), base_dn_of_domain(&realm.domain));
            }
        }
        config
    };
    let rows =
        AuthorityRows::new(sets.filter(|s| s.durable()), Arc::new(Rules));
    let news = News {
        changed,
        branches,
        saved,
    };
    let told = news.clone();
    // The node that wrote it sees to the directory's copies of its lists.
    rows.follow(Arc::new(move |_, other| told.say(other)));
    let authority = Authority::new(Arc::new(Followed { rows, news }), read());
    authority.read_config(Arc::new(read));
    authority
}

/// An answer as axum sends it, its code marked for the log.
fn respond(answer: Answer) -> Response {
    let mut response = Response::new(Body::from(answer.body));
    *response.status_mut() =
        StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    for (name, value) in answer.headers {
        if let Ok(v) = HeaderValue::from_str(&value) {
            response.headers_mut().insert(name, v);
        }
    }
    match answer.code {
        Some(code) => sts_http::mark(response, code),
        None => response,
    }
}

/// `registerRoutes()`: the five public paths, no gate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn routes(
    authority: Arc<Authority>,
    publish_to_directory: bool,
    crypto: Arc<CryptoPool>,
    numbers: Arc<CrlNumbers>,
) -> axum::Router {
    let a = authority;
    let (crl, cer, bare, post, tail, index) =
        (a.clone(), a.clone(), a.clone(), a.clone(), a.clone(), a);
    // A CRL and an OCSP answer are signed, so a crypto thread makes them.
    let (crl_threads, post_threads, tail_threads) =
        (crypto.clone(), crypto.clone(), crypto);
    axum::Router::new()
        .route(
            "/pki/crl/{scope}/{ca}",
            get(move |Path((scope, ca)): Path<(String, String)>| {
                let (a, crypto) = (crl.clone(), crl_threads.clone());
                let numbers = numbers.clone();
                async move {
                    let (of, id) = surface::crl_named(&scope, &ca);
                    // An authority there is not is no counter's key.
                    let number = match a.tier_for(&of, id) {
                        Some(_) => numbers.agreed(&a, &of, id).await,
                        None => Ok(0),
                    };
                    respond(
                        crypto.run(move || {
                            surface::crl_for(&a, &scope, &ca, number)
                        })
                        .await
                        .unwrap_or_else(|e| internal(&e.to_string())),
                    )
                }
            }),
        )
        .route(
            "/pki/ca/{scope}/{ca}",
            get(move |Path((scope, ca)): Path<(String, String)>| {
                let a = cer.clone();
                async move { respond(surface::ca_certificate_for(&a, &scope, &ca)) }
            }),
        )
        .route(
            "/pki/ocsp/{scope}/{ca}",
            get(move |Path((scope, ca)): Path<(String, String)>| {
                let a = bare.clone();
                async move { respond(surface::ocsp_bare_get(&a, &scope, &ca)) }
            })
            .post(
                move |Path((scope, ca)): Path<(String, String)>,
                      body: axum::body::Bytes| {
                    let (a, crypto) = (post.clone(), post_threads.clone());
                    async move {
                        respond(
                            crypto.run(move || {
                                surface::ocsp_post(&a, &scope, &ca, &body)
                            })
                            .await
                            .unwrap_or_else(|e| internal(&e.to_string())),
                        )
                    }
                },
            ),
        )
        .route(
            "/pki/ocsp/{scope}/{ca}/{*request}",
            get(
                move |Path((scope, ca, request)): Path<(
                    String,
                    String,
                    String,
                )>| {
                    let (a, crypto) = (tail.clone(), tail_threads.clone());
                    async move {
                        respond(
                            crypto.run(move || {
                                surface::ocsp_get(&a, &scope, &ca, &request)
                            })
                            .await
                            .unwrap_or_else(|e| internal(&e.to_string())),
                        )
                    }
                },
            ),
        )
        .route(
            "/pki/revocation",
            get(move || {
                let a = index.clone();
                async move {
                    respond(surface::revocation_index(&a, publish_to_directory))
                }
            }),
        )
}

fn internal(why: &str) -> Answer {
    Answer {
        status: 500,
        headers: vec![(
            "Content-Type",
            "text/plain; charset=utf-8".to_string(),
        )],
        body: format!("{}\n", why).into_bytes(),
        code: Some(sts_core::errors::codes::STS_PKI_0069),
    }
}

/// The plain-HTTP revocation listener (`listen()`): the `/pki/` paths,
/// SCEP and `/healthcheck` of the router given, anything else refused.
#[tracing::instrument(level = "debug", skip_all)]
pub fn revocation_listener(router: axum::Router) -> axum::Router {
    router.layer(axum::middleware::from_fn(
        |request: axum::extract::Request, next: axum::middleware::Next| async move {
            if surface::revocation_listener_serves(request.uri().path()) {
                next.run(request).await
            } else {
                respond(surface::revocation_only_refusal())
            }
        },
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::collections::HashMap;

    use axum::http::Request;
    use serde_json::json;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn the_public_surface_answers_from_the_hierarchy() {
        let settings = Arc::new(Settings::new(json!({}), HashMap::new()));
        let mode = Mode::shared(settings.clone());
        let registry = Arc::new(RealmRegistry::new(Arc::new(
            sts_core::realm::SettingsEnvironment::new(
                settings.clone(),
                Vec::new(),
            ),
        )));
        let a = authority(
            settings.clone(),
            mode,
            None,
            registry,
            Arc::default(),
            Arc::default(),
            Arc::default(),
        );
        let started = a.start(&[]);
        assert!(started.built, "{:?}", started);
        // The settings are read at each use, so one changed since counts.
        assert_eq!(a.config().intermediate_years, 0);
        settings
            .set_override("pki.intermediateLifetimeYears", json!(3))
            .unwrap();
        assert_eq!(a.config().intermediate_years, 3);
        let router = revocation_listener(routes(
            a,
            false,
            sts_threads::crypto::CryptoPool::start(1, 16).unwrap(),
            Arc::new(CrlNumbers::new(Arc::new(
                sts_core::counters::LocalCounters::default(),
            ))),
        ));
        let call = |path: &str| Request::get(path).body(Body::empty()).unwrap();
        let r = router
            .clone()
            .oneshot(call("/pki/crl/service/root.crl"))
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "application/pkix-crl");
        let r = router
            .clone()
            .oneshot(call("/pki/ca/default/acme.cer"))
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let r = router
            .clone()
            .oneshot(call("/pki/ocsp/default/acme"))
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        let r = router
            .clone()
            .oneshot(call("/pki/crl/default/nope.crl"))
            .await
            .unwrap();
        assert_eq!(r.status(), 404);
        let r = router
            .clone()
            .oneshot(call("/pki/revocation"))
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let r = router.oneshot(call("/oauth2/token")).await.unwrap();
        assert_eq!(r.status(), 404);
        assert_eq!(
            sts_http::code_of(&r),
            Some(sts_core::errors::codes::STS_PKI_0134)
        );
    }
}
