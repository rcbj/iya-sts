// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a service answers, and to what, before it can serve.
//!
//! A START MAY TAKE LONG: a slow database is waited for, and so is another
//! node that is building the realm. Two things may not wait with it.
//!
//! * A STOP. In a container this process is number 1, and the kernel throws
//!   a signal away that number 1 does not listen for: the stop would be
//!   answered by a kill, some seconds later. So the signal is listened for
//!   from the first moment ([`Stop`]).
//! * WHETHER IT LIVES. The main port is bound once everything is there, and
//!   a balancer that is refused there takes this node for not ready, which
//!   it is. The plain-HTTP port answers from the beginning: `/healthcheck`
//!   says 503 and `Starting`, so that whoever watches the process can tell
//!   one that starts from one that is gone. It is never a 200, which would
//!   be read as ready.

use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::Router;
use tower::ServiceExt;

/// How long whoever asked too early is told to wait, in seconds.
const ASK_AGAIN: &str = "5";

/// The asked-for end of this process, listened for since it was made.
pub struct Stop {
    #[cfg(unix)]
    term: Option<tokio::signal::unix::Signal>,
}

impl Stop {
    #[tracing::instrument(level = "debug")]
    pub fn listen() -> Self {
        Stop {
            #[cfg(unix)]
            term: tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            )
            .map_err(|e| {
                tracing::warn!("runtime: SIGTERM is not listened for: {e}");
            })
            .ok(),
        }
    }

    /// SIGTERM or Ctrl-C; one that came since [`Stop::listen`] counts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn asked(&mut self) {
        #[cfg(unix)]
        if let Some(term) = &mut self.term {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!("runtime: Ctrl-C is not listened for: {e}");
            std::future::pending::<()>().await;
        }
    }
}

/// The plain-HTTP port's router, which there is before the service's own.
#[derive(Default)]
pub struct Starting {
    served: OnceLock<Router>,
}

impl Starting {
    /// From now on the service itself answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn started(&self, router: Router) {
        if self.served.set(router).is_err() {
            tracing::debug!("runtime: it had started already.");
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn router(self: &Arc<Self>) -> Router {
        let this = self.clone();
        Router::new().fallback(move |request: Request| async move {
            match this.served.get() {
                Some(router) => match router.clone().oneshot(request).await {
                    Ok(answer) => answer,
                    Err(never) => match never {},
                },
                None => not_yet(),
            }
        })
    }
}

fn not_yet() -> Response {
    let mut answer = Response::new(Body::from(r#"{"message":"Starting"}"#));
    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    for (name, value) in [
        (header::CONTENT_TYPE, "application/json; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (header::RETRY_AFTER, ASK_AGAIN),
    ] {
        answer
            .headers_mut()
            .insert(name, header::HeaderValue::from_static(value));
    }
    answer
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[tokio::test]
    async fn it_says_that_it_starts_until_it_has_started() {
        let starting = Arc::new(Starting::default());
        let router = starting.router();
        let ask = || {
            let request =
                Request::get("/healthcheck").body(Body::empty()).unwrap();
            router.clone().oneshot(request)
        };
        let early = ask().await.unwrap();
        assert_eq!(early.status(), 503);
        assert_eq!(early.headers()["retry-after"], ASK_AGAIN);
        starting.started(Router::new().fallback(|| async { "there" }));
        assert_eq!(ask().await.unwrap().status(), 200);
    }
}
