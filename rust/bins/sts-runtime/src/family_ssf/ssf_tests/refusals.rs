// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHY A TEST'S SERVICE ANSWERED 5xx. A client is told "Service
//! Unavailable" and nothing else, so a test that meets one under load says
//! nothing about it either. Here the code is read where the service keeps
//! it, and the reason from what the process logged just before.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use sts_core::errors::codes;
use sts_core::log::BunyanLayer;
use sts_core::mode::Mode;
use sts_core::realm::{RealmRegistry, SettingsEnvironment};
use sts_core::settings::Settings;
use tracing_subscriber::prelude::*;

/// As long as a request may wait for the change log, and somewhat more.
const LOOKED_BACK: Duration = Duration::from_secs(40);
const MOST_LINES: usize = 400;

/// The process's warnings and errors, of every test that runs in it.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<VecDeque<(Instant, String)>>>);

impl Write for Lines {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        let mut held = self.0.lock().unwrap();
        if held.len() == MOST_LINES {
            held.pop_front();
        }
        let text = String::from_utf8_lossy(line).into_owned();
        held.push_back((Instant::now(), text));
        Ok(line.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn log() -> &'static Lines {
    static LINES: OnceLock<Lines> = OnceLock::new();
    LINES.get_or_init(|| {
        let lines = Lines::default();
        let out = Box::new(lines.clone());
        let layer = BunyanLayer::with_writer("test", 40, out)
            .with_filter(tracing_subscriber::filter::LevelFilter::WARN);
        // The first in the process is the one.
        if let Err(e) = tracing_subscriber::registry().with(layer).try_init() {
            eprintln!("the log is somebody else's: {e}");
        }
        lines
    })
}

/// The 5xx answers of one service.
#[derive(Clone, Default)]
pub(super) struct Answered5xx(Arc<Mutex<Vec<String>>>);

impl Answered5xx {
    /// Reads each answer on its way out.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn heard_from(&self, router: axum::Router) -> axum::Router {
        log();
        let me = self.clone();
        let hear = move |request: Request, next: Next| {
            let me = me.clone();
            async move { me.hear(request, next).await }
        };
        router.layer(axum::middleware::from_fn(hear))
    }

    async fn hear(&self, request: Request, next: Next) -> Response {
        let what = format!("{} {}", request.method(), request.uri().path());
        let began = Instant::now();
        let answer = next.run(request).await;
        if answer.status().is_server_error() {
            let code = sts_http::code_of(&answer);
            let code = code.map_or("no code", |code| code.as_str());
            let took = began.elapsed().as_millis();
            let status = answer.status().as_u16();
            let one = format!("{what}: {status}, {code}, after {took} ms");
            self.0.lock().unwrap().push(one);
        }
        answer
    }

    /// All of it, for the output of the test that met one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn tell(&self) {
        eprintln!("{}", self.told());
    }

    fn told(&self) -> String {
        let mut out = String::new();
        for one in self.0.lock().unwrap().iter() {
            out.push_str(&format!("REFUSED {one}\n"));
        }
        out.push_str("What this process, all its tests, warned of before:\n");
        for (at, line) in log().0.lock().unwrap().iter() {
            let ago = at.elapsed();
            if ago < LOOKED_BACK {
                out.push_str(&format!("{:>8} ms ago {line}", ago.as_millis()));
            }
        }
        out
    }
}

/// The code of an answer that says only "Service Unavailable" is told, and
/// what was logged before it, through the layer every answer passes.
#[tokio::test]
async fn a_refusal_is_told_with_its_code_and_its_reason() {
    let of = Settings::new(serde_json::Value::Null, HashMap::new());
    let settings = Arc::new(of);
    let environment = SettingsEnvironment::new(settings.clone(), Vec::new());
    let layer = sts_http::HttpLayer::new(
        Arc::new(RealmRegistry::new(Arc::new(environment))),
        settings.clone(),
        Mode::shared(settings),
    );
    let refuse = || async {
        tracing::warn!("the reason this test gives");
        crate::stack::unavailable(codes::STS_WORKER_0053)
    };
    let router = axum::Router::new().route("/x", axum::routing::get(refuse));
    let refusals = Answered5xx::default();
    let router = refusals.heard_from(layer.wrap(router));
    let ask = Request::get("/x").body(axum::body::Body::empty()).unwrap();
    let answer = tower::ServiceExt::oneshot(router, ask).await.unwrap();
    assert_eq!(answer.status(), 503);
    let told = refusals.told();
    let code = codes::STS_WORKER_0053.as_str();
    let line = format!("REFUSED GET /x: 503, {code}, after ");
    assert!(told.contains(&line), "{told}");
    assert!(told.contains("the reason this test gives"), "{told}");
}
