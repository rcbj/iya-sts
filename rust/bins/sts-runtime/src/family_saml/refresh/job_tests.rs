// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The refresher as the scheduler runs it, over a running stack and a
//! publisher on a loopback port the system chose, with the units of work
//! off and on.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::response::IntoResponse;
use sts_cluster::schedule::RunContext;
use sts_core::settings::Settings;
use sts_store::model::StoredEntry;
use sts_store::persistence::LiveDirectory as _;
use tokio::net::TcpListener;

use super::*;
use crate::stack::Stack;

const LONG_AGO: &str = "2020-01-01T00:00:00.000Z refresh";

fn document(name: &str) -> String {
    format!(
        "<md:EntityDescriptor \
         xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
         entityID=\"{name}\"><md:SPSSODescriptor \
         protocolSupportEnumeration=\"\
         urn:oasis:names:tc:SAML:2.0:protocol\">\
         <md:AssertionConsumerService index=\"0\" \
         Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
         Location=\"https://sp.example/new\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>"
    )
}

/// What a publisher does when `/sp-N` is asked for.
type Asked = Arc<dyn Fn(&str) + Send + Sync>;

struct On {
    stack: Stack,
    url: String,
    fetched: Arc<AtomicUsize>,
    serving: tokio::task::JoinHandle<()>,
}

impl On {
    async fn start(atomic: bool, asked: Asked) -> On {
        let settings = json!({
            "persistence": { "mode": "memory", "atomicUnits": atomic },
            "federation": { "outboundAllowHttp": true },
            // Each test runs the job itself; the scheduler would run it too,
            // and take some of the claims.
            "scheduler": { "enabled": false },
        });
        let settings = Arc::new(Settings::new(
            settings,
            crate::test_environment::dials_nobody(),
        ));
        let stack = Stack::build(settings).unwrap();
        stack.start().await.unwrap();
        let fetched = Arc::new(AtomicUsize::new(0));
        let count = fetched.clone();
        let router =
            axum::Router::new().fallback(move |uri: axum::http::Uri| {
                let (count, asked) = (count.clone(), asked.clone());
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    let name = uri.path().trim_start_matches('/');
                    asked(name);
                    if name.starts_with("bad") {
                        return axum::http::StatusCode::NOT_FOUND
                            .into_response();
                    }
                    document(name).into_response()
                }
            });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let serving = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        On {
            stack,
            url,
            fetched,
            serving,
        }
    }

    fn dn(&self, name: &str) -> String {
        let realms = &self.stack.registry;
        let base = realms.base_dn_of(&realms.default_realm());
        format!("cn={name},ou=applications,{base}")
    }

    /// A service provider whose metadata is years past its time.
    fn stale(&self, name: &str) {
        let mut entry = StoredEntry {
            dn: self.dn(name),
            ..Default::default()
        };
        for (attribute, value) in [
            ("cn", name),
            ("appidentifier", name),
            ("samlentityid", name),
            ("samlspmetadataurl", &format!("{}/{name}", self.url)),
            ("samlspmetadataconsumedat", LONG_AGO),
            ("samlspmetadatacacheduration", "PT1H"),
        ] {
            let values = vec![value.into()];
            entry.attributes.insert(attribute.into(), values);
        }
        let key = entry.dn.to_lowercase();
        self.stack
            .directory
            .apply_entry("default", &key, Some(entry));
    }

    /// Whether the entry has what its publisher published.
    fn is_new(&self, name: &str) -> bool {
        let key = self.dn(name).to_lowercase();
        let entries = self.stack.directory.realm_entries("default");
        let text = format!("{:?}", entries.get(&key).unwrap().attributes);
        text.contains("https://sp.example/new")
    }

    async fn run(
        &self,
        still_owner: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<Json, String> {
        let jobs = self.stack.families.jobs();
        let job = jobs.into_iter().find(|job| job.id == JOB).unwrap();
        let context = RunContext {
            realm: "default".into(),
            run_id: "one".into(),
            trigger: "test".into(),
            params: Json::Null,
            still_owner: Arc::new(still_owner),
            now_ms: Arc::new(|| now_ms() as f64),
        };
        job.run.unwrap()(context).await
    }

    async fn stop(self) {
        self.serving.abort();
        self.stack.stop().await;
    }
}

async fn each_by_itself(atomic: bool) {
    let on = On::start(atomic, Arc::new(|_| {})).await;
    for name in ["sp-1", "bad-2", "sp-3"] {
        on.stale(name);
    }
    let done = on.run(|| true).await.unwrap();
    assert_eq!(
        done,
        json!({ "due": 3, "refreshed": 2, "failed": 1, "skipped": 0 })
    );
    assert!(on.is_new("sp-1") && on.is_new("sp-3") && !on.is_new("bad-2"));
    // The one that failed is claimed for the interval, and not asked again.
    let done = on.run(|| true).await.unwrap();
    assert_eq!(
        done,
        json!({ "due": 1, "refreshed": 0, "failed": 0, "skipped": 1 })
    );
    assert_eq!(on.fetched.load(Ordering::SeqCst), 3);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_service_provider_is_refreshed_by_itself() {
    each_by_itself(false).await;
    each_by_itself(true).await;
}

/// The run is taken away while the second document is on its way: the first
/// stays, the second is not written, the third is not asked for.
async fn taken_away(atomic: bool) {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let on = On::start(
        atomic,
        Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .await;
    let names = ["sp-1", "sp-2", "sp-3"];
    for name in names {
        on.stale(name);
    }
    let no = on.run(move || asked.load(Ordering::SeqCst) < 2).await;
    assert!(no.unwrap_err().contains("no longer owns"));
    assert_eq!(on.fetched.load(Ordering::SeqCst), 2);
    let new = names.iter().filter(|name| on.is_new(name)).count();
    assert_eq!(new, 1);
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_is_taken_away_stops_at_the_next_step() {
    taken_away(false).await;
    taken_away(true).await;
}

/// Two nodes that both think the run is theirs fetch each document once.
async fn two_at_once(atomic: bool) {
    let on = On::start(atomic, Arc::new(|_| {})).await;
    for n in 0..6 {
        on.stale(&format!("sp-{n}"));
    }
    let (one, two) = tokio::join!(on.run(|| true), on.run(|| true));
    let (one, two) = (one.unwrap(), two.unwrap());
    let of =
        |name: &str| one[name].as_u64().unwrap() + two[name].as_u64().unwrap();
    assert_eq!((of("refreshed"), of("failed")), (6, 0));
    assert_eq!(on.fetched.load(Ordering::SeqCst), 6);
    assert!((0..6).all(|n| on.is_new(&format!("sp-{n}"))));
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_runs_at_once_refresh_each_once() {
    two_at_once(false).await;
    two_at_once(true).await;
}

/// Nothing is held while a publisher takes its time: the directory takes
/// another act meanwhile.
async fn others_go_on(atomic: bool) {
    let (came, wait) = (Arc::new(AtomicUsize::new(0)), Duration::from_secs(3));
    let count = came.clone();
    let on = On::start(
        atomic,
        Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(wait);
        }),
    )
    .await;
    on.stale("sp-1");
    let act = async {
        while came.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let begun = std::time::Instant::now();
        drop(on.stack.admin.serial.lock().await);
        begun.elapsed()
    };
    let act = tokio::time::timeout(Duration::from_secs(20), act);
    let (done, took) = tokio::join!(on.run(|| true), act);
    let took = took.unwrap();
    assert_eq!(done.unwrap()["refreshed"], 1);
    assert!(took < wait / 2, "{took:?}");
    on.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_publisher_holds_nobody_up() {
    others_go_on(false).await;
    others_go_on(true).await;
}
