// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The risk tables: the same questions of the process's own rows, of
//! PostgreSQL and of MariaDB, two nodes on each database. What the three
//! answer is one list of expectations, so a store that orders, rounds or
//! refuses differently is seen here.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sts_store::risk::address::range;
use sts_store::risk::budgets::{Spend, Spent};
use sts_store::risk::memory::MemoryRisk;
use sts_store::risk::*;
use sts_store::Driver;
use support::{Engine, Owner};

/// One store as one node sees it.
enum Node {
    Memory(Arc<MemoryRisk>),
    Database(Arc<dyn Driver>),
}

impl Node {
    fn tables(&self) -> &dyn RiskTables {
        match self {
            Node::Memory(rows) => rows.as_ref(),
            Node::Database(driver) => driver.risk().unwrap(),
        }
    }
}

async fn on_every_store(work: impl AsyncFn(&Node, &Node)) {
    let rows = Arc::new(MemoryRisk::default());
    work(&Node::Memory(rows.clone()), &Node::Memory(rows)).await;
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else { continue };
        let nodes = [engine.driver(&url), engine.driver(&url)];
        for one in &nodes {
            one.open().await.unwrap();
        }
        let [a, b] = nodes.map(Node::Database);
        work(&a, &b).await;
    }
}

/// A name no other run has used.
fn fresh(what: &str) -> String {
    format!("{what}-{}", sts_crypto::random::random_uuid().unwrap())
}

/// Now, in milliseconds. A load that has not moved for a while is given up,
/// whoever's it is: by a service that runs on the same database, and by
/// `a_version_is_loaded_activated_and_deleted`.
fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// When a load begins that no other test may give up.
fn later() -> i64 {
    now() + 3_600_000
}

fn version(of: &VersionName, fetched_at: i64) -> VersionRow {
    VersionRow {
        realm: of.realm.clone(),
        dataset: of.dataset.clone(),
        version: of.version.clone(),
        format: "ip-list".into(),
        provider: "somebody".into(),
        licence: "none".into(),
        source: "upload".into(),
        sha256: "00".into(),
        byte_count: 12,
        parameters: json!({ "category": "vpn" }),
        verification: "none".into(),
        published_at: 5,
        fetched_at,
        ..VersionRow::default()
    }
}

fn ended(state: &'static str, row_count: i64) -> Finished {
    Finished {
        state,
        row_count,
        loaded_at: 20,
        refusal: String::new(),
        error_code: String::new(),
        parameters: json!({ "skipped": 1 }),
    }
}

fn listed(text: &str, note: &str) -> ListRow {
    let (start, end) = range(text).unwrap();
    ListRow {
        start,
        end,
        category: "vpn".into(),
        note: note.into(),
    }
}

async fn note(on: &Node, of: &VersionName, address: &str) -> Option<String> {
    let at = address.parse().unwrap();
    let found = on.tables().lookup_range(RowKind::IpList, of, at).await;
    found.unwrap().map(|row| match row {
        RangeRow::IpList(row) => row.note,
        other => panic!("{other:?}"),
    })
}

/// A version is nobody's until it is activated, and one is in use at a time
/// however many nodes activate at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_is_loaded_activated_and_deleted() {
    on_every_store(async |a, b| {
        let dataset = fresh("list");
        let begun = now();
        let named = |version: &str| VersionName {
            realm: "acme".into(),
            dataset: dataset.clone(),
            version: version.into(),
        };
        let (one, two) = (named("one"), named("two"));
        let rows = Rows::IpList(vec![
            listed("192.0.2.0/24", "the /24"),
            listed("198.51.100.7", "one address"),
            listed("2001:db8::/32", "the /32"),
        ]);
        let (at, bt) = (a.tables(), b.tables());
        assert!(at
            .begin_version(&version(&one, begun + 10), false)
            .await
            .unwrap());
        assert!(
            !bt.begin_version(&version(&one, begun + 11), true)
                .await
                .unwrap(),
            "a name that is loading is taken"
        );
        assert_eq!(at.insert_rows(&one, &rows).await.unwrap(), 3);
        // A load says how far it is, on whichever node asks.
        assert!(at.touch_version(&one, begun + 15, 3).await.unwrap());
        let held = bt.list_versions("acme", &dataset).await.unwrap();
        assert_eq!(held[0].last_moved_at(), begun + 15);
        // Not ready, so not to be used.
        let early = bt.activate(&one, "iplist", 30, false).await.unwrap();
        assert!(!early.activated);
        assert_eq!(early.state, "loading");
        assert!(at.finish_version(&one, &ended("ready", 3)).await.unwrap());
        assert!(!at.touch_version(&one, begun + 16, 3).await.unwrap());

        let done = at.activate(&one, "iplist", 30, false).await.unwrap();
        assert!(done.activated && !done.unchanged && done.previous.is_empty());
        let same = bt.activate(&one, "iplist", 31, false).await.unwrap();
        assert!(same.activated && same.unchanged);

        for (address, wanted) in [
            ("192.0.2.200", Some("the /24")),
            ("::ffff:192.0.2.200", Some("the /24")),
            ("198.51.100.7", Some("one address")),
            ("198.51.100.8", None),
            ("203.0.113.1", None),
            ("2001:db8:ffff::1", Some("the /32")),
            ("2001:db9::1", None),
            ("::1", None),
            ("255.255.255.255", None),
        ] {
            let found = note(b, &one, address).await;
            assert_eq!(found.as_deref(), wanted, "{address}");
        }
        // The rows are the realm's.
        let other = VersionName {
            realm: "other".into(),
            ..one.clone()
        };
        assert_eq!(note(b, &other, "192.0.2.200").await, None);

        // The next version, activated by two nodes at once: once.
        at.begin_version(&version(&two, begun + 12), false)
            .await
            .unwrap();
        at.insert_rows(&two, &Rows::IpList(vec![listed("::/0", "all")]))
            .await
            .unwrap();
        at.finish_version(&two, &ended("ready", 1)).await.unwrap();
        let (x, y) = tokio::join!(
            at.activate(&two, "iplist", 40, false),
            bt.activate(&two, "iplist", 40, false)
        );
        let (x, y) = (x.unwrap(), y.unwrap());
        assert!(x.activated && y.activated);
        assert_ne!(x.unchanged, y.unchanged, "{x:?} {y:?}");
        let held = bt.list_versions("acme", &dataset).await.unwrap();
        let states: Vec<(&str, &str)> = held
            .iter()
            .map(|v| (v.version.as_str(), v.state.as_str()))
            .collect();
        assert_eq!(states, [("two", "active"), ("one", "superseded")]);
        assert_eq!(held[1].parameters["category"], "vpn");
        assert_eq!(held[1].parameters["skipped"], 1);
        assert_eq!(held[1].superseded_at, 40);
        let all = bt.list_datasets().await.unwrap();
        let row = all.iter().find(|d| d.dataset == dataset).unwrap();
        assert_eq!(row.active_version, "two");
        assert_eq!(row.previous_version, "one");

        // Rolled back, and the one before is in use again.
        let back = bt.activate(&one, "iplist", 50, false).await.unwrap();
        assert_eq!(back.previous, "two");

        // The rows of the active one are not deleted, and those of the
        // other are, a few at a time.
        assert!(!at.mark_rows_deleted(&one, 60).await.unwrap());
        for of in [&one, &two] {
            let kept = at.delete_rows(RowKind::IpList, of, 9).await.unwrap();
            assert_eq!(kept, 0, "one that can be activated keeps its rows");
        }
        assert!(at.mark_rows_deleted(&two, 60).await.unwrap());
        while at.delete_rows(RowKind::IpList, &two, 1).await.unwrap() > 0 {}
        assert_eq!(note(b, &two, "192.0.2.200").await, None);
        assert!(
            !bt.activate(&two, "iplist", 61, false)
                .await
                .unwrap()
                .activated
        );
        assert!(!bt
            .begin_version(&version(&two, begun + 13), false)
            .await
            .unwrap());
        assert!(bt
            .begin_version(&version(&two, begun + 13), true)
            .await
            .unwrap());

        // None in use.
        assert!(!at.deactivate(&two, 70).await.unwrap());
        assert!(at.deactivate(&one, 70).await.unwrap());
        assert!(!bt.deactivate(&one, 70).await.unwrap());
        let all = bt.list_datasets().await.unwrap();
        let row = all.iter().find(|d| d.dataset == dataset).unwrap();
        assert_eq!((row.active_version.as_str(), &*row.state), ("", "empty"));

        // A load whose process died.
        let gone = at.abandon_stalled(begun + 14, 80, "it died", "STS-X").await;
        assert!(gone.unwrap().contains(&two));
        let held = bt.list_versions("acme", &dataset).await.unwrap();
        assert_eq!(held[0].state, "refused");
        assert_eq!(held[0].refusal, "it died");
        assert_eq!(held[0].error_code, "STS-X");
    })
    .await;
}

/// A publisher's serial number only rises, whichever node loads first; and
/// a load another node gave up on does not end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_serial_is_not_activated() {
    on_every_store(async |a, b| {
        let dataset = fresh("mds");
        let (at, bt) = (a.tables(), b.tables());
        let mut names = Vec::new();
        for serial in [7, 9] {
            let of = VersionName {
                realm: String::new(),
                dataset: dataset.clone(),
                version: format!("no-{serial}"),
            };
            let row = VersionRow {
                parameters: json!({ "mdsNo": serial }),
                ..version(&of, later())
            };
            assert!(at.begin_version(&row, false).await.unwrap());
            assert!(at.finish_version(&of, &ended("ready", 1)).await.unwrap());
            assert!(!at
                .finish_version(&of, &ended("refused", 0))
                .await
                .unwrap());
            names.push(of);
        }
        let (old, new) = tokio::join!(
            at.activate(&names[0], "fido", 2, true),
            bt.activate(&names[1], "fido", 2, true)
        );
        assert!(new.unwrap().activated);
        let old = old.unwrap();
        assert!(old.activated || old.state == OLDER, "{old:?}");
        let again = at.activate(&names[0], "fido", 3, true).await.unwrap();
        assert!(!again.activated);
        assert_eq!((&*again.state, &*again.previous), (OLDER, "no-9"));
        let back = at.activate(&names[0], "fido", 3, false).await.unwrap();
        assert!(back.activated, "asked for by a person");
    })
    .await;
}

/// A batch larger than one statement of either engine, of the widest row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_networks_and_models_are_found() {
    on_every_store(async |a, b| {
        let of = VersionName {
            realm: String::new(),
            dataset: fresh("set"),
            version: "v".into(),
        };
        let place = |i: u32| GeoRow {
            start: std::net::Ipv4Addr::from(0x0a00_0000 + i * 4).into(),
            end: std::net::Ipv4Addr::from(0x0a00_0000 + i * 4 + 1).into(),
            location_id: i64::from(i),
            continent: "EU".into(),
            country: "FR".into(),
            subdivision: String::new(),
            city: "Orléans 🏰".into(),
            registered_country: String::new(),
            latitude: (i % 2 == 0).then_some(47.9),
            longitude: (i % 2 == 0).then_some(-1.25),
            accuracy_km: 20,
            anonymous_proxy: i % 2 == 0,
            satellite: false,
        };
        let rows: Vec<GeoRow> = (0..5000).map(place).collect();
        let (at, bt) = (a.tables(), b.tables());
        let rows = Rows::Geo(rows);
        assert_eq!(at.insert_rows(&of, &rows).await.unwrap(), 5000);
        assert_eq!(at.insert_rows(&of, &rows).await.unwrap(), 0, "again");
        let find = async |address: &str| {
            let address = address.parse().unwrap();
            bt.lookup_range(RowKind::Geo, &of, address).await.unwrap()
        };
        assert_eq!(find("10.0.0.5").await, Some(RangeRow::Geo(place(1))));
        assert_eq!(find("10.0.0.8").await, Some(RangeRow::Geo(place(2))));
        assert_eq!(find("10.0.0.10").await, None);

        let (start, end) = range("2001:db8::/32").unwrap();
        let network = AsnRow {
            start,
            end,
            asn: 4_200_000_000,
            as_org: "Example".into(),
            as_domain: "example.net".into(),
        };
        at.insert_rows(&of, &Rows::Asn(vec![network.clone()]))
            .await
            .unwrap();
        let address = "2001:db8::9".parse().unwrap();
        let found = bt.lookup_range(RowKind::Asn, &of, address).await.unwrap();
        assert_eq!(found, Some(RangeRow::Asn(network)));

        let model = FidoRow {
            key_kind: "aaguid".into(),
            key: "ABCD-01".into(),
            description: "a key".into(),
            latest_status: "REVOKED".into(),
            latest_status_at: 9,
            compromised: true,
            status_reports: json!([{ "status": "REVOKED" }]),
            metadata_statement: json!({ "a": { "b": [1, 2] } }),
            ..FidoRow::default()
        };
        at.insert_rows(&of, &Rows::Fido(vec![model.clone()]))
            .await
            .unwrap();
        let ask = async |kind: &str| {
            bt.lookup_fido(&of.dataset, "v", kind, "abcd-01")
                .await
                .unwrap()
        };
        let found = ask("aaguid").await.unwrap();
        assert_eq!(found.status_reports, model.status_reports);
        assert_eq!(found.metadata_statement, model.metadata_statement);
        assert!(found.compromised && found.latest_status_at == 9);
        assert_eq!(ask("aaid").await, None);
        at.begin_version(&version(&of, later()), false)
            .await
            .unwrap();
        assert!(at.mark_rows_deleted(&of, 2).await.unwrap());
        assert_eq!(at.delete_rows(RowKind::Fido, &of, 10).await.unwrap(), 1);
        assert_eq!(ask("aaguid").await, None);

        let acceptance = Acceptance {
            provider: of.dataset.clone(),
            terms_digest: "d".into(),
            terms_text: "the terms".into(),
            accepted_by: "alice".into(),
            accepted_via: "upload".into(),
            accepted_at: 7,
            ..Acceptance::default()
        };
        let id = at.record_acceptance(&acceptance).await.unwrap();
        assert!(!id.is_empty());
        let all = bt.list_acceptances().await.unwrap();
        let held = all.iter().find(|a| a.provider == of.dataset).unwrap();
        assert_eq!(*held, Acceptance { id, ..acceptance });
    })
    .await;
}

fn failure(realm: &str, at: i64, door: &str) -> FailureRow {
    FailureRow {
        realm: realm.into(),
        at,
        door: door.into(),
        subject: "s1".into(),
        name_hmac: "h".into(),
        address_sealed: "sealed".into(),
        address_prefix: "192.0.2.0/24".into(),
        asn: 64500,
        error_code: "STS-AUTHN-0001".into(),
        ..FailureRow::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failures_and_counts_are_every_node_s() {
    on_every_store(async |a, b| {
        let realm = &fresh("r")[..20];
        let (at, bt) = (a.tables(), b.tables());
        for (when, door) in [(100, "sign-in"), (200, "token"), (300, "sign-in")]
        {
            let id = at.record_failure(&failure(realm, when, door)).await;
            assert!(!id.unwrap().is_empty());
        }
        let ask = async |filter: FailureFilter| {
            let page = bt.list_failures(realm, &filter).await.unwrap();
            let when: Vec<i64> = page.rows.iter().map(|r| r.at).collect();
            (when, page.total)
        };
        let all = FailureFilter::default;
        assert_eq!(ask(all()).await, (vec![300, 200, 100], 3));
        let one = FailureFilter {
            since: 150,
            subject: "s1".into(),
            name_hmac: "h".into(),
            prefix: "192.0.2.0/24".into(),
            exclude_doors: vec!["token".into()],
            ..all()
        };
        assert_eq!(ask(one).await, (vec![300], 1));
        let page = FailureFilter {
            limit: 1,
            offset: 1,
            ..all()
        };
        assert_eq!(ask(page).await, (vec![200], 3));
        let other = FailureFilter {
            prefix: "198.51.100.0/24".into(),
            ..all()
        };
        assert_eq!(ask(other).await, (vec![], 0));

        // Forty sign-ins at once, half on each node, each counting the same
        // values in an order of its own: none is lost.
        let moves: Vec<Move> = ["ua:Firefox", "ua:Chrome", "asn:1", "asn_2"]
            .iter()
            .map(|value| Move {
                subject: "s1".into(),
                feature: "f".into(),
                value: (*value).into(),
            })
            .collect();
        let count = async |i: usize| {
            let mut moves = moves.clone();
            moves.rotate_left(i % 4);
            let on = if i % 2 == 0 { at } else { bt };
            on.increment_counts(realm, &moves, 500).await.unwrap();
        };
        let mut many = Vec::new();
        for i in 0..40 {
            many.push(Box::pin(count(i)));
        }
        futures_all(many).await;
        let of = |value: &str| FeatureValue {
            feature: "f".into(),
            value: value.into(),
        };
        let asked = [of("ua:Firefox"), of("asn_2"), of("never")];
        let mut held = bt.feature_counts(realm, "s1", &asked).await.unwrap();
        held.sort();
        assert_eq!(held, [(of("asn_2"), 40), (of("ua:Firefox"), 40)]);
        // The text a value begins with is that text and no pattern.
        let asked = [of(""), of("ua:"), of("asn_"), of("a%")];
        let held = bt.distinct_values(realm, "s1", &asked).await.unwrap();
        assert_eq!(held, [4, 2, 1, 0]);
        let none = bt.distinct_values(realm, "nobody", &asked).await;
        assert_eq!(none.unwrap(), [0, 0, 0, 0]);
    })
    .await;
}

/// Runs them all at once.
async fn futures_all<F: Future<Output = ()>>(
    mut all: Vec<std::pin::Pin<Box<F>>>,
) {
    std::future::poll_fn(|cx| {
        all.retain_mut(|one| one.as_mut().poll(cx).is_pending());
        if all.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

fn assessed(realm: &str, id: &str, at: i64, score: f64) -> AssessmentRow {
    AssessmentRow {
        realm: realm.into(),
        id: id.into(),
        at,
        phase: "user".into(),
        door: "sign-in".into(),
        subject: "s1".into(),
        session_id: "sid-1".into(),
        address_sealed: "sealed".into(),
        address_prefix: "192.0.2.0/24".into(),
        asn: 64500,
        country: "FR".into(),
        city: "Paris".into(),
        latitude: Some(48.8),
        longitude: Some(2.4),
        ip_lists: vec!["vpn".into(), "tor".into()],
        ua_family: "Firefox".into(),
        backup_eligible: Some(true),
        datasets: json!({ "geo": "v1" }),
        signals: json!([{ "signal": "new-device" }, { "signal": "tor" }]),
        score,
        level: if score < 1.0 { "LOW" } else { "HIGH" }.into(),
        decision: "observe".into(),
        ..AssessmentRow::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assessment_is_kept_settled_and_counted() {
    on_every_store(async |a, b| {
        let realm = &fresh("r")[..20];
        let (at, bt) = (a.tables(), b.tables());
        let one = assessed(realm, "one", 3_600_000, 0.37);
        let two = AssessmentRow {
            subject: "s2".into(),
            session_id: "sid-2".into(),
            country: "BR".into(),
            city: "Recife".into(),
            phase: "session".into(),
            latitude: None,
            longitude: None,
            bot: true,
            ..assessed(realm, "two", 7_200_001, 12.5)
        };
        assert!(at.record_assessment(&one).await.unwrap());
        assert!(at.record_assessment(&two).await.unwrap());
        let all = AssessmentFilter::default;
        let page = bt.list_assessments(realm, &all()).await.unwrap();
        assert_eq!(page.total, 2);
        let read = &page.rows[1];
        assert_eq!((read.id.as_str(), read.score), ("one", 0.37));
        assert_eq!(read.address_prefix, "192.0.2.0/24");
        assert_eq!(read.address_sealed, "", "no reader is given it");
        assert_eq!(read.ip_lists, ["vpn", "tor"]);
        assert_eq!(read.signals, one.signals);
        assert_eq!(read.datasets, one.datasets);
        assert_eq!(
            (read.backup_eligible, read.backup_state),
            (Some(true), None)
        );
        let high = AssessmentFilter {
            level: "HIGH".into(),
            ..all()
        };
        let page = bt.list_assessments(realm, &high).await.unwrap();
        assert_eq!((page.total, page.rows[0].id.as_str()), (1, "two"));

        // The policy's answer, and the session it made; then what a later
        // look learned; then the person's own word, once.
        let settled = Settled {
            realm: realm.into(),
            id: "one".into(),
            decision: "deny".into(),
            session_id: "sid-9".into(),
            ..Settled::default()
        };
        assert!(bt.settle_assessment(&settled).await.unwrap());
        let more = AssessmentRow {
            signals: json!([{ "signal": "tor" }]),
            score: 0.5,
            ..one.clone()
        };
        assert!(bt.amend_assessment(&more).await.unwrap());
        let (x, y) = tokio::join!(
            at.set_feedback(realm, "one", "s1", "confirmed", 9),
            bt.set_feedback(realm, "one", "s1", "denied", 9)
        );
        assert_ne!(x.unwrap(), y.unwrap(), "one word is kept");
        let not = at.set_feedback(realm, "two", "s1", "denied", 9).await;
        assert!(!not.unwrap(), "another person's");
        let mine = AssessmentFilter {
            subject: "s1".into(),
            ..all()
        };
        let read = &bt.list_assessments(realm, &mine).await.unwrap().rows[0];
        assert_eq!((&*read.decision, &*read.session_id), ("deny", "sid-9"));
        assert_eq!((read.score, &read.signals), (0.5, &more.signals));
        assert_eq!(read.feedback_at, 9);

        let m = bt.metrics(realm, 0, 3_600_000, &[0.5, 1.0]).await.unwrap();
        assert_eq!(
            (m.totals.total, m.totals.subjects, m.totals.bots),
            (2, 2, 1)
        );
        assert_eq!((m.totals.mean_score, m.totals.max_score), (6.5, 12.5));
        assert_eq!(m.quantiles, [Some(0.5), Some(12.5)]);
        let n = |k: &str, v: &str| {
            m.groups.iter().find(|g| g.k == k && g.v == v).map(|g| g.n)
        };
        assert_eq!(n("level", "LOW"), Some(1));
        assert_eq!(n("band", "0.1 – 1"), Some(1));
        assert_eq!(n("band", "10 – 100"), Some(1));
        assert_eq!(n("country", "FR"), Some(1));
        assert_eq!(n("signal", "tor"), Some(2));
        assert_eq!(n("signal-level", "tor\u{1}HIGH"), Some(1));
        assert_eq!(m.groups.iter().filter(|g| g.k == "feedback").count(), 1);
        let buckets: Vec<i64> = m.series.iter().map(|s| s.bucket).collect();
        assert_eq!(buckets, [3_600_000, 7_200_000]);
        let none = bt.metrics("nowhere", 0, 60_000, &[0.5]).await.unwrap();
        assert_eq!(
            (none.totals, none.quantiles),
            (Totals::default(), vec![None])
        );

        let mut ask = GeographyAsk {
            continents: vec![
                ("FR".into(), "EU".into()),
                ("BR".into(), "SA".into()),
            ],
            ..GeographyAsk::default()
        };
        let places = bt.geography(realm, &ask).await.unwrap();
        let count =
            |level: &str| places.iter().filter(|p| p.level == level).count();
        assert_eq!(
            ["world", "continent", "country", "city"].map(count),
            [1, 2, 2, 2]
        );
        let world = places.iter().find(|p| p.level == "world").unwrap();
        assert_eq!(
            (world.people, world.sign_ins, world.assessments),
            (2, 1, 2)
        );
        assert_eq!((world.latitude, world.last_at), (Some(48.8), 7_200_001));
        let paris = places.iter().find(|p| p.city == "Paris").unwrap();
        assert_eq!((&*paris.continent, &*paris.country), ("EU", "FR"));
        // The people signed in now, by the newest look at each session.
        ask.sessions = Some(vec!["sid-2".into()]);
        let places = bt.geography(realm, &ask).await.unwrap();
        assert!(places.iter().all(|p| p.people == 1 && p.country != "FR"));
        ask.sessions = Some(Vec::new());
        let places = bt.geography(realm, &ask).await.unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!((&*places[0].level, places[0].people), ("world", 0));
    })
    .await;
}

/// What is owed to a change is stored with the level and in no other way:
/// one for each level, until somebody settles it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_is_owed_with_its_level_until_it_is_settled() {
    on_every_store(async |a, b| {
        let realm = &fresh("o")[..20];
        let (at, bt) = (a.tables(), b.tables());
        let row = |level: &str, updated_at: i64| StandingRow {
            subject: "s1".into(),
            level: level.into(),
            updated_at,
            ..StandingRow::default()
        };
        let owed = |claim: &str, signal: &str| Owed {
            claim: claim.into(),
            username: "ann".into(),
            signals: vec![signal.into()],
            score: Some(1.5),
            ..Owed::default()
        };
        let mine = async || {
            let all = bt.owed_after((realm, ""), 10).await.unwrap();
            let mut all = all.into_iter().filter(|of| of.realm == realm);
            all.next().map(|of| of.changes).unwrap_or_default()
        };
        let stand = async |of: &dyn RiskTables, level, when, owed: &Owed| {
            let row = row(level, when);
            of.put_standing(realm, &row, Some(owed)).await.unwrap()
        };
        let one = owed("one", "tor");
        let first = stand(at, "MEDIUM", 10, &one).await;
        assert_eq!(first, Stood::default());
        let [held] = &mine().await[..] else {
            panic!("a first standing owes its change");
        };
        assert_eq!(
            (&*held.level, &*held.previous, held.at),
            ("MEDIUM", "", 10)
        );
        assert_eq!(
            (&held.signals[..], held.score),
            (&one.signals[..], Some(1.5))
        );
        // The same level again is no change.
        let same = owed("same", "x");
        let stood = stand(bt, "MEDIUM", 20, &same).await;
        assert_eq!(stood.earlier, std::slice::from_ref(held));
        assert_eq!(mine().await.len(), 1);
        // To HIGH, to nothing known, and to HIGH again.
        let two = owed("two", "guessed");
        assert_eq!(stand(at, "HIGH", 30, &two).await.before, "MEDIUM");
        let none = owed("none", "y");
        stand(at, "UNSCORED", 40, &none).await;
        let three = owed("three", "denied");
        stand(at, "HIGH", 50, &three).await;
        let all = mine().await;
        let claims: Vec<&str> = all.iter().map(|o| &*o.claim).collect();
        assert_eq!(claims, ["one", "three"], "one for each level");
        assert_eq!(all[1].signals, ["denied", "guessed"]);
        assert_eq!(all[1].previous, "", "from a level that says nothing");

        let high = ("HIGH", "three");
        let gone = bt.owed_step(realm, "s1", ("HIGH", "two"), OwedStep::Settle);
        assert!(!gone.await.unwrap(), "that one is part of the third");
        let (x, y) = tokio::join!(
            at.owed_step(realm, "s1", high, OwedStep::Reacted),
            bt.owed_step(realm, "s1", high, OwedStep::Reacted)
        );
        assert_ne!(x.unwrap(), y.unwrap(), "one of them says so");
        assert!(mine().await[1].reacted);
        for of in [high, ("MEDIUM", "one")] {
            let done = bt.owed_step(realm, "s1", of, OwedStep::Settle);
            assert!(done.await.unwrap());
        }
        assert!(mine().await.is_empty());
        let after = at.owed_step(realm, "s1", high, OwedStep::Claim("mail"));
        assert!(!after.await.unwrap(), "nothing is owed");

        // By pages, each from where the last ended.
        for n in 0..5 {
            let row = StandingRow {
                subject: format!("p{n}"),
                ..row("HIGH", 60)
            };
            at.put_standing(realm, &row, Some(&three)).await.unwrap();
        }
        let mut seen = Vec::new();
        let mut after = String::new();
        for _ in 0..3 {
            let page = bt.owed_after((realm, &after), 2).await.unwrap();
            let page = page.into_iter().filter(|of| of.realm == realm);
            seen.extend(page.map(|of| of.subject));
            after = seen.last().unwrap().clone();
        }
        assert_eq!(seen, ["p0", "p1", "p2", "p3", "p4"]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standing_moves_and_a_reaction_is_claimed_once() {
    on_every_store(async |a, b| {
        let realm = &fresh("r")[..20];
        let (at, bt) = (a.tables(), b.tables());
        let row = |level: &str, score: f64, updated_at: i64| StandingRow {
            subject: "s1".into(),
            score,
            level: level.into(),
            reason: "tor".into(),
            last_assessment: "one".into(),
            updated_at,
            ..StandingRow::default()
        };
        assert_eq!(bt.standing(realm, "s1").await.unwrap(), None);
        let high = ("HIGH", "one");
        let claim = OwedStep::Claim;
        let none = at.owed_step(realm, "s1", high, claim("mail"));
        assert!(!none.await.unwrap(), "nobody of that name");
        at.put_standing(realm, &row("LOW", 0.1, 10), None)
            .await
            .unwrap();
        bt.put_standing(realm, &row("LOW", 0.2, 20), None)
            .await
            .unwrap();
        let held = at.standing(realm, "s1").await.unwrap().unwrap();
        assert_eq!((held.score, held.crossed_at), (0.2, 10));
        let owed = Owed {
            claim: "one".into(),
            username: "ann".into(),
            earlier_only: true,
            ..Owed::default()
        };
        at.put_standing(realm, &row("HIGH", 12.5, 30), Some(&owed))
            .await
            .unwrap();
        let held = bt.standing(realm, "s1").await.unwrap().unwrap();
        assert_eq!(held.previous_level, "LOW");
        assert_eq!((held.crossed_at, held.updated_at), (30, 30));

        let (x, y) = tokio::join!(
            at.owed_step(realm, "s1", high, claim("mail")),
            bt.owed_step(realm, "s1", high, claim("mail"))
        );
        assert_ne!(x.unwrap(), y.unwrap(), "one of them reacts");
        assert!(bt.owed_step(realm, "s1", high, claim("ssf")).await.unwrap());
        let other = at.owed_step(realm, "s1", ("HIGH", "two"), claim("x"));
        assert!(!other.await.unwrap(), "that change is not owed");

        let calm = StandingRow {
            subject: "s2".into(),
            ..row("LOW", 0.1, 5)
        };
        at.put_standing(realm, &calm, None).await.unwrap();
        let page = bt.list_standings(realm, 1, 0).await.unwrap();
        assert_eq!((page.total, page.rows[0].subject.as_str()), (2, "s1"));
        let levels = bt.standing_levels(realm).await.unwrap();
        assert_eq!(
            levels.into_iter().collect::<Vec<_>>(),
            [("HIGH".to_string(), 1), ("LOW".to_string(), 1)]
        );

        let context = SessionContext {
            realm: realm.into(),
            session_id: "sid-1".into(),
            subject: "s1".into(),
            address_prefix: "192.0.2.0/24".into(),
            level: "LOW".into(),
            updated_at: 10,
            ..SessionContext::default()
        };
        at.put_session_context(&context).await.unwrap();
        bt.put_session_context(&context).await.unwrap();
        let gone = at.purge_history(History::Sessions, 11, 1_000).await;
        assert!(gone.unwrap() >= 1);
        for of in [History::Assessments, History::Counts, History::Failures] {
            at.purge_history(of, 1, 1_000).await.unwrap();
        }
    })
    .await;
}

/// Another node learns of an activation and of a standing that moved, and
/// of nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_node_is_told() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else { continue };
        let _turn = support::TURN.lock().await;
        let driver = engine.driver(&url);
        driver.open().await.unwrap();
        let log = driver.change_log().unwrap();
        let before = log.latest_change_seq().await.unwrap();
        let tables = driver.risk().unwrap();
        let of = VersionName {
            realm: String::new(),
            dataset: fresh("told"),
            version: "v".into(),
        };
        tables
            .begin_version(&version(&of, later()), false)
            .await
            .unwrap();
        tables
            .finish_version(&of, &ended("ready", 1))
            .await
            .unwrap();
        for _ in 0..2 {
            tables.activate(&of, "iplist", 2, false).await.unwrap();
        }
        let subject = fresh("s");
        for (level, at) in [("LOW", 1), ("LOW", 2), ("HIGH", 3)] {
            let row = StandingRow {
                subject: subject.clone(),
                level: level.into(),
                updated_at: at,
                ..StandingRow::default()
            };
            tables.put_standing("told", &row, None).await.unwrap();
        }
        let rows = log.changes_since(before, 1_000).await.unwrap();
        let told: Vec<(&str, &str)> = rows
            .iter()
            .filter(|r| r.key == of.dataset || r.key == subject)
            .map(|r| (r.kind.as_str(), r.realm.as_str()))
            .collect();
        assert_eq!(told, [(DATASET_CHANGE, ""), (STANDING_CHANGE, "told")]);
    }
}

/// One place in a budget of three, counted for a person and their realm.
/// `most` is the person's own limit.
fn place(realm: &str, who: &str, period: i64, most: i64) -> [Spend; 2] {
    let of = |key: &str, limit| Spend {
        scope: "a-test",
        realm: realm.to_string(),
        key: key.to_string(),
        period,
        amount: 10,
        count: 1,
        limit: Some(limit),
        expires_at: 4_102_444_800_000,
    };
    [of(who, (most, 9)), of("realm", (1000, 3))]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_budget_is_spent_whole_and_never_past_its_limit() {
    on_every_store(async |a, b| {
        let realm = fresh("budget");
        let (one, other) =
            (place(&realm, "x", 7, 1000), place(&realm, "y", 7, 1000));
        let mut spent = Vec::new();
        for _ in 0..3 {
            // Both nodes at once, for two people of one realm.
            let (first, second) =
                tokio::join!(a.tables().spend(&one), b.tables().spend(&other));
            spent.push(first.unwrap());
            spent.push(second.unwrap());
        }
        let had = spent.iter().filter(|s| matches!(s, Spent::All(_))).count();
        assert_eq!(had, 3, "{spent:?}");
        // The realm's limit, which is the second row, refused the rest.
        assert!(spent
            .iter()
            .all(|s| matches!(s, Spent::All(_) | Spent::Over(1))));

        // A refusal left nothing in the person's row: a period on, x may
        // have two places by their own limit, and not a third.
        let next = place(&realm, "x", 8, 25);
        // Each is told what the rows came to with it: x's and the realm's.
        let all = |n: i64| Spent::All(vec![(n * 10, n), (n * 10, n)]);
        assert_eq!(b.tables().spend(&next).await.unwrap(), all(1));
        assert_eq!(a.tables().spend(&next).await.unwrap(), all(2));
        assert_eq!(b.tables().spend(&next).await.unwrap(), Spent::Over(0));
        assert_eq!(a.tables().refund(&next).await.unwrap(), 2);
        assert_eq!(b.tables().spend(&next).await.unwrap(), all(2));

        // The period before is over: nothing is spent or given back in it.
        assert_eq!(a.tables().spend(&one).await.unwrap(), Spent::Over(0));
        assert_eq!(b.tables().refund(&one).await.unwrap(), 0);

        let mut gone = place(&fresh("gone"), "x", 1, 25);
        for spend in &mut gone {
            spend.expires_at = 1;
        }
        a.tables().spend(&gone).await.unwrap();
        let purged = b.tables().purge_budgets("a-test", &gone[0].realm);
        assert_eq!(purged.await.unwrap(), 2);
        let kept = a.tables().purge_budgets("a-test", &realm).await.unwrap();
        assert_eq!(kept, 0);
    })
    .await;
}

/// A budget whose end has passed.
fn over(realm: &str) -> Spend {
    let [one, _] = place(realm, "x", 1, 1000);
    Spend {
        expires_at: 1,
        ..one
    }
}

/// A purge that has found a row to delete, and waits for whoever holds it,
/// asks the row for its end again: extended meanwhile, it stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_budget_extended_while_it_is_purged_is_kept() {
    for engine in [Engine::Postgres, Engine::Mariadb] {
        let Some(url) = engine.url() else { continue };
        let driver = engine.driver(&url);
        driver.open().await.unwrap();
        let tables = driver.risk().unwrap();
        for extended in [true, false] {
            let realm = fresh("extended");
            let mut row = over(&realm);
            tables.spend(&[row.clone()]).await.unwrap();

            let holder = Owner::new(engine, &url).await;
            let to = if extended { 4_102_444_800_000_i64 } else { 2 };
            holder.run("BEGIN").await;
            holder
                .run(&format!(
                    "UPDATE sts_cluster_budgets SET expires_at = {to} WHERE \
                     realm = '{realm}'"
                ))
                .await;
            let mut purge = tables.purge_budgets("a-test", &realm);
            let early =
                tokio::time::timeout(Duration::from_millis(500), &mut purge);
            assert!(early.await.is_err(), "it did not wait for the row");
            holder.run("COMMIT").await;
            let gone = purge.await.unwrap();
            assert_eq!(gone, u64::from(!extended), "{realm}");

            // What was spent is still counted where the row was kept.
            row.expires_at = 4_102_444_800_000;
            let spent = tables.spend(&[row]).await.unwrap();
            let count = 1 + i64::from(extended);
            assert_eq!(spent, Spent::All(vec![(count * 10, count)]));
        }
    }
}

/// The same by a spend at one node and the purge at another: whichever is
/// first, what the spend was told is what the row holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_spend_that_extends_a_budget_is_not_purged() {
    on_every_store(async |a, b| {
        for n in 0..20 {
            let realm = fresh(&format!("race-{n}"));
            let mut row = over(&realm);
            a.tables().spend(&[row.clone()]).await.unwrap();
            row.expires_at = 4_102_444_800_000;
            let all = [row];
            let (spent, gone) = tokio::join!(
                a.tables().spend(&all),
                b.tables().purge_budgets("a-test", &realm)
            );
            let count = 2 - i64::try_from(gone.unwrap()).unwrap();
            let all_of = |n: i64| Spent::All(vec![(n * 10, n)]);
            assert_eq!(spent.unwrap(), all_of(count), "{realm}");
            let next = b.tables().spend(&all).await.unwrap();
            assert_eq!(next, all_of(count + 1), "{realm}");
        }
    })
    .await;
}
