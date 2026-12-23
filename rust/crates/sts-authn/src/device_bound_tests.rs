// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What `tests/protocol/sts_device_bound_sessions.js` cannot show from
//! outside: the values nobody sends back, a clock that moves, and two
//! registrations of one session at the same moment.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use super::*;

const NOW: i64 = 1_800_000_000_000;

#[derive(Default)]
struct Rows(Mutex<Vec<Value>>);

impl AuditLog for Rows {
    fn audit(&self, row: &Value) {
        self.0.lock().unwrap().push(row.clone());
    }
}

struct World {
    bound: DeviceBound,
    now: Arc<AtomicI64>,
    rows: Arc<Rows>,
}

fn world(more: Value) -> World {
    let mut operator = json!({
        "authn.deviceBoundSessions": true,
        "global.https": true,
    });
    for (key, value) in more.as_object().unwrap() {
        operator[key] = value.clone();
    }
    let settings = Arc::new(Settings::new(operator, Default::default()));
    let now = Arc::new(AtomicI64::new(NOW));
    let clock = now.clone();
    let rows = Arc::new(Rows::default());
    let bound = DeviceBound::new(Parts {
        mode: Mode::shared(settings.clone()),
        settings,
        audit: rows.clone(),
        secret: Arc::new(|| Ok("the cluster's own".to_string())),
        now_ms: Arc::new(move || clock.load(Ordering::SeqCst)),
        siblings: Arc::new(|| {
            [
                "https://debugger.example.com:9000",
                "idp.example.com",
                "other.example.org",
                "deep.one.example.com",
                "https://debugger.example.com",
            ]
            .map(String::from)
            .to_vec()
        }),
    });
    World { bound, now, rows }
}

fn session(binding: Value) -> Value {
    json!({ "id": "s1", "authenticated": true, "dbsc": binding,
            "expires": NOW + 3_600_000, "user": { "username": "ann" } })
}

fn bound_to(id: &str, jkt: &str) -> Value {
    session(json!({ "id": id, "jkt": jkt, "alg": "ES256" }))
}

fn with_cookie(line: &str) -> Request {
    Request {
        cookie: format!("a=b; {}", line.split(';').next().unwrap()),
        ..Request::default()
    }
}

#[test]
fn a_bound_cookie_is_one_bindings_and_runs_out() {
    let w = world(json!({}));
    let mine = bound_to("one", "key");
    let line = w.bound.bound_cookie(&mine, "").unwrap();
    assert!(line.contains("; Max-Age=600; Path=/; Secure; HttpOnly"));
    let request = with_cookie(&line);
    assert!(w.bound.honours(&mine, Some(&request)));
    assert!(!w.bound.honours(&mine, None));
    assert!(!w.bound.honours(&bound_to("two", "key"), Some(&request)));
    assert!(!w.bound.honours(&bound_to("one", "other"), Some(&request)));
    // A zero in front is the same instant and another value.
    let padded = Request {
        cookie: request.cookie.replace("bound=", "bound=0"),
        ..Request::default()
    };
    assert!(!w.bound.honours(&mine, Some(&padded)));
    w.now.fetch_add(600_000, Ordering::SeqCst);
    assert!(!w.bound.honours(&mine, Some(&request)));
}

#[test]
fn a_cookie_never_outlives_its_session() {
    let w = world(json!({}));
    let mut mine = bound_to("one", "key");
    mine["expires"] = json!(NOW + 30_000);
    let line = w.bound.bound_cookie(&mine, "").unwrap();
    assert!(line.contains("; Max-Age=30; "), "{line}");
}

#[test]
fn a_challenge_is_for_one_act_of_one_session() {
    let w = world(json!({}));
    let made = w.bound.mint(Act::Refresh, "s1", "one").unwrap();
    let is = |act, sid, id| w.bound.challenge_is(&made, act, sid, id);
    assert_eq!(is(Act::Refresh, "s1", "one"), "ok");
    assert_eq!(is(Act::Register, "s1", "one"), "foreign");
    assert_eq!(is(Act::Refresh, "s2", "one"), "foreign");
    assert_eq!(is(Act::Refresh, "s1", "two"), "foreign");
    // The cookie's ten minutes, and the grace after them.
    w.now.fetch_add(719_000, Ordering::SeqCst);
    assert_eq!(is(Act::Refresh, "s1", "one"), "ok");
    w.now.fetch_add(1_000, Ordering::SeqCst);
    assert_eq!(is(Act::Refresh, "s1", "one"), "expired");
}

#[test]
fn a_site_leaves_out_the_other_hosts_below_it() {
    let w = world(json!({ "authn.deviceBoundIncludeSite": true }));
    let excluded: Vec<Value> = w
        .bound
        .exclusions("idp.example.com:8443")
        .into_iter()
        .map(|one| one["domain"].clone())
        .collect();
    assert_eq!(
        excluded,
        [json!("debugger.example.com"), json!("deep.one.example.com")]
    );
    let attributes = w.bound.attributes("idp.example.com:8443");
    assert!(attributes.starts_with("Path=/; Domain=example.com; Secure"));
    for host in ["localhost:8443", "192.0.2.1", "[2001:db8::1]:8443"] {
        assert!(!w.bound.attributes(host).contains("Domain"), "{host}");
        assert!(w.bound.exclusions(host).is_empty());
    }
    let named = world(json!({ "authn.deviceBoundIncludeSite": true,
                              "webauthn.rpId": "example.co.uk" }));
    let attributes = named.bound.attributes("idp.example.co.uk");
    assert!(attributes.contains("Domain=example.co.uk;"), "{attributes}");
}

#[test]
fn a_skip_is_kept_once_and_never_unbinds() {
    let w = world(json!({}));
    let request = Request {
        skipped: "unreachable;session_identifier=\"x\", quota_exceeded".into(),
        ..Request::default()
    };
    let fresh = session(json!({ "offeredAt": NOW }));
    let kept = w.bound.note_skipped(&fresh, Some(&request)).unwrap();
    assert_eq!(
        kept["skippedReasons"],
        json!(["unreachable", "quota_exceeded"])
    );
    assert_eq!(kept["skippedIds"], json!(["x", ""]));
    assert_eq!(kept["offeredAt"], json!(NOW));
    let again = session(kept);
    assert_eq!(w.bound.binding_of(&again)["fact"], "skipped");
    assert_eq!(w.bound.note_skipped(&again, Some(&request)), None);
    let bound = bound_to("one", "key");
    assert_eq!(w.bound.note_skipped(&bound, Some(&request)), None);
    assert_eq!(w.rows.0.lock().unwrap().len(), 1);
}

#[test]
fn an_offer_waits_for_as_long_as_it_is_told_to() {
    let w = world(json!({}));
    let offered = w.bound.offer(&session(Value::Null)).unwrap();
    let held = session(offered);
    assert_eq!(w.bound.offer(&held), None, "a second offer moves nothing");
    let fact = || w.bound.binding_of(&held)["fact"].clone();
    w.now.fetch_add(60_000, Ordering::SeqCst);
    assert_eq!(fact(), "pending");
    w.now.fetch_add(1, Ordering::SeqCst);
    assert_eq!(fact(), "timedout");
}

#[test]
fn of_two_registrations_one_binds_the_session() {
    let w = world(json!({}));
    let proof = |x: &str| Proof {
        raw: String::new(),
        header: json!({ "alg": "ES256", "jwk": { "kty": "EC",
            "crv": "P-256", "x": x, "y": "y", "use": "sig" } }),
        jti: String::new(),
    };
    let row = Mutex::new(obj(&session(json!({ "offeredAt": NOW - 5 }))));
    let keep = |_: &str, edit: &dyn Fn(&Object) -> Option<Value>| {
        let mut row = row.lock().unwrap();
        let binding = edit(&row)?;
        row.insert("dbsc".into(), binding);
        Some(Value::Object(row.clone()))
    };
    // Both had read the session before either was bound.
    let read = Value::Object(row.lock().unwrap().clone());
    let bind = |x: &str| {
        let arrival = Arrival::default();
        let (act, read) = (Act::Register, read.clone());
        w.bound
            .spent(act, &arrival, read, &proof(x), Spent::Ok, &keep)
    };
    let (first, second) = (bind("one"), bind("two"));
    assert_eq!((first.status, second.status), (200, 409));
    let kept = row.lock().unwrap()["dbsc"].clone();
    assert_eq!(kept["jwk"]["x"], "one");
    assert_eq!(kept["jwk"].get("use"), None, "the public members alone");
    assert_eq!(kept["offeredAt"], json!(NOW - 5));
    assert_eq!(first.body["session_identifier"], kept["id"]);
}

fn obj(value: &Value) -> Object {
    value.as_object().unwrap().clone()
}
