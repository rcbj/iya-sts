// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Streams changed by many at once, on a store that runs a change again
//! when another got in first; and the rules asked for twice.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use std::sync::Mutex;

use common::{plain_world, s, together, Optimistic, TestWorld};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::Object;
use sts_ssf::events::{CAEP_PREFIX, SSF_PREFIX};
use sts_ssf::owner::{Reach, Receiver, ReceiverApp, Receivers};
use sts_ssf::ports::World;
use sts_ssf::push::{PushGate, PushResult, Turn};
use sts_ssf::queue::{self, Entry};
use sts_ssf::register::{Payload, StoreError};
use sts_ssf::set::{SetSigner, Signing};
use sts_ssf::streams::{
    self, Asker, Rules, StreamStore, StreamUnit, DELIVERY_POLL, DELIVERY_PUSH,
};
use sts_ssf::transmit::{self, Desk, Event, Placed, Prepared, Probe};

struct Everyone;

impl Reach for Everyone {
    fn local_subject(&self, _sub: &str) -> String {
        String::new()
    }

    fn told_subject(&self, _client: &str, _sub: &str) -> Option<String> {
        None
    }

    fn subject_at(
        &self,
        client: &str,
        sub: &str,
        _session: &str,
    ) -> Result<String, StoreError> {
        if client == "broken" {
            return Err(StoreError("no sector".into()));
        }
        Ok(sub.to_string())
    }

    fn device_at(
        &self,
        _client: &str,
        device: &str,
    ) -> Result<String, StoreError> {
        Ok(device.to_string())
    }

    fn account_of(&self, _subject: &Json) -> String {
        String::new()
    }

    fn in_application_scope(&self, _r: &Object, _subject: &Json) -> bool {
        true
    }
}

struct AnyEndpoint;

impl streams::Endpoints for AnyEndpoint {
    fn problem(
        &self,
        _url: &str,
    ) -> Option<(sts_core::errors::ErrorCode, String)> {
        None
    }
}

fn world(more: Json) -> TestWorld {
    let mut settings = json!({
        "ssf.maxStreams": 3, "ssf.maxQueuedEvents": 500,
        "ssf.maxStreamLogEntries": 50, "ssf.deliveryMethods": "push,poll",
        "ssf.eventsSupported": "", "caep.eventsSupported": "",
        "risc.eventsSupported": "", "caep.enabled": true,
        "risc.enabled": true, "ssf.minVerificationInterval": 60,
        "ssf.streamStatusOnCreate": "enabled", "ssf.pollMaxEvents": 7,
        "ssf.defaultSubjects": "ALL", "ssf.personStreamsSelfOnly": true,
        "ssf.signingAlgorithm": "RS256", "ssf.deadStreamTimeoutS": 10,
        "ssf.deadLetterMaxPerStream": 1000, "ssf.maxSubjectsPerStream": 100,
        "ssf.pushTimeoutMs": 1000, "ssf.pushRetries": 1,
        "ssf.pushRetryDelayMs": 5, "ssf.verificationRateLimit": true,
        "ssf.pushConcurrency": 2, "ssf.pushBacklog": 3,
        "ssf.inactivityTimeoutS": 0, "ssf.personStreamInactivityTimeoutS": 0
    });
    for (name, one) in more.as_object().unwrap() {
        settings[name] = one.clone();
    }
    plain_world(settings)
}

fn rp(name: &str) -> Receiver {
    Receiver {
        principal: name.into(),
        ..Receiver::default()
    }
}

fn rules<'a>(world: World<'a>, owner: &'a Receiver) -> Rules<'a> {
    Rules {
        world,
        reach: &Everyone,
        endpoints: &AnyEndpoint,
        issuer: "https://idp.example",
        owner,
    }
}

fn stream(world: World<'_>, owner: &Receiver, method: &str) -> StreamUnit {
    let mut delivery = json!({ "method": method });
    if method == DELIVERY_PUSH {
        delivery["endpoint_url"] = "https://rp.example/push".into();
        delivery["authorization_header"] = "Bearer very-secret".into();
    }
    let asked = json!({ "delivery": delivery });
    let rules = rules(world, owner);
    StreamUnit {
        record: streams::create_stream(rules, &Asker::default(), &asked, 0)
            .ok(),
        ..StreamUnit::default()
    }
}

fn revoked(sub: &str) -> Event {
    let subject = json!({ "format": "iss_sub", "iss": "https://idp.example",
                "sub": sub });
    Event {
        uri: format!("{CAEP_PREFIX}session-revoked"),
        payload: Payload::default(),
        subject: Some(subject),
        ..Event::default()
    }
}

/// An event ready to be placed, with a `jti` of its own.
fn ready(
    world: World<'_>,
    owner: &Receiver,
    unit: &StreamUnit,
    n: usize,
) -> Prepared {
    let record = unit.record.as_ref().unwrap();
    let issuer = "https://idp.example";
    let event = revoked("alice");
    let made =
        transmit::prepare(world, &Everyone, owner, issuer, record, &event);
    let mut made = made.unwrap().unwrap();
    made.claims
        .insert("jti".into(), format!("jti-{n:03}").into());
    made
}

fn failure() -> PushResult {
    PushResult {
        why: "no answer".into(),
        ..PushResult::default()
    }
}

/// One change with an answer.
fn on<T>(
    held: &Optimistic<StreamUnit>,
    mut work: impl FnMut(&mut StreamUnit) -> T,
) -> T {
    let mut out = None;
    held.change(&mut |unit| out = Some(work(unit)));
    out.unwrap()
}

#[test]
fn an_event_is_queued_or_refused_while_a_stream_is_disabled() {
    let (w, owner) = (world(json!({})), rp("rp"));
    for _ in 0..20 {
        let unit = stream(w.world(), &owner, DELIVERY_POLL);
        let all: Vec<Prepared> = (0..15)
            .map(|n| ready(w.world(), &owner, &unit, n))
            .collect();
        let held = Optimistic::new(unit);
        let placed = together(16, |i| {
            if i == 15 {
                on(&held, |unit| {
                    let id = "x";
                    streams::set_status(w.world(), unit, id, "disabled", "")
                        .unwrap();
                });
                return None;
            }
            let ready = &all[i];
            Some(on(&held, |unit| {
                transmit::place(
                    w.world(),
                    &Everyone,
                    &owner,
                    unit,
                    ready,
                    "token",
                )
            }))
        });
        let unit = held.read();
        assert!(unit.queue.is_empty(), "a disabled stream kept an event");
        let ok = placed.iter().flatten().filter(|p| p.is_ok()).count();
        for no in placed.iter().flatten().filter_map(|p| p.as_ref().err()) {
            assert_eq!(no.code, codes::STS_SSF_0030);
        }
        let queued = &unit.record.unwrap()["counters"]["queued"];
        assert_eq!(queued.as_f64(), Some(ok as f64));
    }
}

#[test]
fn every_event_is_acknowledged_once_whoever_polls() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let mut unit = stream(w.world(), &owner, DELIVERY_POLL);
    for n in 0..100 {
        let one = ready(w.world(), &owner, &unit, n);
        let out = transmit::place(
            w.world(),
            &Everyone,
            &owner,
            &mut unit,
            &one,
            &format!("token-{n}"),
        );
        assert_eq!(out, Ok(Placed::Queued));
    }
    let held = Optimistic::new(unit);
    let seen = Mutex::new(std::collections::BTreeSet::new());
    together(12, |_| {
        let mut ack: Vec<String> = Vec::new();
        loop {
            let asked = json!({ "ack": ack });
            let got =
                on(&held, |unit| queue::poll(w.world(), &owner, unit, &asked));
            ack = got.sets.keys().cloned().collect();
            seen.lock().unwrap().extend(ack.iter().cloned());
            if ack.is_empty() {
                break;
            }
        }
    });
    let unit = held.read();
    assert_eq!(seen.lock().unwrap().len(), 100, "an event was lost");
    assert!(unit.queue.is_empty());
    let counters = &unit.record.unwrap()["counters"];
    assert_eq!(counters["acknowledged"].as_f64(), Some(100.0));
    assert_eq!(counters["delivered"].as_f64(), Some(100.0));
}

#[test]
fn many_failures_declare_a_stream_dead_once_and_lose_nothing() {
    let (mut w, owner) = (world(json!({})), rp("rp"));
    let mut unit = stream(w.world(), &owner, DELIVERY_PUSH);
    let mut jobs = Vec::new();
    for n in 0..16 {
        let one = ready(w.world(), &owner, &unit, n);
        let placed = transmit::place(
            w.world(),
            &Everyone,
            &owner,
            &mut unit,
            &one,
            "token",
        );
        let Ok(Placed::Push(job)) = placed else {
            panic!("{placed:?}");
        };
        assert!(!format!("{job:?}").contains("very-secret"));
        jobs.push(job);
    }
    let first = queue::note_push_failure(w.world(), &owner, &mut unit, "x");
    assert_eq!(first, None);
    w.now_ms += 11_000;
    let held = Optimistic::new(unit);
    let done = together(16, |i| {
        on(&held, |unit| {
            transmit::settle(w.world(), &owner, unit, &jobs[i], &failure())
        })
    });
    let dead = done.iter().filter(|d| d.declared_dead.is_some()).count();
    assert_eq!(dead, 1);
    let unit = held.read();
    assert!(unit.queue.is_empty());
    assert_eq!(unit.letters.len(), 16, "an event was lost");

    // The probe is one node's.
    w.now_ms += 11_000;
    let probes = together(8, |_| {
        on(&held, |unit| transmit::probe(w.world(), &owner, unit))
    });
    let taken: Vec<&Probe> =
        probes.iter().filter(|p| **p != Probe::NotDue).collect();
    assert_eq!(taken.len(), 1);
    let Probe::Push(job) = taken[0] else {
        panic!("{:?}", taken[0]);
    };
    let ok = PushResult {
        ok: true,
        ..PushResult::default()
    };
    let revived = together(4, |_| {
        on(&held, |unit| {
            transmit::settle_probe(w.world(), unit, &job.entry.jti, &ok)
        })
    });
    assert_eq!(revived.iter().filter(|r| **r).count(), 1);
    assert_eq!(held.read().letters.len(), 15);
}

struct Store {
    rows: Optimistic<Vec<Object>>,
    unit: Optimistic<StreamUnit>,
}

impl StreamStore for Store {
    fn change(
        &self,
        _stream_id: &str,
        work: &mut dyn FnMut(&mut StreamUnit),
    ) -> Result<(), StoreError> {
        self.unit.change(work);
        Ok(())
    }

    fn create(
        &self,
        _principal: &str,
        work: &mut dyn FnMut(usize) -> Option<Object>,
    ) -> Result<(), StoreError> {
        self.rows.change(&mut |rows| {
            if let Some(row) = work(rows.len()) {
                rows.push(row);
            }
        });
        Ok(())
    }

    fn records(&self) -> Result<Vec<Object>, StoreError> {
        Ok(self.rows.read())
    }
}

fn store(unit: StreamUnit) -> Store {
    Store {
        rows: Optimistic::new(Vec::new()),
        unit: Optimistic::new(unit),
    }
}

#[test]
fn the_limit_of_streams_holds_however_many_ask() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let store = store(StreamUnit::default());
    let made = together(16, |_| {
        let mut out = None;
        store
            .create("rp", &mut |held| {
                let made = streams::create_stream(
                    rules(w.world(), &owner),
                    &Asker::default(),
                    &json!({}),
                    held,
                );
                out = Some(made.clone());
                made.ok()
            })
            .unwrap();
        out.unwrap()
    });
    assert_eq!(store.records().unwrap().len(), 3);
    assert_eq!(made.iter().filter(|m| m.is_ok()).count(), 3);
    for no in made.iter().filter_map(|m| m.as_ref().err()) {
        assert_eq!(no.code, codes::STS_SSF_0101);
    }
}

#[test]
fn one_verification_is_sent_in_an_interval() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let held = Optimistic::new(stream(w.world(), &owner, DELIVERY_POLL));
    let asked = together(12, |_| {
        on(&held, |unit| {
            let record = unit.record.as_mut().unwrap();
            streams::ask_verification(w.world(), record)
        })
    });
    assert_eq!(asked.iter().filter(|a| a.is_ok()).count(), 1);
    for no in asked.iter().filter_map(|a| a.as_ref().err()) {
        assert_eq!(no.code, codes::STS_SSF_0019);
        assert_eq!(no.retry_after_s, Some(60));
    }
}

#[test]
fn what_a_stream_may_carry_is_asked_again_after_signing() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let place = |unit: &mut StreamUnit, owner: &Receiver, one: &Prepared| {
        transmit::place(w.world(), &Everyone, owner, unit, one, "token")
            .map_err(|no| no.code)
    };
    let mut unit = stream(w.world(), &owner, DELIVERY_POLL);
    let one = ready(w.world(), &owner, &unit, 1);
    // Somebody else is named meanwhile, so alice is not covered now.
    let bob = revoked("bob").subject.unwrap();
    streams::add_subject(
        rules(w.world(), &owner),
        &mut unit,
        "x",
        &bob,
        true,
        &[],
    )
    .unwrap();
    assert_eq!(place(&mut unit, &owner, &one), Err(codes::STS_SSF_0029));
    // The application's types are narrowed meanwhile.
    let mut unit = stream(w.world(), &owner, DELIVERY_POLL);
    let narrowed = Receiver {
        app: Some(ReceiverApp {
            allowed_events: vec!["risc".into()],
            ..ReceiverApp::default()
        }),
        ..owner.clone()
    };
    assert_eq!(place(&mut unit, &narrowed, &one), Err(codes::STS_SSF_0081));
    // The stream is deleted meanwhile.
    let mut gone = StreamUnit::default();
    assert_eq!(place(&mut gone, &owner, &one), Err(codes::STS_SSF_0030));
    assert!(unit.queue.is_empty() && gone.queue.is_empty());
}

struct Signer(bool);

impl SetSigner for Signer {
    fn usable_algorithm(&self, asked: &str) -> String {
        asked.to_string()
    }

    fn sign<'a>(&'a self, claims: &'a Object, _alg: &'a str) -> Signing<'a> {
        Box::pin(async move {
            if self.0 {
                Ok(format!("signed-{}", s(&claims["jti"])))
            } else {
                Err("no key".into())
            }
        })
    }
}

struct Register(bool);

impl Receivers for Register {
    fn application(
        &self,
        _principal: &str,
    ) -> Result<Option<ReceiverApp>, StoreError> {
        if self.0 {
            Ok(None)
        } else {
            Err(StoreError("the register is away".into()))
        }
    }
}

#[tokio::test]
async fn nothing_is_queued_where_a_step_fails() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let broken = rp("broken");
    for (reads, signs, who) in [
        (true, true, &owner),
        (false, true, &owner),
        (true, false, &owner),
        (true, true, &broken),
    ] {
        let unit = stream(w.world(), who, DELIVERY_POLL);
        let record = unit.record.clone().unwrap();
        let store = store(unit);
        let desk = Desk {
            world: w.world(),
            reach: &Everyone,
            receivers: &Register(reads),
            store: &store,
            signer: &Signer(signs),
            issuer: "https://idp.example",
        };
        let sent = transmit::transmit(&desk, &record, &revoked("alice")).await;
        let queued = store.unit.read().queue.len();
        match (reads, signs, who.principal.as_str()) {
            (true, true, "rp") => {
                assert_eq!(sent.unwrap().unwrap().placed, Placed::Queued);
                assert_eq!(queued, 1);
            }
            (true, false, _) => {
                let no = sent.unwrap().unwrap_err();
                assert_eq!(no.code, codes::STS_SSF_0031);
                assert_eq!(queued, 0);
            }
            _ => {
                assert!(sent.is_err(), "it was sent without an answer");
                assert_eq!(queued, 0);
            }
        }
    }
}

#[test]
fn a_receiver_is_never_shown_the_credential_it_gave() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let mut unit = stream(w.world(), &owner, DELIVERY_PUSH);
    let shown = |unit: &StreamUnit| {
        let record = unit.record.as_ref().unwrap();
        json!(streams::configuration(w.world(), &owner, record, ""))
    };
    assert!(!shown(&unit).to_string().contains("very-secret"));
    // Given back as it was read, the endpoint keeps its credential; another
    // endpoint is not sent it.
    let held = |unit: &StreamUnit| {
        unit.record.as_ref().unwrap()["delivery"]["authorization_header"]
            .clone()
    };
    let put = |unit: &mut StreamUnit, body: &Json| {
        let rules = rules(w.world(), &owner);
        streams::update_stream(rules, unit, "x", body, true).unwrap();
    };
    let mut body = json!({ "delivery": shown(&unit)["delivery"] });
    put(&mut unit, &body);
    assert_eq!(held(&unit), "Bearer very-secret");
    body["delivery"]["endpoint_url"] = "https://other.example/".into();
    put(&mut unit, &body);
    assert_eq!(held(&unit), "");
}

#[test]
fn an_event_whose_push_never_ran_is_still_there() {
    let (w, owner) = (world(json!({})), rp("rp"));
    let mut unit = stream(w.world(), &owner, DELIVERY_PUSH);
    for n in 0..3 {
        let entry = Entry::new(
            ready(w.world(), &owner, &unit, n).claims,
            format!("token-{n}"),
        );
        assert!(queue::enqueue(w.world(), &owner, &mut unit, &entry));
    }
    let ok = PushResult {
        ok: true,
        ..PushResult::default()
    };
    let mut order = Vec::new();
    while let Some(job) = transmit::next_held(w.world(), &owner, &mut unit) {
        order.push(job.entry.token.clone());
        transmit::settle(w.world(), &owner, &mut unit, &job, &ok);
    }
    assert_eq!(order, ["token-0", "token-1", "token-2"]);
    let verification = format!("{SSF_PREFIX}verification");
    assert!(sts_ssf::events::by_uri(&verification).is_some());
}

#[test]
fn receivers_take_turns_for_a_slot() {
    let w = world(json!({}));
    let gate = PushGate::default();
    let ask = |to: &str| gate.ask(w.world(), to);
    assert_eq!((ask("a"), ask("a")), (Turn::Go, Turn::Go));
    let slow: Vec<Turn> = (0..3).map(|_| ask("a")).collect();
    assert_eq!(slow, [Turn::Wait(1), Turn::Wait(2), Turn::Wait(3)]);
    assert_eq!(ask("a"), Turn::Full { waiting: 3 });
    assert_eq!(ask("b"), Turn::Wait(4));
    let turns: Vec<u64> = (0..4).flat_map(|_| gate.done(w.world())).collect();
    assert_eq!(turns, [1, 4, 2, 3]);

    // However many ask at once, no more than two run.
    let gate = PushGate::default();
    let w = world(json!({ "ssf.pushBacklog": 100 }));
    let turns = together(24, |i| gate.ask(w.world(), &format!("rp-{}", i % 3)));
    assert_eq!(turns.iter().filter(|t| **t == Turn::Go).count(), 2);
    let mut let_go = 0;
    while gate.state().0 > 0 {
        assert!(gate.state().0 <= 2);
        let_go += gate.done(w.world()).len();
    }
    assert_eq!(let_go, 22);
}
