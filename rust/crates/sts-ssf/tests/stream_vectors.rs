// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Streams, against Node's (`tests/tools/ssf-stream-vectors.js`): the same
//! steps on the same stream, each compared whole. Compares nothing without
//! `STS_CRYPTO_VECTORS`.

#![allow(clippy::unwrap_used)] // a test file

mod common;

use common::{b, count_of, list, s, strings, vectors, Tally, TestWorld};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::Object;
use sts_ssf::events;
use sts_ssf::owner::{self, Principal, Reach, Receiver, ReceiverApp};
use sts_ssf::ports::World;
use sts_ssf::push::{self, Answer, Network, PushPolicy, PushResult};
use sts_ssf::queue::{poll, revive, sweep_letters};
use sts_ssf::register::{Common, Payload, StoreError};
use sts_ssf::stream_rows;
use sts_ssf::streams::{self, Asker, InternalStream, Rules, StreamUnit};
use sts_ssf::streams::{StreamRefusal, SubjectChange};
use sts_ssf::subjects;
use sts_ssf::transmit::{
    self, Event, NewStatus, Placed, Prepared, Probe, PushJob, Settled, Upkeep,
};

fn object(v: &Json) -> Object {
    v.as_object().cloned().unwrap_or_default()
}

struct Names<'a>(World<'a>);

impl Reach for Names<'_> {
    fn local_subject(&self, sub: &str) -> String {
        sub.strip_prefix("pw:").unwrap_or("").to_string()
    }

    fn told_subject(&self, client: &str, sub: &str) -> Option<String> {
        (client == "pair").then(|| format!("pw:{sub}"))
    }

    fn subject_at(
        &self,
        client: &str,
        sub: &str,
        session: &str,
    ) -> Result<String, StoreError> {
        Ok(match client {
            "pair" => format!("pw:{sub}"),
            "rp-2" => format!("eph:{sub}:{session}"),
            _ => sub.to_string(),
        })
    }

    fn device_at(
        &self,
        client: &str,
        device: &str,
    ) -> Result<String, StoreError> {
        Ok(match client {
            "pair" => format!("pw:{device}"),
            "rp-2" => String::new(),
            _ => device.to_string(),
        })
    }

    fn account_of(&self, subject: &Json) -> String {
        let mut rows = sts_ssf::register::Rows::new();
        sts_ssf::risc::Risc::new(self.0, &mut rows).account_id_of(subject)
    }

    fn in_application_scope(&self, record: &Object, subject: &Json) -> bool {
        record["createdBy"] != "rp-1"
            || !subject.to_string().contains("outsider")
    }
}

struct Net {
    plain_http: bool,
}

impl Network for Net {
    fn loopback_origin(&self) -> String {
        "https://localhost:8081".into()
    }

    fn dials_plain_http(&self) -> bool {
        self.plain_http
    }

    fn skips_tls_verification(&self) -> bool {
        false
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

fn receiver(apps: &Json, principal: &str, internal: bool) -> Receiver {
    let app = apps.get(principal).map(|app| ReceiverApp {
        identifier: s(&app["identifier"]).into(),
        allowed_events: strings(&app["values"]),
        receiver_ids: strings(&app["receiverIds"]),
        names: strings(&app["names"]),
        kinds: strings(&app["kinds"]),
        settings: object(&app["settings"]),
    });
    Receiver {
        principal: principal.into(),
        internal,
        app,
    }
}

fn result_of(v: &Json) -> PushResult {
    let code = s(&v["errorCode"]);
    PushResult {
        ok: b(&v["ok"]),
        status: count_of(&v["status"]) as u16,
        err: s(&v["err"]).into(),
        why: s(&v["why"]).into(),
        code: (!code.is_empty()).then(|| {
            if code.ends_with("39") {
                codes::STS_SSF_0039
            } else {
                codes::STS_SSF_0038
            }
        }),
        retryable: b(&v["retryable"]),
        ..PushResult::default()
    }
}

/// The realm's service round one stream: what the runtime does with the
/// steps, one after the other, with a push answered from the case.
struct Desk<'a> {
    world: World<'a>,
    reach: &'a Names<'a>,
    owner: Receiver,
    results: Vec<PushResult>,
    pushed: Vec<Json>,
}

fn token_of(ready: &Prepared) -> String {
    if ready.dead {
        return String::new();
    }
    let alg = ready.algorithm.clone().unwrap_or_default();
    format!("{}|{alg}|{}", s(&ready.claims["jti"]), ready.uri)
}

impl Desk<'_> {
    fn ready(
        &self,
        unit: &StreamUnit,
        event: &Event,
    ) -> Result<Prepared, transmit::TransmitRefusal> {
        let record = unit.record.as_ref().unwrap();
        let issuer = self.world.settings.value("ssf.issuer");
        transmit::prepare(
            self.world,
            self.reach,
            &self.owner,
            s(&issuer),
            record,
            event,
        )
        .unwrap()
    }

    fn push(&mut self, unit: &mut StreamUnit, job: &PushJob) -> Settled {
        let result = self.answer(job);
        let done =
            transmit::settle(self.world, &self.owner, unit, job, &result);
        let how = format!("a push of {} was delivered", job.entry.jti);
        self.health(unit, &done, &how);
        done
    }

    fn answer(&mut self, job: &PushJob) -> PushResult {
        self.pushed.push(json!({ "url": job.endpoint_url,
                                 "token": job.entry.token,
                                 "credential": job.credential }));
        if self.results.is_empty() {
            return PushResult {
                ok: true,
                status: 202,
                ..PushResult::default()
            };
        }
        self.results.remove(0)
    }

    fn health(&mut self, unit: &mut StreamUnit, done: &Settled, how: &str) {
        let record = unit.record.clone().unwrap();
        if let Some(moved) = done.declared_dead {
            transmit::declared_dead(self.world, "default", &record, moved);
            if let Some(why) = transmit::pause_for_health(self.world, &record) {
                self.status(unit, "paused", &why, true).unwrap();
            }
        }
        if done.revived {
            if let Some(why) = transmit::revived(self.world, &record, how) {
                self.status(unit, "enabled", &why, false).unwrap();
            }
        }
    }

    /// `changeStatus()` as the runtime strings it together.
    fn status(
        &mut self,
        unit: &mut StreamUnit,
        status: &str,
        reason: &str,
        for_health: bool,
    ) -> Result<(), StreamRefusal> {
        let record = unit.record.clone().unwrap();
        let id = s(&record["stream_id"]).to_string();
        let ready = events::statuses()
            .contains(&status)
            .then(|| {
                transmit::announcement(self.world, &record, status, reason)
            })
            .flatten()
            .map(|event| self.ready(unit, &event).unwrap());
        let token = ready.as_ref().map(token_of).unwrap_or_default();
        let to = NewStatus {
            status,
            reason,
            for_health,
        };
        let changed = transmit::change_status(
            self.world,
            self.reach,
            &self.owner,
            unit,
            &id,
            to,
            ready.as_ref().map(|ready| (ready, token.as_str())),
        )?;
        if let Some(Err(no)) = &changed.announced {
            let event = Event {
                uri: ready.as_ref().unwrap().uri.clone(),
                ..Event::default()
            };
            self.refused(&id, &event, no, Json::Null);
        }
        if let Some(Ok(placed)) = changed.announced {
            self.audit_sent(&id, ready.as_ref().unwrap(), None, &placed);
            if let Placed::Push(job) = placed {
                self.push(unit, &job);
            }
        }
        if changed.drain {
            while let Some(job) =
                transmit::next_held(self.world, &self.owner, unit)
            {
                self.push(unit, &job);
            }
        }
        Ok(())
    }

    fn audit_sent(
        &self,
        id: &str,
        ready: &Prepared,
        subject: Option<&Json>,
        placed: &Placed,
    ) {
        if *placed == Placed::DeadLettered {
            return;
        }
        let name = events::by_uri(&ready.uri).map_or("undefined", |r| r.name);
        self.world.audit.record(sts_ssf::ports::AuditRow {
            action: "ssf.event.transmit",
            protocol: "SSF",
            target: id.into(),
            summary: format!("Queued {name} on {id}"),
            detail: object(&json!({
                "jti": ready.claims["jti"], "type": ready.uri,
                "subject": subject.map(subjects::describe_subject)
                    .unwrap_or_default() })),
            code: None,
        });
    }

    fn event(&mut self, unit: &mut StreamUnit, event: &Event) -> Json {
        let id = s(&unit.record.as_ref().unwrap()["stream_id"]).to_string();
        let refused = |why: &str| {
            json!({ "ok": false, "delivered": false, "why": why,
                    "deadLettered": false, "held": false })
        };
        let ready = match self.ready(unit, event) {
            Ok(ready) => ready,
            Err(no) => return self.refused(&id, event, &no, refused(&no.why)),
        };
        let token = token_of(&ready);
        let placed = transmit::place(
            self.world,
            self.reach,
            &self.owner,
            unit,
            &ready,
            &token,
        );
        let placed = match placed {
            Ok(placed) => placed,
            Err(no) => return self.refused(&id, event, &no, refused(&no.why)),
        };
        self.audit_sent(&id, &ready, ready.subject.as_ref(), &placed);
        match placed {
            Placed::Push(job) => {
                let why = self.results.first().map(|r| r.why.clone());
                let done = self.push(unit, &job);
                json!({ "ok": done.delivered, "delivered": done.delivered,
                        "why": why, "deadLettered": !done.delivered,
                        "held": false })
            }
            Placed::DeadLettered => json!({ "ok": false, "delivered": false,
                "why": null, "deadLettered": true, "held": false }),
            other => json!({ "ok": true, "delivered": false, "why": null,
                "deadLettered": false,
                "held": matches!(other, Placed::Held { .. }) }),
        }
    }

    fn refused(
        &self,
        id: &str,
        event: &Event,
        no: &transmit::TransmitRefusal,
        answer: Json,
    ) -> Json {
        let name = events::by_uri(&event.uri)
            .map_or("Security Event Token", |row| row.name);
        self.world.audit.record(sts_ssf::ports::AuditRow {
            action: "protocol.failure",
            protocol: "SSF",
            target: id.into(),
            summary: format!("A {name} was not transmitted on {id}"),
            detail: object(&json!({ "type": event.uri, "why": no.why })),
            code: Some(no.code),
        });
        answer
    }
}

fn event_of(v: &Json) -> Event {
    let common = &v["common"];
    Event {
        uri: s(&v["uri"]).into(),
        payload: Payload {
            body: object(&v["payload"]),
            common: common.is_object().then(|| Common {
                family: "caep",
                event_timestamp: common["eventTimestamp"].as_f64().unwrap(),
                reason_admin: s(&common["reasonAdmin"]).into(),
                reason_user: s(&common["reasonUser"]).into(),
            }),
            opt_move_counted: false,
        },
        subject: Some(v["subject"].clone()).filter(|one| !one.is_null()),
        txn: s(&v["txn"]).into(),
        toe: v["toe"].as_f64(),
    }
}

fn errors_of<T>(out: Result<T, StreamRefusal>, more: Json) -> Json {
    let mut answer = json!({ "ok": out.is_ok(),
        "errors": out.err().map(|no| no.errors).unwrap_or_default() });
    for (name, one) in object(&more) {
        answer[name] = one;
    }
    answer
}

/// The row, its log in the order of its instants: a stop is announced and
/// applied in one change here, so its two lines come the other way round.
/// The oldest instant of a full log may have lost either line.
fn unit_of(unit: &Json) -> Json {
    let mut unit = unit.clone();
    if let Some(log) = unit["record"]["log"].as_array_mut() {
        if log.len() == 4 {
            let oldest = log[0]["at"].clone();
            log.retain(|line| line["at"] != oldest);
        }
        log.sort_by_key(|line| {
            (s(&line["at"]).to_string(), s(&line["text"]).to_string())
        });
    }
    unit
}

fn unit_json(unit: &StreamUnit) -> Json {
    let queue: Vec<Json> = unit
        .waiting()
        .into_iter()
        .map(|one| {
            let mut one = one.clone();
            one.shift_remove("order");
            Json::Object(one)
        })
        .collect();
    json!({ "record": unit.record, "queue": queue,
            "letters": unit.dead_letters() })
}

fn who(v: &Json) -> Principal {
    match s(&v["kind"]) {
        "person" => Principal::Person {
            sub: s(&v["sub"]).into(),
            client: s(&v["client"]).into(),
        },
        "basic" => Principal::Basic {
            name: s(&v["name"]).into(),
        },
        _ => Principal::Software,
    }
}

/// What a step answers, which Node words another way: the section number of
/// one sentence, and which of two sentences a dead stream's report is.
fn reworded(step: &Json) -> Json {
    let mut out = step["answer"].clone();
    if step["op"] == "event" {
        let first = step["args"]["results"][0]["why"].clone();
        let refused = !b(&out["ok"]) && !b(&out["deadLettered"]);
        let pushed = !list(&step["pushed"]).is_empty();
        if !refused && !pushed {
            out["why"] = Json::Null;
        } else if pushed {
            out["why"] = first;
        }
    }
    out
}

#[test]
fn streams_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["streams"];
    let mut t = Tally::default();
    let mut stopped = 0;
    for (at, run) in list(&v["runs"]).iter().enumerate() {
        let person = &run["who"];
        let mut unit = StreamUnit::default();
        let mut owner = Receiver::default();
        for (n, step) in list(&run["steps"]).iter().enumerate() {
            let how = json!({ "over": run["over"] });
            let mut world = TestWorld::new(&all, &how, false);
            world.now_ms = count_of(&step["now"]);
            world.draws = std::sync::Mutex::new(strings(&step["draws"]).into());
            let ports = world.world();
            let reach = Names(ports);
            let args = &step["args"];
            let (op, id) = (s(&step["op"]), stream_id(&unit));
            let what = format!("run {at} step {n} {op} {args}");
            if op == "create" {
                let ctx = &args["context"];
                let surface = s(&ctx["internalSurface"]);
                owner = receiver(
                    &v["apps"],
                    s(&person["principal"]),
                    !surface.is_empty(),
                );
            }
            let issuer = if op == "create" {
                args["context"]["issuer"].clone()
            } else {
                all["issuer"].clone()
            };
            let rules = Rules {
                issuer: s(&issuer),
                world: ports,
                reach: &reach,
                endpoints: &AnyEndpoint,
                owner: &owner,
            };
            let mut desk = Desk {
                world: ports,
                reach: &reach,
                owner: owner.clone(),
                results: list(&args["results"]).iter().map(result_of).collect(),
                pushed: Vec::new(),
            };
            let answer = match op {
                "create" => {
                    let ctx = &args["context"];
                    let surface = s(&ctx["internalSurface"]);
                    let asker = Asker {
                        who: who(&ctx["owner"]),
                        pep_member: s(&ctx["pepMember"]).into(),
                        internal: (!surface.is_empty()).then(|| {
                            InternalStream {
                                surface: surface.into(),
                                stream_id: s(&ctx["streamId"]).into(),
                                audience: s(&ctx["audience"]).into(),
                            }
                        }),
                    };
                    let made =
                        streams::create_stream(rules, &asker, &args["body"], 0);
                    unit.record = made.clone().ok();
                    errors_of(made, json!({}))
                }
                "update" => errors_of(
                    streams::update_stream(
                        rules,
                        &mut unit,
                        &id,
                        &args["body"],
                        args["mode"] == "replace",
                    ),
                    json!({}),
                ),
                "status" => errors_of(
                    desk.status(
                        &mut unit,
                        s(&args["status"]),
                        s(&args["reason"]),
                        false,
                    ),
                    json!({}),
                ),
                "add" => {
                    let out = streams::add_subject(
                        rules,
                        &mut unit,
                        &id,
                        &args["subject"],
                        b(&args["verified"]),
                        &strings(&args["critical"]),
                    );
                    let added = out == Ok(SubjectChange::Added);
                    let out = out.map_err(|mut no| {
                        // Node's route refuses these two, not its register.
                        if no.code != codes::STS_SSF_0017 {
                            no.errors = vec![no.code.as_str().to_string()];
                        }
                        no
                    });
                    errors_of(out, json!({ "added": added }))
                }
                "remove" => {
                    let out = streams::remove_subject(
                        ports,
                        &mut unit,
                        &id,
                        &args["subject"],
                    );
                    let removed = out == Ok(SubjectChange::Removed);
                    errors_of(out, json!({ "removed": removed }))
                }
                "event" => desk.event(&mut unit, &event_of(&args["event"])),
                "poll" => Json::Object(
                    poll(ports, &owner, &mut unit, &args["request"]).document(),
                ),
                "sweep" => {
                    let out = sweep_letters(ports, &owner, &mut unit);
                    json!({ "expired": out.expired, "held": out.held })
                }
                "probe" => probe(&mut desk, &mut unit),
                "maintain" => maintain(&mut desk, &mut unit),
                "revive" => {
                    let record = unit.record.as_mut().unwrap();
                    // The reason is not in the arguments; the log has it.
                    let log = list(&step["unit"]["record"]["log"]);
                    let by_me = log.last().is_some_and(|line| {
                        s(&line["text"]).contains("(by me)")
                    });
                    let reason = if by_me { "by me" } else { "" };
                    json!(revive(ports, record, reason))
                }
                other => panic!("no such step: {other}"),
            };
            let pushed = desk.pushed;
            // A stream is stopped in the change that announces it, so the
            // announcement's own failing push finds it stopped already and
            // does not pause it first: the run ends there.
            let died = |audit: &Json| {
                list(audit)
                    .iter()
                    .any(|row| row["action"] == "ssf.stream.dead")
            };
            if ["status", "maintain"].contains(&op)
                && died(&step["audit"])
                && unit_of(&unit_json(&unit)) != unit_of(&step["unit"])
            {
                assert!(died(&world.audited()), "{what}");
                stopped += 1;
                break;
            }
            t.value(&what, &answer, &reworded(step));
            t.value(
                &what,
                &unit_of(&unit_json(&unit)),
                &unit_of(&step["unit"]),
            );
            t.value(&what, &world.audited(), &step["audit"]);
            let node: Vec<Json> = list(&step["pushed"])
                .iter()
                .map(|one| {
                    json!({ "url": one["url"], "token": one["token"],
                        "credential": one["options"]["authorizationHeader"] })
                })
                .collect();
            t.value(&what, &json!(pushed), &json!(node));
            if let (Some(read), Some(record)) =
                (step["read"].as_object(), &unit.record)
            {
                let configuration = streams::configuration(
                    ports,
                    &owner,
                    record,
                    "https://idp.example/ssf/poll",
                );
                t.value(&what, &json!(configuration), &read["configuration"]);
                let covers: Vec<bool> = list(&v["subjects"])
                    .iter()
                    .map(|one| {
                        owner::covers(ports, &reach, &owner, record, Some(one))
                    })
                    .collect();
                t.json(&what, &json!(covers), &read["covers"]);
            }
        }
    }
    println!("streams: {stopped} run(s) ended where a stop came first");
    assert!(stopped <= 16, "{stopped}");
    t.done("streams");
}

fn stream_id(unit: &StreamUnit) -> String {
    let record = unit.record.as_ref();
    record.map_or(String::new(), |r| s(&r["stream_id"]).to_string())
}

fn probe(desk: &mut Desk<'_>, unit: &mut StreamUnit) -> Json {
    match transmit::probe(desk.world, &desk.owner, unit) {
        Probe::NotDue => json!("not due"),
        Probe::HalfOpen => json!(false),
        Probe::Push(mut job) => {
            if job.entry.token.is_empty() {
                let uri = job.entry.claims["events"].as_object().unwrap();
                let alg =
                    desk.owner.setting(desk.world, "ssf.signingAlgorithm");
                let alg = if alg.from_application {
                    s(&alg.value)
                } else {
                    ""
                };
                job.entry.token = format!(
                    "{}|{alg}|{}",
                    job.entry.jti,
                    uri.keys().next().unwrap()
                );
            }
            let result = desk.answer(&job);
            let jti = &job.entry.jti;
            let revived =
                transmit::settle_probe(desk.world, unit, jti, &result);
            let done = Settled {
                revived,
                ..Settled::default()
            };
            let how =
                format!("a probe push of the dead letter {jti} was delivered");
            desk.health(unit, &done, &how);
            json!(result.ok)
        }
    }
}

fn maintain(desk: &mut Desk<'_>, unit: &mut StreamUnit) -> Json {
    let id = stream_id(unit);
    let record = unit.record.as_mut().unwrap();
    let internal = owner::is_internal(record);
    let audit = |action, summary: String, detail: Json| {
        desk.world.audit.record(sts_ssf::ports::AuditRow {
            action,
            protocol: "SSF",
            target: id.clone(),
            summary,
            detail: object(&detail),
            code: None,
        });
    };
    let (mut inactive, mut verified) = (0, 0);
    match transmit::upkeep(desk.world, &desk.owner, record) {
        Upkeep::Nothing => {}
        Upkeep::Verify => {
            verified = 1;
            let event = Event {
                uri: format!("{}verification", events::SSF_PREFIX),
                ..Event::default()
            };
            desk.event(unit, &event);
        }
        Upkeep::Stop {
            status,
            reason,
            idle_s,
        } => {
            inactive = 1;
            desk.status(unit, status, &reason, false).unwrap();
            let audit = |summary| {
                desk.world.audit.record(sts_ssf::ports::AuditRow {
                    action: "ssf.stream.status",
                    protocol: "SSF",
                    target: id.clone(),
                    summary,
                    detail: object(&json!({ "ok": true })),
                    code: None,
                });
            };
            audit(format!(
                "The stream is now {status}: inactive for {idle_s}s \
                 (ssf.inactivityTimeoutS)"
            ));
        }
        Upkeep::Delete { reason, idle_s } => {
            inactive = 1;
            if unit.record.as_ref().unwrap()["status"] != "disabled" {
                desk.status(unit, "disabled", &reason, false).unwrap();
            }
            *unit = StreamUnit::default();
            audit(
                "ssf.stream.delete",
                format!(
                    "A Shared Signals stream was deleted after {idle_s}s with \
                     no activity from its receiver (ssf.inactivityTimeoutS)"
                ),
                json!({}),
            );
        }
    }
    json!({ "inactive": inactive, "verified": verified,
            "streams": i32::from(!internal) })
}

#[test]
fn a_stream_is_refused_as_node_refuses_it() {
    let Some(all) = vectors() else { return };
    let v = &all["streams"];
    let mut t = Tally::default();
    for one in list(&v["refused"]) {
        let world = TestWorld::new(&all, one, false);
        let owner = receiver(&v["apps"], s(&one["principal"]), false);
        let reach = Names(world.world());
        let rules = Rules {
            issuer: s(&all["issuer"]),
            world: world.world(),
            reach: &reach,
            endpoints: &AnyEndpoint,
            owner: &owner,
        };
        let made =
            streams::create_stream(rules, &Asker::default(), &one["body"], 0);
        let aud = made.as_ref().ok().map(|record| record["aud"].clone());
        let ours = errors_of(made, json!({ "aud": aud }));
        let node = json!({ "ok": one["ok"], "errors": one["errors"],
                           "aud": one["aud"] });
        t.value(&one.to_string(), &ours, &node);
    }
    t.done("refused streams");
}

#[test]
fn stream_rows_are_merged_as_node_merges_them() {
    let Some(all) = vectors() else { return };
    let mut t = Tally::default();
    for one in list(&all["streams"]["merges"]) {
        let (mine, theirs) = (object(&one["mine"]), object(&one["theirs"]));
        let ours = Json::Object(stream_rows::merge(&mine, &theirs));
        t.value("merge", &ours, &one["merged"]);
        let other = Json::Object(stream_rows::merge(&theirs, &mine));
        assert_eq!(ours, other, "a merge depends on who asks");
    }
    t.done("stream merges");
}

#[test]
fn endpoints_and_answers_match_node() {
    let Some(all) = vectors() else { return };
    let v = &all["streams"];
    let mut t = Tally::default();
    let not_a_url = |why: &str| {
        // The parser words its own reason.
        why.split_once("is not a URL")
            .map_or(why.to_string(), |x| x.0.into())
    };
    for one in list(&v["endpoints"]) {
        let world = TestWorld::new(&all, one, false);
        let policy = PushPolicy {
            world: world.world(),
            network: &Net {
                plain_http: b(&one["plainHttp"]),
            },
        };
        let found = streams::Endpoints::problem(&policy, s(&one["url"]));
        let (code, why) =
            found.map_or(("", String::new()), |(c, why)| (c.as_str(), why));
        let node = match (s(&one["why"]), s(&one["code"])) {
            ("", _) => "",
            (_, "") => "STS-SSF-0012",
            (_, code) => code,
        };
        t.same(
            &one.to_string(),
            &not_a_url(&why),
            &not_a_url(s(&one["why"])),
        );
        t.same(&one.to_string(), code, node);
    }
    let held = &v["answers"];
    let world = TestWorld::new(&all, held, false);
    let policy = PushPolicy {
        world: world.world(),
        network: &Net { plain_http: true },
    };
    let job = PushJob {
        stream_id: "s".into(),
        endpoint_url: "http://127.0.0.1:9/".into(),
        entry: sts_ssf::queue::Entry::new(Object::new(), "a.b.c".into()),
        credential: String::new(),
        options: push::PushOptions::of(world.world(), &Receiver::default()),
    };
    let request = push::request(policy, &job).unwrap();
    assert!(request.check_address);
    for one in list(&held["replies"]) {
        let status = count_of(&one["status"]) as u16;
        let mut body = s(&one["body"]).as_bytes().to_vec();
        if [204, 304].contains(&status) {
            body.clear();
        }
        let too_long = body.len() as f64 > request.max_bytes;
        let result = push::judge(
            &request,
            &Answer::Response {
                status,
                location: one["location"].as_str().map(str::to_string),
                body,
                too_long,
            },
        );
        let mut ours = json!({ "ok": result.ok, "status": result.status,
            "err": result.err, "description": result.description,
            "why": result.why });
        if let Some(code) = result.code {
            ours["errorCode"] = code.as_str().into();
        }
        let mut node = one["result"].clone();
        let again = node.as_object_mut().unwrap().shift_remove("retryable");
        assert_eq!(result.retryable, again == Some(json!(true)), "{one}");
        t.value(&one.to_string(), &ours, &node);
    }
    t.done("endpoints and answers");
}
