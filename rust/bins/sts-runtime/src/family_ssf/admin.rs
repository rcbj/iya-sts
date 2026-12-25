// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SHARED SIGNALS ON `/admin-api`: what `/admin-api/ssf`, `/caep`, `/risc`
//! and `/signals` answer. The reads are `admin_views.ts`' `ssfJson()`,
//! `caepJson()`, `riscJson()` and `signalsJson()` with their pages; the acts
//! are `ssf.ts`' `consoleAction()`, `caepAction()` and `riscAction()`, and
//! `signalsAction()`.
//!
//! A refusal here is audited under its own code, and the response is marked
//! with the console action's (`STS-ADMIN-0567`), as Node's
//! `refusedBy()` does.
//!
//! **WHAT IS SENT BY HAND IS WAITED FOR, WITH NOTHING HELD.** The answer says
//! what the receiver said. A request of `/admin-api` has the registers to
//! itself, and a receiver may take as long as it likes: so the event is
//! signed, queued and committed, the registers are let go of, and the act goes
//! on once the push has come to something ([`Here::came_of`]).
//!
//! None of this may run on a crypto thread, which the signature itself
//! needs; `sts-mgmt-api` answers these four families on the request's own
//! thread, and [`tokio::task::block_in_place`] gives that thread's other
//! work away.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_registers::applications::checks::validation::json_parse;
use sts_registers::js::number_word;
use sts_ssf::console::{self, Carrying, Feed, Profile, Registered};
use sts_ssf::dead_letter_report::{self, Held};
use sts_ssf::events::{self, SSF_PREFIX};
use sts_ssf::ports::Clock as _;
use sts_ssf::push::Network as _;
use sts_ssf::receivers::{self, Surface};
use sts_ssf::register::{self, Payload, Reasons, StoreError};
use sts_ssf::risc::{self, Gate, Risc};
use sts_ssf::streams::{self, StreamStore as _};
use sts_ssf::subjects::describe_subject;
use sts_ssf::transmit::{Event, NewStatus};
use sts_ssf::{caep, queue, surface};
use tokio::runtime::Handle;

use super::here::Here;
use super::send::Reported;
use super::stores::{field, object, Object};
use super::Ssf;

const SSF_ACTIONS: [&str; 6] = [
    "status",
    "delete",
    "transmit",
    "revive",
    "clear-dead-letters",
    "verify",
];
const CAEP_ACTIONS: [&str; 3] = ["emit", "reset-session", "clear"];
const RISC_ACTIONS: [&str; 3] = ["emit", "reset-account", "clear"];

/// An act that was not done.
struct Refused {
    code: ErrorCode,
    errors: Vec<String>,
    /// What the answer says besides.
    more: Json,
}

impl Refused {
    fn because(code: ErrorCode, why: impl Into<String>) -> Refused {
        Refused::all(code, vec![why.into()])
    }
    fn all(code: ErrorCode, errors: Vec<String>) -> Refused {
        Refused {
            code,
            errors,
            more: json!({}),
        }
    }
}

impl From<StoreError> for Refused {
    fn from(e: StoreError) -> Refused {
        Refused::because(codes::STS_SSF_0168, e.to_string())
    }
}

/// `{ ok, message, errors, … }`; `ok` may be false of what was tried.
type Done = Result<Json, Refused>;

fn done(message: impl Into<String>) -> Json {
    json!({ "ok": true, "errors": [], "message": message.into() })
}

fn text(body: &Json, name: &str) -> String {
    sts_credentials::js::string_or(body.get(name), "")
}

// `queryOne()`, trimmed.
fn one_of(asked: &Asked<'_>, name: &str) -> String {
    let value = match asked.query.get(name) {
        Some(Json::Array(all)) => all.first(),
        other => other,
    };
    sts_credentials::js::string_or(value, "").trim().to_string()
}

fn or_null(text: String) -> Json {
    if text.is_empty() {
        Json::Null
    } else {
        text.into()
    }
}

// `chooserMatches()`, over the members named and any others.
fn matches(row: &Json, members: &[&str], wanted: &str) -> bool {
    let needle = wanted.to_lowercase();
    let has = |value: &Json| match value {
        Json::Null => false,
        Json::Array(all) => all.iter().any(|one| {
            one.as_str()
                .is_some_and(|one| one.to_lowercase().contains(&needle))
        }),
        other => sts_credentials::js::string(other)
            .to_lowercase()
            .contains(&needle),
    };
    needle.is_empty() || members.iter().any(|name| has(&row[*name]))
}

// One page of the rows of a list that match, how many matched, and its
// paging.
fn page(
    asked: &Asked<'_>,
    (name, noun): (&str, &str),
    rows: &Json,
    wanted: impl Fn(&Json) -> bool,
) -> (Json, usize, Json) {
    let none = Vec::new();
    let rows = rows.as_array().unwrap_or(&none);
    let rows: Vec<Json> =
        rows.iter().filter(|row| wanted(row)).cloned().collect();
    let options = Options {
        name,
        noun,
        ..Options::default()
    };
    let paging = Paging::of(asked.query, rows.len(), options);
    (paging.slice(&rows).into(), rows.len(), paging.to_json())
}

fn settings(asked: &Asked<'_>, only: Option<&str>) -> Json {
    match (asked.setup, only) {
        (Some(setup), Some(group)) => {
            setup.page_settings_only("/admin/ssf", &[group])
        }
        (Some(setup), None) => setup.page_settings("/admin/ssf"),
        (None, _) => Json::Null,
    }
}

// A JSON member that a form sends as text.
fn parsed(body: &Json, name: &str) -> Result<Json, String> {
    match &body[name] {
        Json::String(text) if text.trim().is_empty() => Ok(Json::Null),
        Json::String(text) => json_parse(text),
        other => Ok(other.clone()),
    }
}

fn payload_of(body: &Json) -> Result<Json, Refused> {
    let payload = parsed(body, "payload").map_err(|why| {
        let why = format!("The event payload is not JSON: {why}");
        Refused::because(codes::STS_SSF_0047, why)
    })?;
    Ok(if payload.is_null() {
        json!({})
    } else {
        payload
    })
}

fn unknown(code: ErrorCode, action: &str, all: &[&str]) -> Refused {
    Refused::because(
        code,
        format!(
            "Unknown action \"{action}\". The {} are: {}.",
            number_word(all.len()),
            all.join(", ")
        ),
    )
}

impl Here {
    // ---- /admin-api/ssf ---------------------------------------------------

    // `ssfJson()` over `consoleReport()`.
    fn ssf_view(&self, asked: &Asked<'_>) -> Result<Json, String> {
        let world = self.world();
        let mut out = self.description(asked.base)?;
        let (units, _) = self.stores.units();
        let rows: Vec<Json> = units
            .iter()
            .filter_map(|unit| {
                let record = unit.record.as_ref()?;
                let (waiting, dead) = (unit.waiting(), unit.dead_letters());
                Some(console::stream_detail(record, &waiting, &dead))
            })
            .collect();
        let wanted = one_of(asked, "stream");
        let totals = console::stream_totals(&rows);
        let list = ("streams", "streams");
        let (shown, _, paging) = page(asked, list, &rows.into(), |row| {
            wanted.is_empty() || row["stream_id"] == wanted.as_str()
        });
        let setting = |key: &str| world.settings.value(key);
        for (name, value) in [
            ("streamDetail", shown),
            (
                "deadLetters",
                json!({
                    "retentionS": setting("ssf.deadLetterRetentionS"),
                    "maxPerStream": setting("ssf.deadLetterMaxPerStream"),
                    "deadStreamTimeoutS": setting("ssf.deadStreamTimeoutS"),
                    "pushes": self.pushes.state(world),
                }),
            ),
            ("installed", json!(true)),
            ("settings", settings(asked, None)),
            ("statuses", json!(events::statuses())),
            ("eventTypes", console::event_types(world)),
            ("streamTotals", totals),
            ("streamFilter", or_null(wanted)),
            ("paging", json!({ "streams": paging })),
            ("protocolEndpoints", surface::protocol_endpoints(asked.base)),
        ] {
            out[name] = value;
        }
        Ok(out)
    }

    // `ssfDeadLettersJson()`.
    fn letters_view(&self, asked: &Asked<'_>) -> Result<Json, String> {
        let world = self.world();
        let (units, orphans) = self.stores.units();
        let mut records = Vec::new();
        let mut letters = Vec::new();
        for unit in units {
            let Some(record) = unit.record else {
                continue;
            };
            let id = field(&record, "stream_id");
            letters.extend(
                unit.letters.into_values().map(|row| (id.clone(), row)),
            );
            records.push(record);
        }
        letters.extend(orphans);
        let (sweeps, since) = self.stores.with_sweeps(|kept| kept.to_json());
        let mut out = dead_letter_report::report(
            world,
            Held {
                realm: &realm::current_id(),
                records: &records,
                letters: &letters,
                process: json!({
                    "pid": std::process::id(),
                    "thread": null,
                    "role": "the front process, or the only one",
                    "pushes": self.pushes.state(world),
                    "sweeps": sweeps,
                    "sinceStart": since,
                }),
            },
        );
        let wanted = one_of(asked, "dlq").to_lowercase();
        let stream = one_of(asked, "dlstream");
        let cause = one_of(asked, "dlcause");
        let of_stream = |row: &Json| {
            stream.is_empty() || row["stream_id"] == stream.as_str()
        };
        let list = ("letters", "dead letters");
        let (letters, matched, paging) =
            page(asked, list, &out["letters"], |row| {
                let members =
                    ["jti", "stream_id", "reason", "errorCode", "status"];
                of_stream(row)
                    && (cause.is_empty() || row["cause"] == cause.as_str())
                    && (matches(row, &members, &wanted)
                        || matches(
                            &row["event"],
                            &["name", "subject", "types"],
                            &wanted,
                        ))
            });
        let list = ("streams", "streams");
        let (streams, _, of_streams) =
            page(asked, list, &out["streams"], |row| {
                of_stream(row)
                    && (cause.is_empty()
                        || row["causes"][&cause].as_f64() > Some(0.0))
            });
        for (name, value) in [
            ("installed", json!(true)),
            (
                "filter",
                json!({ "q": or_null(wanted), "stream": or_null(stream),
                        "cause": or_null(cause) }),
            ),
            ("matched", json!(matched)),
            ("letters", letters),
            ("streams", streams),
            (
                "paging",
                json!({ "letters": paging, "streams": of_streams }),
            ),
        ] {
            out[name] = value;
        }
        Ok(out)
    }

    fn known_stream(&self, id: &str) -> Result<Object, Refused> {
        self.stream(id).ok_or_else(|| {
            let why = format!("No stream with stream_id \"{id}\".");
            Refused::because(codes::STS_SSF_0045, why)
        })
    }

    // `consoleAction()`.
    fn ssf_act(&self, rt: &Handle, action: &str, body: &Json) -> Done {
        if !SSF_ACTIONS.contains(&action) {
            return Err(unknown(codes::STS_SSF_0049, action, &SSF_ACTIONS));
        }
        let id = text(body, "stream_id");
        let record = self.known_stream(&id)?;
        match action {
            "delete" => {
                let why = "The transmitter's administrator deleted this stream";
                self.retire(rt, &record, why).map_err(StoreError)?;
                self.audit(json!({
                    "action": "ssf.stream.delete", "target": id,
                    "summary":
                        "A Shared Signals stream was deleted from the console",
                }));
                Ok(done(format!(
                    "Stream {id} deleted; its receiver was sent \
                     stream-updated (disabled) first."
                )))
            }
            "status" => self.set_status(rt, &id, &record, body),
            "verify" => self.verify_stream(rt, &id),
            "transmit" => self.send_by_hand(rt, &record, body),
            "revive" => self.revive_stream(rt, &id, body),
            _ => {
                let gone =
                    streams::change(self.stores.as_ref(), &id, |unit| {
                        std::mem::take(&mut unit.letters).len()
                    })?;
                let said = format!("{gone} dead letter(s) dropped from {id}");
                self.audit(json!({ "action": "ssf.deadletter.clear",
                                   "target": id, "summary": said }));
                Ok(done(format!("{said}.")))
            }
        }
    }

    fn set_status(
        &self,
        rt: &Handle,
        id: &str,
        record: &Object,
        body: &Json,
    ) -> Done {
        let (status, mut reason) = (text(body, "status"), text(body, "reason"));
        if reason.is_empty() {
            reason = "set by an administrator".to_string();
        }
        let to = NewStatus {
            status: &status,
            reason: &reason,
            for_health: false,
        };
        let (changed, report) = self
            .change_status_reported(rt, record, to)
            .map_err(|no| Refused::all(codes::STS_SSF_0046, no.errors))?;
        let report = self.said_of(rt, report);
        let now = field(&changed.record, "status");
        self.audit(json!({ "action": "ssf.stream.status", "target": id,
                           "summary": format!("The stream is now {now}") }));
        let what = if report.is_null() {
            "It already was, so nothing was announced.".to_string()
        } else if report["ok"] != json!(true) {
            format!(
                "No stream-updated event went with it: {}",
                text(&report, "why")
            )
        } else if report["delivered"] != json!(true) {
            "A stream-updated event was queued for the receiver to poll."
                .to_string()
        } else if now == "enabled" {
            "A stream-updated event was delivered.".to_string()
        } else {
            "A stream-updated event was delivered before the stream stopped."
                .to_string()
        };
        let mut out = done(format!("Stream {id} is now {now}. {what}"));
        out["report"] = report;
        Ok(out)
    }

    // `transmitterVerification()`.
    fn verify_stream(&self, rt: &Handle, id: &str) -> Done {
        let now = self.now_ms().div_euclid(1000);
        let record = streams::change(self.stores.as_ref(), id, |unit| {
            let record = unit.record.as_mut()?;
            record.insert("lastTransmitterVerificationAt".into(), now.into());
            Some(record.clone())
        })?;
        let Some(record) = record else {
            return self.known_stream(id).map(Json::Object);
        };
        let event = Event {
            uri: format!("{SSF_PREFIX}verification"),
            ..Event::default()
        };
        let report = self.transmit_reported(rt, &record, &event);
        let report = self.said_of(rt, report);
        if report["ok"] != json!(true) {
            return Err(Refused {
                more: json!({ "report": report }),
                ..Refused::because(codes::STS_SSF_0102, text(&report, "why"))
            });
        }
        let how = if report["delivered"] == json!(true) {
            "delivered on "
        } else if report["held"] == json!(true) {
            "held (the stream is paused) on "
        } else {
            "queued for the receiver to poll on "
        };
        let mut out =
            done(format!("A verification event with no state was {how}{id}."));
        out["report"] = report;
        Ok(out)
    }

    fn send_by_hand(&self, rt: &Handle, record: &Object, body: &Json) -> Done {
        let payload = payload_of(body)?;
        let subject = parsed(body, "subject").map_err(|why| {
            let why = format!("The subject is not JSON: {why}");
            Refused::because(codes::STS_SSF_0048, why)
        })?;
        let event = Event {
            uri: text(body, "type"),
            payload: Payload {
                body: object(payload),
                ..Payload::default()
            },
            subject: Some(subject).filter(sts_credentials::js::truthy),
            txn: text(body, "txn"),
            toe: None,
        };
        let report = self.transmit_reported(rt, record, &event);
        let report = self.said_of(rt, report);
        let (ok, why) = (report["ok"] == json!(true), text(&report, "why"));
        let jti = text(&report, "jti");
        let message = if !ok {
            why.clone()
        } else if report["delivered"] == json!(true) {
            format!("Delivered {jti} to the receiver.")
        } else {
            format!("Queued {jti} for the receiver to poll.")
        };
        let errors = if ok { vec![] } else { vec![why] };
        Ok(json!({ "ok": ok, "errors": errors, "message": message,
                   "report": report }))
    }

    fn revive_stream(&self, rt: &Handle, id: &str, body: &Json) -> Done {
        let (world, reason) = (self.world(), text(body, "reason"));
        let revived = streams::change(self.stores.as_ref(), id, |unit| {
            unit.record
                .as_mut()
                .is_some_and(|record| queue::revive(world, record, &reason))
        })?;
        if !revived {
            return Err(Refused::because(
                codes::STS_SSF_0095,
                format!(
                    "Stream {id} is not dead, so there is nothing to revive. \
                     A stream is declared dead when its pushes have all \
                     failed for ssf.deadStreamTimeoutS."
                ),
            ));
        }
        self.now_alive(rt, id, "revived by hand");
        Ok(done(format!(
            "Stream {id} is alive again and will be pushed to. Its \
             dead-letter queue is kept until ssf.deadLetterRetentionS passes."
        )))
    }

    // ---- /admin-api/caep and /admin-api/risc ------------------------------

    // The applications with anything to do with Shared Signals.
    fn receivers_known(&self) -> Vec<Registered> {
        let holds = |row: &Json, name: &str| {
            row[name]
                .as_array()
                .is_some_and(|all| all.iter().any(|one| one == "ssf"))
        };
        self.shared
            .registers
            .apps
            .list()
            .into_iter()
            .filter_map(|row| {
                let attribute = |name: &str| -> Vec<String> {
                    row["attributes"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .find(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| {
                            sts_registers::applications::record::values_of(
                                Some(value),
                            )
                        })
                        .unwrap_or_default()
                };
                let declared = holds(&row, "allowedProtocols");
                let known_as = attribute("ssfReceiverId")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                if !declared
                    && !holds(&row, "recordedProtocols")
                    && known_as.is_empty()
                {
                    return None;
                }
                let identifier = text(&row, "identifier");
                let name = text(&row, "name");
                Some(Registered {
                    name: if name.is_empty() {
                        identifier.clone()
                    } else {
                        name
                    },
                    identifier: if known_as.is_empty() {
                        identifier
                    } else {
                        known_as
                    },
                    dn: text(&row, "dn"),
                    declared,
                    endpoints: attribute("ssfDeliveryEndpoint"),
                })
            })
            .collect()
    }

    // `caepReport()` and `riscReport()`, as `caepJson()` and `riscJson()`
    // answer them.
    fn profile_view(
        &self,
        asked: &Asked<'_>,
        profile: Profile,
    ) -> Result<Json, String> {
        let world = self.world();
        let rows: Vec<Object> = match profile {
            Profile::Caep => self.stores.caep_rows().into_values().collect(),
            Profile::Risc => {
                Risc::new(world, &mut self.stores.risc_rows()).list()
            }
        };
        let records = self.stores.records().map_err(|e| e.to_string())?;
        let mut carrying = Vec::new();
        for record in &records {
            let delivers = self.owner_of(record)?.delivered(record);
            carrying.push(Carrying { record, delivers });
        }
        let group = match profile {
            Profile::Caep => "CAEP",
            Profile::Risc => "RISC",
        };
        let apps = self.receivers_known();
        let mut out = console::register_report(world, profile, &rows);
        for (name, value) in [
            ("issuer", json!(self.issuer(Some(asked.base)))),
            ("ssfEnabled", json!(self.on("ssf.enabled"))),
            (
                "applications",
                console::receivers(profile, &apps, &carrying, &rows),
            ),
            ("streams", console::streams_taking(profile, &carrying)),
            ("installed", json!(true)),
            ("catalogue", surface::catalogue(world, profile.family())),
            ("settings", settings(asked, Some(group))),
        ] {
            out[name] = value;
        }
        Ok(out)
    }

    // `caepSessionsJson()` and `riscAccountsJson()`.
    fn rows_view(
        &self,
        asked: &Asked<'_>,
        profile: Profile,
    ) -> Result<Json, String> {
        let mut out = self.profile_view(asked, profile)?;
        // The list, one row of it, its id, and the two searches.
        let (list, thing, id, search, apps, app_search) = match profile {
            Profile::Caep => (
                "sessions",
                "session",
                "sessionId",
                "sessq",
                "applications",
                "appq",
            ),
            Profile::Risc => (
                "accounts",
                "account",
                "accountId",
                "acctq",
                "rapplications",
                "rappq",
            ),
        };
        let one = one_of(asked, thing);
        if !one.is_empty() {
            let row = out[list]
                .as_array()
                .and_then(|all| all.iter().find(|row| row[id] == one.as_str()))
                .cloned()
                .unwrap_or_default();
            let (events, _, paging) =
                page(asked, ("events", "events"), &row["events"], |_| true);
            let mut said = json!({ "installed": true, "id": one });
            said[thing] = row;
            said["eventTypes"] = out["eventTypes"].take();
            said["events"] = events;
            said["paging"] = json!({ "events": paging });
            return Ok(said);
        }
        let members: &[&str] = match profile {
            Profile::Caep => {
                &["username", "sub", "sessionId", "subject", "protocol"]
            }
            Profile::Risc => &[
                "accountId",
                "username",
                "sub",
                "email",
                "phone",
                "subject",
                "dn",
                "formerIdentifiers",
            ],
        };
        let wanted = one_of(asked, search);
        let (rows, matched, of_rows) =
            page(asked, (list, list), &out[list], |row| {
                matches(row, members, &wanted)
            });
        let app_wanted = one_of(asked, app_search);
        let (parties, apps_matched, of_apps) =
            page(asked, (apps, "receivers"), &out["applications"], |row| {
                let audiences = row["audiences"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Json::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                matches(row, &["identifier", "name"], &app_wanted)
                    || matches(&json!({ "a": audiences }), &["a"], &app_wanted)
            });
        let all = out["streams"].clone();
        let taking = all.as_array().map_or(0, |all| {
            let takes = |row: &&Json| {
                row["takes"].as_array().is_some_and(|t| !t.is_empty())
            };
            all.iter().filter(takes).count()
        });
        let (streams, total, of_streams) =
            page(asked, ("streams", "streams"), &all, |_| true);
        // The register's own list is each object's first member.
        let of = |own: Json, rest: Json| {
            let mut all = Object::new();
            all.insert(list.into(), own);
            all.extend(object(rest));
            Json::Object(all)
        };
        let filter = of(
            or_null(wanted),
            json!({ "applications": or_null(app_wanted) }),
        );
        let paging = of(
            of_rows,
            json!({ "applications": of_apps, "streams": of_streams }),
        );
        let shown =
            of(rows, json!({ "applications": parties, "streams": streams }));
        for (name, value) in
            [("filter", filter), ("paging", paging), ("shown", shown)]
        {
            out[name] = value;
        }
        if profile == Profile::Caep {
            out["matched"] = json!({ "sessions": matched,
                                     "applications": apps_matched,
                                     "streams": total });
        }
        out["streams"] = streams;
        out["streamCounts"] = json!({ "total": total, "taking": taking });
        Ok(out)
    }

    // What an event asked for by hand names, or that it is not the
    // profile's.
    fn type_of(
        profile: Profile,
        body: &Json,
        code: ErrorCode,
        lead: &str,
    ) -> Result<&'static events::EventType, Refused> {
        let asked = text(body, "type");
        let uri = if asked.starts_with(profile.prefix()) {
            asked.clone()
        } else {
            format!("{}{asked}", profile.prefix())
        };
        events::by_uri(&uri)
            .filter(|row| row.family == profile.family())
            .ok_or_else(|| {
                let all: Vec<&str> = events::family(profile.family())
                    .filter_map(|row| row.uri.strip_prefix(profile.prefix()))
                    .collect();
                Refused::because(
                    code,
                    format!(
                        "\"{asked}\" is not one of {lead} event types. They \
                         are: {}.",
                        all.join(", ")
                    ),
                )
            })
    }

    fn by_hand(body: &Json) -> Reasons {
        let or = |name: &str, other: &str| match text(body, name) {
            said if said.is_empty() => other.to_string(),
            said => said,
        };
        Reasons {
            initiating_entity: or("initiating_entity", "admin"),
            admin: or("reason_admin", "Emitted by hand from the console."),
            user: text(body, "reason_user"),
            ..Reasons::default()
        }
    }

    fn said_of(&self, rt: &Handle, one: Reported) -> Json {
        self.came_of(rt, vec![one]).pop().unwrap_or_default()
    }

    // What is said of an event sent by hand to every stream that takes it.
    fn sent_by_hand(
        &self,
        rt: &Handle,
        to: &[Object],
        event: &Event,
        name: &str,
    ) -> Json {
        let sent = to
            .iter()
            .map(|record| self.transmit_reported(rt, record, event))
            .collect();
        let reports = self.came_of(rt, sent);
        let sent = reports.iter().filter(|r| r["ok"] == json!(true)).count();
        let errors: Vec<Json> = if sent > 0 {
            Vec::new()
        } else {
            reports.iter().map(|one| one["why"].clone()).collect()
        };
        json!({
            "ok": sent > 0, "errors": errors,
            "message": format!("{sent} of {} stream(s) took the {name}.",
                               reports.len()),
            "reports": reports,
        })
    }

    // What is said where no stream took it: the register follows all the
    // same.
    fn sent_nowhere(
        verdict: events::Verdict,
        short: &str,
        subject: Option<&Json>,
        thing: &str,
    ) -> Json {
        let ok = verdict.ok();
        let message = if ok {
            format!(
                "Nothing was sent: no stream both delivers \"{short}\" and \
                 covers {}. The {thing}'s state was still updated, so the \
                 change is on this page.",
                describe_subject(subject.unwrap_or(&Json::Null))
            )
        } else {
            verdict.errors.join(" ")
        };
        json!({ "ok": ok, "errors": verdict.errors,
                "warnings": verdict.warnings, "message": message })
    }

    // `caepEmit()`.
    fn caep_emit(&self, rt: &Handle, body: &Json) -> Done {
        let world = self.world();
        let row = Self::type_of(
            Profile::Caep,
            body,
            codes::STS_SSF_0050,
            "CAEP's eight",
        )?;
        let id = text(body, "session_id");
        let Some(known) = self.stores.caep.get(&id).map(object) else {
            return Err(Refused::because(
                codes::STS_SSF_0051,
                format!(
                    "No session \"{id}\" is tracked here. A CAEP event is \
                     ABOUT a session — the subject names one — so there is \
                     nothing to compose a subject from. Sign somebody in, or \
                     pick a row from /admin/caep-sessions."
                ),
            ));
        };
        let values = payload_of(body)?;
        let payload =
            caep::build_payload(world, row.uri, &values, &Self::by_hand(body));
        let sent = Json::Object(payload.body.clone());
        let verdict = events::validate_event(row.uri, &sent);
        if !verdict.ok() {
            return Err(Refused::all(codes::STS_SSF_0052, verdict.errors));
        }
        let subject = caep::subject_for(&known);
        let to = self.takers(row.uri, Some(&subject))?;
        self.audit(json!({
            "action": "caep.event.emit", "protocol": "CAEP", "target": id,
            "summary": format!(
                "A CAEP {} was emitted by hand for session {id}", row.name),
            "detail": { "type": row.uri, "streams": to.len() },
        }));
        if to.is_empty() {
            let mut verdict = events::Verdict::default();
            self.stores.caep_row(world, &id, &mut |rows| {
                if let Some(held) = rows.get_mut(&id) {
                    verdict = caep::apply_to_state(world, held, row.uri, &sent);
                }
            });
            if !verdict.ok() {
                self.audit(json!({
                    "action": "protocol.failure", "protocol": "CAEP",
                    "errorCode": codes::STS_SSF_0053.as_str(),
                    "outcome": "refused", "target": id,
                    "summary": format!(
                        "A hand-emitted CAEP {} was refused by the session \
                         register for session {id}", row.name),
                    "detail": { "type": row.uri,
                                "why": verdict.errors.join(" ") },
                }));
            }
            let short = row.uri.strip_prefix(events::CAEP_PREFIX);
            return Ok(Self::sent_nowhere(
                verdict,
                short.unwrap_or(row.uri),
                Some(&subject),
                "session",
            ));
        }
        let event = self.event_of(row.uri, &payload, Some(&subject));
        Ok(self.sent_by_hand(rt, &to, &event, row.name))
    }

    // `caepAction()`.
    fn caep_act(&self, rt: &Handle, action: &str, body: &Json) -> Done {
        let world = self.world();
        match action {
            "emit" => self.caep_emit(rt, body),
            "reset-session" => {
                let id = text(body, "session_id");
                let mut known = false;
                self.stores.caep_row(world, &id, &mut |rows| {
                    known = caep::reset(world, rows, &id);
                });
                if !known {
                    let why = format!("No session \"{id}\" is tracked here.");
                    return Err(Refused::because(codes::STS_SSF_0054, why));
                }
                Ok(done(format!(
                    "The CAEP state of session {id} was reset. The sign-in \
                     itself is untouched — this page is about what has been \
                     SAID about that session, and nobody has been signed out."
                )))
            }
            "clear" => {
                let gone = register::change(&self.stores.caep(), |rows| {
                    caep::clear(world, rows)
                })?;
                Ok(done(format!(
                    "{gone} session row(s) dropped. Nothing was signed out: \
                     this register is a record of what was said, and clearing \
                     it forgets the record rather than ending anything."
                )))
            }
            _ => Err(unknown(codes::STS_SSF_0055, action, &CAEP_ACTIONS)),
        }
    }

    // `riscEmit()`.
    fn risc_emit(&self, rt: &Handle, body: &Json) -> Done {
        let world = self.world();
        let row = Self::type_of(
            Profile::Risc,
            body,
            codes::STS_SSF_0057,
            "RISC's fourteen",
        )?;
        let id = text(body, "account_id");
        let issuer = self.issuer(None);
        let known = register::change(&self.stores.risc(), |rows| {
            Risc::new(world, rows).row_for(&id, &issuer)
        })?;
        let Some(known) = known else {
            return Err(Refused::because(
                codes::STS_SSF_0058,
                "A RISC event is ABOUT an account — the subject names one \
                 and, for eleven of the fourteen types, the subject is the \
                 entire message — so there is nothing to compose one from. \
                 Name an account, or pick a row from /admin/risc-accounts.",
            ));
        };
        let values = payload_of(body)?;
        let why = Reasons {
            initiating_entity: String::new(),
            ..Self::by_hand(body)
        };
        let payload = risc::build_payload(world, row.uri, &values, &why);
        let sent = Json::Object(payload.body.clone());
        let verdict = events::validate_event(row.uri, &sent);
        if !verdict.ok() {
            return Err(Refused::all(codes::STS_SSF_0052, verdict.errors));
        }
        if let Some(why) = risc::refusal(&known, row.uri) {
            return Err(Refused::because(codes::STS_SSF_0059, why));
        }
        let subject = risc::subject_for(world, &known, row.uri);
        let mut advice = events::subject_advice(row.uri, subject.as_ref());
        advice.extend(verdict.warnings);
        if let Gate::Suppressed(why) = risc::gate(world, &known, row.uri) {
            register::change(&self.stores.risc(), |rows| {
                Risc::new(world, rows).count_suppressed(&id);
            })?;
            return Err(Refused {
                more: json!({ "warnings": advice }),
                ..Refused::because(codes::STS_SSF_0060, why)
            });
        }
        let to = self.takers(row.uri, subject.as_ref())?;
        self.audit(json!({
            "action": "risc.event.emit", "protocol": "RISC", "target": id,
            "summary": format!(
                "A RISC {} was emitted by hand for account {id}", row.name),
            "detail": { "type": row.uri, "streams": to.len() },
        }));
        if to.is_empty() {
            let named = subject.clone().unwrap_or_default();
            let mut verdict = register::change(&self.stores.risc(), |rows| {
                rows.get_mut(&id).map_or_else(Default::default, |held| {
                    risc::apply_to_state(world, held, row.uri, &payload, &named)
                })
            })?;
            if !verdict.ok() {
                self.audit(json!({
                    "action": "protocol.failure", "protocol": "RISC",
                    "errorCode": codes::STS_SSF_0059.as_str(),
                    "outcome": "refused", "target": id,
                    "summary": format!(
                        "A hand-emitted RISC {} was refused by the account \
                         register for account {id}", row.name),
                    "detail": { "type": row.uri,
                                "why": verdict.errors.join(" ") },
                }));
            }
            verdict.warnings.extend(advice);
            let short = row.uri.strip_prefix(events::RISC_PREFIX);
            return Ok(Self::sent_nowhere(
                verdict,
                short.unwrap_or(row.uri),
                subject.as_ref(),
                "account",
            ));
        }
        let event = self.event_of(row.uri, &payload, subject.as_ref());
        let mut out = self.sent_by_hand(rt, &to, &event, row.name);
        out["warnings"] = json!(advice);
        Ok(out)
    }

    // `riscAction()`.
    fn risc_act(&self, rt: &Handle, action: &str, body: &Json) -> Done {
        let world = self.world();
        match action {
            "emit" => self.risc_emit(rt, body),
            "reset-account" => {
                let id = text(body, "account_id");
                let kept = register::change(&self.stores.risc(), |rows| {
                    let mut risc = Risc::new(world, rows);
                    risc.reset(&id).then(|| risc.get(&id)).flatten()
                })?;
                let Some(row) = kept else {
                    let why = format!("No account \"{id}\" is tracked here.");
                    return Err(Refused::because(codes::STS_SSF_0061, why));
                };
                Ok(done(format!(
                    "The RISC state of account {id} was reset. The directory \
                     entry is untouched — this page is about what has been \
                     SAID about that account, and nobody has been disabled or \
                     deleted. Its opt state ({}) is the account holder's \
                     choice and was kept (RISC section 2.8, #233).",
                    field(&row, "optOut")
                )))
            }
            "clear" => {
                let gone = register::change(&self.stores.risc(), |rows| {
                    Risc::new(world, rows).clear()
                })?;
                Ok(done(format!(
                    "{gone} account row(s) dropped. Nothing in the directory \
                     changed: this register is a record of what was said, and \
                     clearing it forgets the record rather than deleting \
                     anybody. An account whose holder opted out keeps that \
                     choice (RISC section 2.8, #233)."
                )))
            }
            _ => Err(unknown(codes::STS_SSF_0062, action, &RISC_ACTIONS)),
        }
    }

    // ---- /admin-api/signals -----------------------------------------------

    /// `signals.status(surfaceId)`, with `held` events in its inbox.
    #[tracing::instrument(level = "debug", skip(self, surface))]
    pub(super) fn status_of(&self, surface: &Surface, held: usize) -> Json {
        let record = self.stream_of(surface);
        let feed = record.as_ref().map(|record| {
            let id = field(record, "stream_id");
            Feed {
                record,
                poll_url: format!(
                    "{}{}/ssf/poll?stream_id={}",
                    self.loopback_origin(),
                    self.shared.deps.registry.current_prefix(),
                    sts_mgmt_api::request::encode_component(&id)
                ),
                waiting: self.stores.waiting_on(&id),
            }
        });
        let here = realm::current_id();
        console::surface_status(
            self.world(),
            &here,
            surface,
            held,
            feed.as_ref(),
        )
    }

    // `signalsJson()`: the console's own inbox.
    fn signals_view(&self, asked: &Asked<'_>, console: &Surface) -> Json {
        let rows: Vec<Json> = self
            .stores
            .inbox_of(console.id)
            .iter()
            .rev()
            .map(|(_, entry)| console::describe_entry(entry))
            .collect();
        let total = rows.len();
        let status = self.status_of(console, total);
        let wanted = one_of(asked, "sigq").to_lowercase();
        let members = [
            "name",
            "subject",
            "jti",
            "stream",
            "vocabulary",
            "issuer",
            "audience",
            "types",
        ];
        let (received, _, paging) =
            page(asked, ("received", "events"), &rows.into(), |row| {
                matches(row, &members, &wanted)
            });
        json!({
            "status": status, "received": received,
            "filter": { "received": or_null(wanted) },
            "total": total, "paging": { "received": paging },
        })
    }

    // `pagedReport()`: the partners' signals, the lists that grow paged.
    fn partners_view(&self, asked: &Asked<'_>) -> Json {
        let mut out = self.partners_report(&one_of(asked, "relationship"));
        let (mut counts, mut pagings) = (json!({}), json!({}));
        for (name, noun) in [
            ("received", "signals"),
            ("blocks", "blocks"),
            ("locks", "locks"),
        ] {
            let (shown, total, paging) =
                page(asked, (name, noun), &out[name], |_| true);
            out[name] = shown;
            counts[name] = json!(total);
            pagings[name] = paging;
        }
        out["counts"] = counts;
        out["paging"] = pagings;
        out
    }

    // `clearFor(surfaceId)`.
    fn clear_inbox(&self, surface: &Surface) -> Json {
        let here = realm::current_id();
        let view = self.stores.inbox.in_realm(&here);
        let gone = self
            .stores
            .inbox_of(surface.id)
            .iter()
            .filter(|(key, _)| view.delete(key))
            .count();
        tracing::info!(
            "ssf: the {}'s inbox in the \"{here}\" realm was cleared; {gone} \
             event(s) dropped. The stream is untouched and goes on \
             delivering.",
            surface.label
        );
        json!({ "ok": true, "dropped": gone, "message": format!(
            "{gone} delivered event(s) were dropped from this console's \
             inbox. The stream is untouched and goes on delivering; what was \
             RECORDED about each delivery is still in the audit log, which \
             cannot be cleared.") })
    }
}

/// A read's answer. `None` for an operation that is not one of these.
fn view(here: &Here, asked: &Asked<'_>) -> Option<Result<Json, String>> {
    Some(match asked.operation_id {
        "getSsf" => here.ssf_view(asked),
        "getSsfDeadLetters" => here.letters_view(asked),
        "getCaep" => here.profile_view(asked, Profile::Caep),
        "getCaepSessions" => here.rows_view(asked, Profile::Caep),
        "getRisc" => here.profile_view(asked, Profile::Risc),
        "getRiscAccounts" => here.rows_view(asked, Profile::Risc),
        "getPartnerSignals" => Ok(here.partners_view(asked)),
        "getSignals" => {
            Ok(here.signals_view(asked, receivers::surface_of(CONSOLE)?))
        }
        _ => return None,
    })
}

const CONSOLE: &str = "admin-console";

impl Ssf {
    /// One operation of one of the four families.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let rt = Handle::try_current()
            .inspect_err(|e| tracing::error!("ssf: no runtime: {e}"))
            .ok()?;
        tokio::task::block_in_place(|| {
            self.shared.door.refresh();
            self.seed_once(&self.here("internal"));
            let here = self.here("http");
            if asked.action.is_empty() {
                return Some(match view(&here, asked)? {
                    Ok(body) => Answered {
                        status: 200,
                        body,
                        code: None,
                    },
                    Err(why) => broken(asked.family, &why),
                });
            }
            here.act_of(&rt, asked)
        })
    }
}

// An act or a read that failed, by its family.
fn broken(family: &str, why: &str) -> Answered {
    let code = match family {
        "caep" => codes::STS_API_0019,
        "risc" => codes::STS_API_0020,
        _ => codes::STS_API_0018,
    };
    tracing::error!("admin-api: the {family} operation failed: {why}");
    Answered {
        status: 500,
        body: json!({ "ok": false,
                      "errors": [format!("The action failed: {why}")] }),
        code: Some(code),
    }
}

impl Here {
    fn act_of(&self, rt: &Handle, asked: &Asked<'_>) -> Option<Answered> {
        let (action, body) = (asked.action, asked.body);
        let (protocol, done) = match asked.family {
            "ssf" => ("SSF", self.ssf_act(rt, action, body)),
            "caep" => ("CAEP", self.caep_act(rt, action, body)),
            "risc" => ("RISC", self.risc_act(rt, action, body)),
            "signals" if action == "clear" => {
                let console = receivers::surface_of(CONSOLE)?;
                return Some(Answered {
                    status: 200,
                    body: self.clear_inbox(console),
                    code: None,
                });
            }
            "signals" => {
                let why = format!(
                    "Unknown action \"{action}\". There is one: clear."
                );
                return Some(Answered {
                    status: 400,
                    body: json!({ "ok": false, "errors": [why] }),
                    code: Some(codes::STS_ADMIN_0500),
                });
            }
            _ => return None,
        };
        // What was tried and not done is answered as a refusal is.
        let body = done.unwrap_or_else(|no| {
            self.audit(json!({
                "action": "protocol.failure", "protocol": protocol,
                "errorCode": no.code.as_str(), "outcome": "refused",
                "target": action,
                "summary": format!(
                    "The {protocol} console action \"{action}\" was refused"),
                "detail": { "why": no.errors.join(" ") },
            }));
            let mut body = object(json!({ "ok": false, "errors": no.errors }));
            body.extend(object(no.more));
            body.into()
        });
        let ok = body["ok"] == json!(true);
        Some(Answered {
            status: if ok { 200 } else { 400 },
            body,
            code: (!ok).then_some(codes::STS_ADMIN_0567),
        })
    }
}
