// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ROWS MADE OF THE SERVICE'S OWN RECORDS: the audit log
//! (`auditEvents`, `authActivity`, `passkeyCeremonies`), the sign-in
//! mechanisms, and the report jobs. An address, a session, a summary and a
//! presented credential are never copied.
//!
//! Every row of a source is made here, so nothing below carries a span.

use serde_json::{json, Map, Value as Json};
use sts_credentials::js::{num, number_opt};
use sts_xacml::js::js_text;

use crate::js::{self, date_parse, member};
use crate::rows::Row;

fn row(value: Json) -> Row {
    match value {
        Json::Object(row) => row,
        _ => Map::new(),
    }
}

/// `reportLdapTime()`: a GeneralizedTime, or any date, as an instant; null
/// for neither.
// A hot path: no span.
pub fn ldap_time(value: &str) -> Json {
    let bytes = value.as_bytes();
    let digits =
        bytes.len() >= 14 && bytes[..14].iter().all(u8::is_ascii_digit);
    if digits && value.ends_with('Z') {
        return json!(format!(
            "{}-{}-{}T{}:{}:{}Z",
            &value[..4],
            &value[4..6],
            &value[6..8],
            &value[8..10],
            &value[10..12],
            &value[12..14]
        ));
    }
    if value.is_empty() {
        return Json::Null;
    }
    date_parse(value)
        .and_then(js::iso)
        .map_or(Json::Null, Json::from)
}

/// `reportAuditTime()`: seconds or milliseconds.
fn audit_time(at: Option<&Json>) -> Json {
    let at = number_opt(at);
    if !at.is_finite() {
        return Json::Null;
    }
    let ms = if at > 1e12 { at } else { at * 1000.0 };
    js::iso(ms as i64).map_or(Json::Null, Json::from)
}

fn day(when: &Json) -> &str {
    when.as_str().and_then(|text| text.get(..10)).unwrap_or("")
}

/// `auditEvents`.
// A hot path: no span.
pub fn audit(event: &Json) -> Row {
    row(json!({
        "timestamp": audit_time(event.get("at")),
        "category": member(event, "category"),
        "action": member(event, "action"),
        "outcome": member(event, "outcome"),
        "actor": member(event, "actor"),
    }))
}

const ATTEMPTS: [&str; 4] = [
    "authentication",
    "authentication.refused",
    "session.refuse",
    "session.refused",
];

/// `reportActivityRows()`: a sign-in attempt; `None` for any other event.
// A hot path: no span.
pub fn activity(event: &Json) -> Option<Row> {
    let action = event["action"].as_str().unwrap_or("");
    if !ATTEMPTS.contains(&action) {
        return None;
    }
    let detail = &event["detail"];
    let either = |a: &str, b: &str| match member(detail, a) {
        none if none.is_empty() => member(detail, b),
        said => said,
    };
    let when = audit_time(event.get("at"));
    Some(row(json!({
        "day": day(&when),
        "timestamp": when,
        "outcome": member(event, "outcome"),
        "mechanism": either("method", "amr"),
        "actor": member(event, "actor"),
        "application": either("application", "client_id"),
        "protocol": member(event, "protocol"),
    })))
}

/// The authenticator's three facts and the client's two, of either shape a
/// row was written in (`WebauthnCeremonies.unfold()`, #1108, #1114).
fn unfold(d: &Json) -> [String; 5] {
    let [attachment, transports, attestation] =
        match d["authenticator"].as_str() {
            Some(folded) => {
                let mut parts = folded.splitn(3, '|').map(str::to_string);
                [(); 3].map(|()| parts.next().unwrap_or_default())
            }
            None => ["attachment", "transports", "attestation"]
                .map(|name| member(d, name)),
        };
    let said = member(d, "client");
    let (client, after) = said.split_once('|').unwrap_or((&said, ""));
    let capabilities = if d.get("capabilities").is_some() {
        member(d, "capabilities")
    } else {
        after.to_string()
    };
    [
        attachment,
        transports,
        attestation,
        client.to_string(),
        capabilities,
    ]
}

/// `PasskeyCeremonyRows.rowsOf()`: a passkey ceremony, or a classical
/// sign-in by a holder of a post-quantum key; `None` for any other event.
// A hot path: no span.
pub fn ceremony(
    event: &Json,
    is_post_quantum: &dyn Fn(&str) -> bool,
) -> Option<Row> {
    let kind = match event["action"].as_str()? {
        "webauthn.ceremony" => "ceremony",
        "webauthn.algorithm-mismatch" => "algorithm-mismatch",
        _ => return None,
    };
    let d = &event["detail"];
    let mismatch = kind == "algorithm-mismatch";
    let own = |name: &str| {
        if mismatch {
            String::new()
        } else {
            member(d, name)
        }
    };
    let when = js::iso_or_null(event["at"].as_f64());
    let when = when.as_str().unwrap_or("");
    let algorithm = member(d, if mismatch { "used" } else { "algorithm" });
    // After the first `|` is the client rule that narrowed the offer.
    let raw = own("offered");
    let (offered, rule) = raw.split_once('|').unwrap_or((&raw, ""));
    let names: Vec<&str> = offered
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    let [attachment, transports, attestation, client, capabilities] =
        if mismatch {
            let empty = String::new;
            [empty(), empty(), empty(), member(d, "client"), empty()]
        } else {
            unfold(d)
        };
    let lane = match member(d, "lane") {
        // The name a row before #2444 has for it.
        old if old == "classical" => "primary".to_string(),
        lane => lane,
    };
    let duration = match &d["durationMs"] {
        Json::Number(ms) => json!(ms),
        Json::String(ms) => match ms.trim().parse::<f64>() {
            Ok(ms) if ms.is_finite() => json!(ms),
            _ => Json::Null,
        },
        _ => Json::Null,
    };
    Some(row(json!({
        "timestamp": when,
        "day": when.get(..10).unwrap_or(""),
        "kind": kind,
        "ceremony": own("ceremony"),
        "door": member(d, "door"),
        "outcome": member(event, "outcome"),
        "errorCode": member(event, "errorCode"),
        "actor": member(event, "actor"),
        "application": member(d, "application"),
        "role": member(d, "role"),
        "lane": lane,
        "offered": offered.trim(),
        "offerRule": rule.trim(),
        "offeredFirst": names.first().unwrap_or(&""),
        "postQuantumOffered": names.iter().any(|one| is_post_quantum(one)),
        "algorithm": algorithm,
        "postQuantum": is_post_quantum(algorithm.trim()),
        "held": if mismatch { member(d, "held") } else { String::new() },
        "client": client,
        "clientError": member(d, "clientError"),
        "capabilities": capabilities,
        "attachment": attachment,
        "transports": transports,
        "attestation": attestation,
        "durationMs": duration,
    })))
}

/// `MECHANISMS`: a mechanism's id and kind, and the realm policy's two
/// switches for it.
const MECHANISMS: [(&str, &str, &str, &str); 11] = [
    (
        "password",
        "both",
        "passwordPrimary",
        "passwordSecondFactor",
    ),
    ("passkey", "primary", "passkeyPrimary", ""),
    ("securityKey", "second", "", "securityKeySecondFactor"),
    ("totp", "second", "", "totpSecondFactor"),
    ("recoveryCode", "second", "", "recoveryCodeSecondFactor"),
    (
        "emailCode",
        "other",
        "emailCodePrimary",
        "emailCodeSecondFactor",
    ),
    (
        "emailLink",
        "other",
        "emailLinkPrimary",
        "emailLinkSecondFactor",
    ),
    ("certificate", "primary", "certificatePrimary", ""),
    ("kerberos", "primary", "kerberosPrimary", ""),
    ("wallet", "both", "walletPrimary", "walletSecondFactor"),
    ("federation", "primary", "federationPrimary", ""),
];

/// The realm's own mechanisms, by its authentication policy.
// A hot path: no span.
pub fn realm_mechanisms(policy: &Json) -> Vec<Row> {
    let on = |name: &str| {
        let value = &policy[name];
        *value == json!(true) || value == "TRUE" || value == "true"
    };
    MECHANISMS
        .iter()
        .map(|(id, kind, primary, second)| {
            row(json!({
                "id": id, "type": kind, "enabled": on(primary) || on(second),
                "application": "realm", "group": "", "policy": "default",
            }))
        })
        .collect()
}

/// `reportPolicyRows()`: a row for each mechanism a named policy lists, for
/// the application or the group that names it. A policy that does not exist
/// allows nothing and has no row.
// A hot path: no span.
pub fn policy_mechanisms(
    named: &Json,
    application: &str,
    group: &str,
) -> Vec<Row> {
    if named["missing"] == json!(true) {
        return Vec::new();
    }
    let policy = match member(named, "policy") {
        none if none.is_empty() => "default".to_string(),
        policy => policy,
    };
    let listed = |list: &str, kind: &str| -> Vec<Row> {
        let mut seen: Vec<String> = Vec::new();
        for one in named[list].as_array().into_iter().flatten() {
            let one = js::text(one).trim().to_string();
            if !one.is_empty() && !seen.contains(&one) {
                seen.push(one);
            }
        }
        seen.iter()
            .map(|id| {
                row(json!({
                    "id": id, "type": kind, "enabled": true,
                    "application": application, "group": group,
                    "policy": policy,
                }))
            })
            .collect()
    };
    let mut out = listed("mechanisms", "primary");
    out.extend(listed("secondFactors", "second"));
    out
}

/// `reportAttributeSourceRows()`: a source's row. Where its database is and
/// what it is signed in to with are no fields.
// A hot path: no span.
pub fn attribute_source(source: &Json) -> Row {
    let text = |name: &str| js_text(&source[name]);
    let refresh = match &source["refresh"] {
        Json::Array(all) => {
            let all: Vec<String> = all.iter().map(js::text).collect();
            all.join(",")
        }
        _ => text("refresh"),
    };
    let is_on = &source["enabled"];
    row(json!({
        "id": text("id"), "dialect": text("dialect"),
        "database": text("database"), "table": text("table"),
        "keyAttribute": text("keyAttribute"), "mode": refresh,
        "onFailure": text("onFailure"),
        "enabled": *is_on == json!(true) || *is_on == json!("true"),
    }))
}

/// `reportJobs`: a job's row.
// A hot path: no span.
pub fn job(job: &Json) -> Row {
    row(json!({
        "id": job["id"], "status": job["status"], "format": job["format"],
        "submittedAt": js::iso_or_null(job["submittedAt"].as_f64()),
        "completedAt": js::iso_or_null(job["completedAt"].as_f64()),
        "byteSize": job["byteSize"],
    }))
}

const PEOPLE: [&str; 7] = [
    "people",
    "holding",
    "postQuantumOnly",
    "classicalOnly",
    "both",
    "none",
    "withPostQuantum",
];

/// A row of a day, every field of the source there (`blank()`).
fn of_day(day: &Json, scope: &str) -> Map<String, Json> {
    let mut out = Map::from_iter(PEOPLE.map(|n| (n.to_string(), Json::Null)));
    let blank = json!({
        "day": member(day, "day"), "countedAt": day["countedAt"],
        "scope": scope, "name": "", "coseAlg": null, "lane": "",
        "postQuantum": null, "count": null, "postQuantumKeys": null,
        "postQuantumShare": null, "postQuantumRequired": "",
        "members": null, "complete": null, "counted": true,
    });
    out.extend(blank.as_object().cloned().unwrap_or_default());
    out
}

/// The people and the keys of a realm's or a profile's row (`fill()`).
fn fill(out: &mut Map<String, Json>, people: &Json, keys: &Json) {
    for name in PEOPLE {
        let from = if name == "people" { "total" } else { name };
        out.insert(name.into(), people[from].clone());
    }
    out.insert("count".into(), keys["total"].clone());
    out.insert("postQuantumKeys".into(), keys["postQuantum"].clone());
    let counted = |name: &str| people[name].as_f64();
    // Of the people who hold a passkey at all; no figure where nobody does.
    if let (Some(all), Some(some)) =
        (counted("holding"), counted("withPostQuantum"))
    {
        if all > 0.0 {
            let share = (some * 1000.0 / all).round() / 10.0;
            out.insert("postQuantumShare".into(), json!(share));
        }
    }
}

/// `PasskeyHistoryRows.rowsOf()`: the rows of one day of `passkeyHistory`,
/// the realm's, then each profile's, algorithm's, lane's and attestation
/// algorithm's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn passkey_day(day: &Json) -> Vec<Row> {
    let mut out = Vec::new();
    if member(day, "day").is_empty() {
        return out;
    }
    let each = |of: &Json| of.as_array().cloned().unwrap_or_default();
    let mut realm = of_day(day, "realm");
    fill(&mut realm, &day["people"], &day["keys"]);
    out.push(realm);
    for one in each(&day["profiles"]) {
        let mut to = of_day(day, "profile");
        let is_counted = one["counted"] == json!(true);
        to.insert("name".into(), json!(member(&one, "name")));
        let required = member(&one, "postQuantumRequired");
        to.insert("postQuantumRequired".into(), json!(required));
        to.insert("counted".into(), json!(is_counted));
        if is_counted {
            fill(&mut to, &one["people"], &one["keys"]);
            to.insert("members".into(), one["members"].clone());
            let is_complete = one["complete"] != json!(false);
            to.insert("complete".into(), json!(is_complete));
        }
        out.push(to);
    }
    // The primary lane was called `classical` before #2444.
    let lane_of = |said: &str| match said {
        "classical" => "primary".to_string(),
        said => said.to_string(),
    };
    let algorithm = |scope: &str, one: &Json| {
        let mut to = of_day(day, scope);
        to.insert("name".into(), json!(member(one, "algorithm")));
        to.insert("coseAlg".into(), one["coseAlg"].clone());
        let is_pq = one["postQuantum"] == json!(true);
        to.insert("postQuantum".into(), json!(is_pq));
        to.insert("count".into(), one["count"].clone());
        to
    };
    for one in each(&day["keys"]["byAlgorithm"]) {
        let mut to = algorithm("algorithm", &one);
        to.insert("lane".into(), json!(lane_of(&member(&one, "lane"))));
        out.push(to);
    }
    // One stored on the day of that change may hold both names.
    let mut lanes = std::collections::BTreeMap::new();
    let stored = day["keys"]["byLane"].as_object();
    for (lane, n) in stored.into_iter().flatten() {
        *lanes.entry(lane_of(lane)).or_insert(0) += n.as_i64().unwrap_or(0);
    }
    for (lane, n) in lanes {
        let mut to = of_day(day, "lane");
        to.insert("name".into(), json!(lane));
        to.insert("lane".into(), json!(lane));
        to.insert("count".into(), json!(n));
        out.push(to);
    }
    for one in each(&day["attestation"]) {
        out.push(algorithm("attestation", &one));
    }
    out
}

const DAY_MS: f64 = 86_400_000.0;

/// `Number(row[name]) || 0`.
fn count_of(row: &Json, name: &str) -> f64 {
    let n = number_opt(row.get(name));
    if n.is_nan() {
        0.0
    } else {
        n
    }
}

/// `reportPostLoginRow()`: a row of `postLoginProgress`, of what is held of
/// one person and one activity, and where they stand at `now`.
///
/// A row says which profile it was written under and the days that allowed.
/// One written before rows did is read under `profile_now`'s, a profile's
/// name and its days.
// A hot path: asked for every person and activity a report reads. No span.
pub fn post_login_progress(
    username: &str,
    activity: &str,
    held: &Json,
    now: f64,
    profile_now: impl FnOnce() -> (String, f64),
) -> Row {
    let word = |name: &str| match &held[name] {
        Json::Null | Json::Bool(false) => String::new(),
        said => js_text(said),
    };
    let at = |name: &str| js::iso_or_null(Some(count_of(held, name)));
    let counted = |name: &str| num(count_of(held, name));
    let recorded = held["profile"].as_str().filter(|name| !name.is_empty());
    let (profile, allowed) = match recorded {
        Some(name) => (name.to_string(), 0.0),
        None => profile_now(),
    };
    let days = if held["graceDays"].is_null() {
        allowed
    } else {
        count_of(held, "graceDays")
    };
    let invited = count_of(held, "invitedAt");
    let deadline = if days > 0.0 && invited != 0.0 {
        invited + days * DAY_MS
    } else {
        0.0
    };
    let is_done = count_of(held, "doneAt") > 0.0;
    let has_ended = deadline > 0.0 && !is_done && now >= deadline;
    let progress = if is_done {
        "done"
    } else if has_ended {
        "past-grace"
    } else if count_of(held, "snoozedUntil") > now {
        "snoozed"
    } else if invited <= 0.0 && count_of(held, "mails") > 0.0 {
        "mailed"
    } else {
        "asked"
    };
    row(json!({
        "username": username,
        "activity": activity,
        "profile": profile,
        "role": word("role"),
        "progress": progress,
        "invitedAt": at("invitedAt"),
        "snoozedUntil": at("snoozedUntil"),
        "asks": counted("asks"),
        "skips": counted("skips"),
        "done": is_done,
        "doneAt": at("doneAt"),
        "deadline": js::iso_or_null(Some(deadline)),
        "graceEnded": has_ended,
        "askedBy": word("askedBy"),
        "mailedBy": word("mailedBy"),
        "mails": counted("mails"),
        "firstMailedAt": at("firstMailedAt"),
        "lastMailedAt": at("lastMailedAt"),
    }))
}
