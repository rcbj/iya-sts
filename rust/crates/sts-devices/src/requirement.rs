// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A COMPLIANT DEVICE FOR EVERY ADMINISTRATOR
//! (`common/admin_device_requirement.ts`). Asked for by
//! `devices.requireCompliantDeviceForAdmin`, it holds only once it is
//! ARMED: by the first administrator who signs in from a compliant device,
//! or at the end of a window that opens with the first one let in at all.
//! Holding before that would lock everybody out of the pages a device is
//! registered on.
//!
//! The latch is two rows of a store every node shares. Setting one that is
//! set already changes nothing that is read, so two nodes may arm at once.

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_credentials::js::{number_opt, string_or};

use crate::model::iso;
use crate::register::World;

const ARMED: &str = "armed";
const WINDOW: &str = "window";
/// The setting that asks for it.
pub const SETTING: &str = "devices.requireCompliantDeviceForAdmin";
pub const WINDOW_SETTING: &str = "devices.adminRequirementArmAfterDays";
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const ADMIN_SCOPES: [&str; 4] = [
    "admin:read",
    "admin:write",
    "admin:security",
    "admin:console",
];
const CONSOLE_CLIENT: &str = "sts-admin-console";
const TOKEN_KINDS: [&str; 3] = [
    "issue-access-token",
    "issue-refresh-token",
    "issue-id-token",
];

/// What the requirement asks of the service around it.
pub trait Latch: World {
    /// A row of `devices.adminRequirement` in the ambient realm.
    fn row(&self, key: &str) -> Option<Json>;
    fn set_row(&self, key: &str, row: Json);
    /// `mode.requiresCompliantDeviceForAdmin()`.
    fn mode_requires(&self) -> bool;
    /// Whether the person reads or writes in the console.
    fn is_administrator(&self, username: &str) -> bool;
    fn audit(&self, row: &Json);
}

/// `inForce()`: asked for, armed or not.
#[tracing::instrument(level = "debug", skip_all)]
pub fn in_force(of: &dyn Latch) -> bool {
    match string_or(Some(&of.setting(SETTING)), "auto").as_str() {
        "on" => true,
        "off" => false,
        _ => of.mode_requires(),
    }
}

/// `enforced()`: asked for, and armed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enforced(of: &dyn Latch) -> bool {
    if !in_force(of) {
        return false;
    }
    arm_at_deadline(of);
    of.row(ARMED).is_some()
}

// `windowDays()`.
fn window_days(of: &dyn Latch) -> i64 {
    let days = sts_credentials::js::number(&of.setting(WINDOW_SETTING));
    if days.is_finite() && days > 0.0 {
        days.floor() as i64
    } else {
        0
    }
}

fn at(row: Option<Json>) -> i64 {
    row.map_or(0, |row| number_opt(row.get("at")) as i64)
}

// `deadline()`: 0 for none.
fn deadline(of: &dyn Latch) -> i64 {
    let days = window_days(of);
    if days == 0 {
        return 0;
    }
    match at(of.row(WINDOW)) {
        start if start > 0 => start + days * DAY_MS,
        _ => 0,
    }
}

fn arm_at_deadline(of: &dyn Latch) {
    let end = deadline(of);
    if end <= 0 || of.now_ms() < end {
        return;
    }
    let days = window_days(of);
    arm(
        of,
        "system",
        format!(
            "the administrative surface now requires a compliant registered \
             device ({SETTING}): the auto-arm window ({WINDOW_SETTING} = \
             {days}) closed at {}",
            iso(end)
        ),
        json!({
            "window": days, "windowStartedAt": iso(end - days * DAY_MS),
        }),
        &format!("its auto-arm window of {days} day(s) closed"),
    );
}

fn arm(
    of: &dyn Latch,
    actor: &str,
    summary: String,
    detail: Json,
    because: &str,
) {
    if of.row(ARMED).is_some() {
        return;
    }
    of.set_row(ARMED, json!({ "at": of.now_ms() }));
    tracing::info!(
        "admin_device_requirement: realm \"{}\" is ARMED: {because}, and \
         from now on every administrator needs a compliant registered \
         device.",
        realm::current_id()
    );
    of.audit(&json!({
        "action": "device.admin-requirement-armed", "actor": actor,
        "protocol": "OAuth 2.0 / OIDC", "channel": "http", "target": "",
        "summary": summary, "detail": detail,
    }));
}

/// `isAdminSurface()`: a person's token for the console, or with one of
/// the management API's scopes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_admin_surface(asked: &Json) -> bool {
    let subject = &asked["subject"];
    let kind = string_or(asked.get("kind"), "");
    if subject["kind"] != "user"
        || string_or(subject.get("name"), "").is_empty()
        || !TOKEN_KINDS.contains(&kind.as_str())
    {
        return false;
    }
    asked["application"] == CONSOLE_CLIENT
        || asked["scopes"].as_array().is_some_and(|scopes| {
            scopes
                .iter()
                .filter_map(Json::as_str)
                .any(|one| ADMIN_SCOPES.contains(&one))
        })
}

/// `compliantFor()`: a compliant device the person may administer from,
/// theirs or an application's.
#[tracing::instrument(level = "debug", skip(of, fact))]
pub fn compliant_for(of: &dyn World, fact: &Json, username: &str) -> bool {
    let owned = fact["ownerKind"] == "application"
        || (fact["ownerKind"] == "person" && fact["ownerName"] == username);
    let attested = of.setting("devices.compliantDeviceAttested") != true
        || fact["attestation"] == "attested";
    owned
        && attested
        && fact["compliance"] == "compliant"
        && fact["status"] != "compromised"
}

/// `noteAllowed()`: a token was issued. An administrator's opens the
/// window, and from a compliant device arms it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn note_allowed(of: &dyn Latch, asked: &Json, device: Option<&Json>) {
    let username = string_or(asked["subject"].get("name"), "");
    if sts_credentials::js::truthy_opt(asked.get("preview"))
        || !is_admin_surface(asked)
        || !in_force(of)
        || of.row(ARMED).is_some()
        || !of.is_administrator(&username)
    {
        return;
    }
    let days = window_days(of);
    if days > 0 && of.row(WINDOW).is_none() {
        let now = of.now_ms();
        of.set_row(WINDOW, json!({ "at": now }));
        tracing::warn!(
            "admin_device_requirement: realm \"{}\": {username} is the \
             first console administrator admitted with {WINDOW_SETTING} = \
             {days}; the compliant-device requirement ARMS at {} whether or \
             not anybody has proven a compliant device.",
            realm::current_id(),
            iso(now + days * DAY_MS)
        );
    }
    let Some(fact) = device.filter(|f| compliant_for(of, f, &username)) else {
        return;
    };
    let id = string_or(fact.get("id"), "");
    arm(
        of,
        &username,
        format!(
            "the administrative surface now requires a compliant registered \
             device ({SETTING}): {username} signed in from one"
        ),
        json!({
            "device": id,
            "application": string_or(asked.get("application"), ""),
        }),
        &format!(
            "{username} was issued an administrative credential from \
             compliant device {id}"
        ),
    );
}

/// `view()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn view(of: &dyn Latch) -> Json {
    let asked = in_force(of);
    if asked {
        arm_at_deadline(of);
    }
    let armed = of.row(ARMED);
    let is_armed = armed.is_some();
    let days = window_days(of);
    let started = if days > 0 { at(of.row(WINDOW)) } else { 0 };
    let due = if asked && !is_armed { deadline(of) } else { 0 };
    let when = |ms: i64| if ms > 0 { iso(ms) } else { String::new() };
    let left = (due - of.now_ms()).max(0) as u64;
    json!({
        "setting": SETTING,
        "value": string_or(Some(&of.setting(SETTING)), "auto"),
        "inForce": asked,
        "armed": is_armed,
        "armedAt": when(at(armed)),
        "windowSetting": WINDOW_SETTING,
        "armAfterDays": days,
        "windowStartedAt": when(started),
        "armsAt": when(due),
        "armsInSeconds": if due > 0 { left.div_ceil(1000) } else { 0 },
    })
}
