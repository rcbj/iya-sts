// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SERVICE ACCOUNTS AS THE CONSOLE READS THEM (`admin-core/admin_views.ts`'s
//! `serviceAccountJson()` and `serviceAccountsMonitorJson()`): one person's
//! drill-down member, and Monitoring's list with its totals.
//!
//! The rotation's state is what the entry holds. Nothing in this runtime
//! rotates a password yet, so an account that only ever lived here shows
//! none.

use std::sync::Arc;

use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::{json, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_policy::kinds::service_account::ServiceAccountPolicy;
use sts_registers::ownership::Ownership;
use sts_registers::port::ServiceAccounts as _;
use sts_registers::service_accounts::ServiceAccountRegister;

use super::views::text_of;
use super::LiveDir;
use crate::family_policy::PersonAttributes;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// The profile a realm's rotation settings are read from.
const DEFAULT_PROFILE: &str = "default";

/// The service accounts' views.
pub struct ConsoleServiceAccounts {
    pub accounts: Arc<ServiceAccountRegister>,
    pub ownership: Arc<Ownership>,
    pub dir: Arc<LiveDir>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
}

/// `serviceAccountPolicy.rotation(profile)`, as far as a page shows it.
struct Rotation {
    enabled: bool,
    interval_ms: i64,
    alarm_failures: f64,
}

impl Rotation {
    fn of(profile: &Json) -> Rotation {
        // `Number(value) || dflt`, held to its range.
        let held = |name: &str, dflt: f64, most: f64| {
            let n = profile[name].as_f64().filter(|n| *n != 0.0);
            n.unwrap_or(dflt).clamp(1.0, most)
        };
        let days = held("rotationIntervalDays", 30.0, 3650.0);
        Rotation {
            enabled: profile["rotationEnabled"] == true,
            interval_ms: (days * DAY_MS as f64) as i64,
            alarm_failures: held("rotationAlarmFailures", 3.0, 100.0),
        }
    }
}

// A moment in milliseconds as text, `null` for none.
fn moment(ms: i64) -> Json {
    DateTime::from_timestamp_millis(ms)
        .map_or(Json::Null, |at| json!(sts_core::time::iso(at)))
}

// The moment a generalized time names, `None` for one that does not read.
fn moment_of(generalized: &str) -> Option<i64> {
    let digits = generalized.get(..14)?;
    let at = NaiveDateTime::parse_from_str(digits, "%Y%m%d%H%M%S").ok()?;
    Some(at.and_utc().timestamp_millis())
}

fn or_null(value: &Json) -> Json {
    match value.as_str() {
        Some("") | None => Json::Null,
        Some(text) => json!(text),
    }
}

impl ConsoleServiceAccounts {
    /// Every service account's name, folded as a person's key is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn folded_names(&self) -> std::collections::HashSet<String> {
        let names = self.accounts.names().into_iter();
        names.map(|name| name.to_lowercase()).collect()
    }

    /// `serviceAccountJson(key)`, null for an ordinary person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn one(&self, key: &str) -> Json {
        let facts = self.accounts.of(key);
        if facts.is_null() {
            return Json::Null;
        }
        let name = facts["username"].as_str().unwrap_or(key).to_string();
        let policies = PersonAttributes::new(
            self.dir.clone(),
            self.settings.clone(),
            self.mode.clone(),
        );
        let reads = policies.reads();
        let kind = reads.service_accounts();
        let profile = kind.profile_for_reference(
            &realm::current_id(),
            &facts["policy"],
            &name,
        );
        let rotation = Rotation::of(&profile);
        let pushed =
            facts["destination"].as_str().is_some_and(|d| !d.is_empty());
        let rotated = facts["rotatedAt"].as_str().and_then(moment_of);
        let failures = &facts["rotation"]["failures"];
        let until = facts["previousPasswordExpires"].as_i64().unwrap_or(0);
        let attempt = facts["rotation"]["lastAttempt"].as_i64().unwrap_or(0);
        let object = self.ownership.object_of("service-account", &name);
        let doors: Vec<&str> = ServiceAccountPolicy::doors()
            .iter()
            .filter(|door| profile[door.key.as_str()] == true)
            .map(|door| door.id.as_str())
            .collect();
        json!({
            "owners": facts["owners"],
            "ownership": {
                "kind": "service-account", "name": name,
                "marked": object["marked"],
                "protected": object["protected"],
                "reasons": object["reasons"],
            },
            "destination": or_null(&facts["destination"]),
            "secretName": or_null(&facts["secretName"]),
            "rotatedAt": or_null(&facts["rotatedAt"]),
            "previousPasswordUntil": if until > Utc::now().timestamp_millis() {
                moment(until)
            } else {
                Json::Null
            },
            "rotation": {
                "enabled": rotation.enabled,
                "rotates": pushed,
                "nextDueAt": match rotated.filter(|_| pushed) {
                    Some(at) => moment(at + rotation.interval_ms),
                    None => Json::Null,
                },
                "failures": failures,
                "lastError": or_null(&facts["rotation"]["lastError"]),
                "lastAttemptAt": if attempt == 0 {
                    Json::Null
                } else {
                    moment(attempt)
                },
                "alarm": failures.as_f64().unwrap_or(0.0)
                    >= rotation.alarm_failures,
            },
            "policy": {
                "exemptFromSecondFactor":
                    profile["exemptFromSecondFactor"] == true,
                "allowBrowserSignIn": profile["allowBrowserSignIn"] == true,
                "doors": doors,
                "requiresOwner": profile["requireOwner"] == true,
                "from": profile["from"], "name": profile["name"],
            },
        })
    }

    /// `GET /admin-api/service-accounts`: one account's facts for `account`,
    /// which its owner may ask, or the realm's list with its totals.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>) -> Json {
        let one = text_of(asked.query, "account");
        let one = one.trim();
        if !one.is_empty() {
            let facts = self.accounts.of(one);
            return json!({ "found": !facts.is_null(), "account": facts });
        }
        let policies = PersonAttributes::new(
            self.dir.clone(),
            self.settings.clone(),
            self.mode.clone(),
        );
        let reads = policies.reads();
        let profile = reads
            .service_accounts()
            .read(&realm::current_id(), Some(DEFAULT_PROFILE));
        let rotation = Rotation::of(&profile);
        let mut names = self.accounts.names();
        names.sort();
        let all: Vec<Json> = names
            .into_iter()
            .filter_map(|name| {
                let mut row = self.one(&name);
                // One removed since it was listed.
                row.as_object_mut()?.insert("username".into(), json!(name));
                Some(row)
            })
            .collect();
        let fails = |row: &Json| {
            row["rotation"]["failures"].as_f64().unwrap_or(0.0) > 0.0
        };
        let count =
            |is: &dyn Fn(&Json) -> bool| all.iter().filter(|r| is(r)).count();
        let totals = json!({
            "accounts": all.len(),
            "withDestination": count(&|r| !r["destination"].is_null()),
            "rotating": count(&|r| r["rotation"]["rotates"] == true),
            "failing": count(&fails),
            "alarms": count(&|r| r["rotation"]["alarm"] == true),
        });
        let failing = text_of(asked.query, "failing") == "true";
        let rows: Vec<Json> =
            all.into_iter().filter(|r| !failing || fails(r)).collect();
        let paging = Paging::of(asked.query, rows.len(), Options::default());
        json!({
            "policy": {
                "rotationEnabled": rotation.enabled,
                "intervalDays": profile["rotationIntervalDays"],
                "overlapMinutes": profile["rotationOverlapMinutes"],
                "alarmFailures": rotation.alarm_failures as i64,
                "from": profile["from"],
            },
            "totals": totals,
            "filter": { "failing": failing },
            "accounts": paging.slice(&rows),
            "paging": paging.to_json(),
        })
    }
}
