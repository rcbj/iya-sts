// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `xacml/xacml_monitor.ts`: how often each asker asked the engine and what
//! came of it, for `/admin/xacml/monitor`. Who the askers are is Node's own
//! list (`tests/tools/export-xacml-admin.js`).
//!
//! **A decision somebody else enforces is counted and is neither allowed nor
//! refused**: this service saw the answer and never the enforcement, so for
//! such an asker both are null, and
//! `allowed + refused + unenforced == decisions` holds in every total.
//!
//! **EACH PROCESS KEEPS A ROW OF ITS OWN** and a page adds them up
//! (`xacml_monitor.counters`, `merge: 'own'`): a count is an increment, which
//! two processes writing one row would lose.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{Merge, RealmMap, Reason, StoreHandles, StoreSpec};
use sts_pdp::js;

use crate::surface;

/// The counts that add up across nodes, under Node's names.
const COUNTS: [&str; 9] = [
    "decisions",
    "allowed",
    "refused",
    "permit",
    "deny",
    "notApplicable",
    "indeterminate",
    "other",
    "undischargeable",
];

/// The store the counts are kept in.
pub const HANDLE: &str = "xacml_monitor.counters";

/// `replication.remoteRows()` of the counters: what every other process
/// holds for one asker of a realm.
pub type Others = Arc<dyn Fn(&str, &str) -> Vec<Json> + Send + Sync>;

/// `emptyRow()`.
fn empty() -> Json {
    let mut out: Map<String, Json> = COUNTS
        .iter()
        .map(|name| (name.to_string(), json!(0)))
        .collect();
    for name in ["lastAt", "lastDecision", "lastAllowed"] {
        out.insert(name.into(), Json::Null);
    }
    Json::Object(out)
}

fn add(row: &mut Json, name: &str, n: f64) {
    row[name] = js::json_number(count_of(row, name) + n);
}

/// What the page says besides the counts.
pub struct Facts<'a> {
    /// `{ total, enabled, root }`.
    pub policies: Json,
    /// The remote enforcement points' rows (`peps.all()`).
    pub remote: &'a [Json],
    pub enabled: bool,
    pub remote_peps_enabled: bool,
    /// `{ id, name }`.
    pub realm: Json,
}

/// The counters, by realm and asker.
#[allow(missing_debug_implementations)]
pub struct Monitor {
    counters: RealmMap<Json>,
    // One count at a time: a row is read, added to and written back.
    adding: Mutex<()>,
    others: Others,
    since: String,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn asker(id: &str) -> Option<&'static Json> {
    surface::rows("askers").iter().find(|one| one["id"] == id)
}

fn enforces(definition: &Json) -> bool {
    definition["enforces"] == true
}

/// `Number(row[name] || 0)`.
fn count_of(row: &Json, name: &str) -> f64 {
    js::finite(row.get(name)).unwrap_or(0.0)
}

impl Monitor {
    /// Declares the store, before the store of the process opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        others: Others,
    ) -> Monitor {
        let spec = StoreSpec {
            merge: Merge::Own,
            independent: Some(Reason::new(
                "a count of decisions made is no part of the decision's \
                 unit",
            )),
            ..StoreSpec::persisted(HANDLE)
        };
        Monitor {
            counters: RealmMap::new(lifecycle, handles, spec),
            adding: Mutex::new(()),
            others,
            since: now(),
        }
    }

    /// `record()`. An asker nobody described is reported and not counted.
    /// `allowed` is not read where the asker does not enforce.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn record(&self, realm: &str, id: &str, decision: &str, allowed: bool) {
        let Some(definition) = asker(id) else {
            tracing::warn!(
                "{}xacml: a decision was recorded against \"{id}\", which is \
                 not one of the {} askers the monitor knows about. It is NOT \
                 counted.",
                tag(codes::STS_XACML_0063),
                surface::rows("askers").len()
            );
            return;
        };
        let bucket = match decision {
            "Permit" => "permit",
            "Deny" => "deny",
            "NotApplicable" => "notApplicable",
            "Indeterminate" => "indeterminate",
            _ => "other",
        };
        let counters = self.counters.in_realm(realm);
        let _one = self.adding.lock().unwrap_or_else(PoisonError::into_inner);
        let mut row = counters.get(id).unwrap_or_else(empty);
        add(&mut row, "decisions", 1.0);
        add(&mut row, bucket, 1.0);
        if enforces(definition) {
            let which = if allowed { "allowed" } else { "refused" };
            add(&mut row, which, 1.0);
            row["lastAllowed"] = json!(allowed);
        }
        row["lastAt"] = json!(now());
        row["lastDecision"] = match decision {
            "" => Json::Null,
            decision => json!(decision),
        };
        counters.set(id, row);
    }

    // `merge()`: this process's row and every other's, added up. The last
    // decision is the latest of them.
    fn merged(&self, realm: &str, id: &str) -> Json {
        let mine = self.counters.in_realm(realm).get(id);
        let mut out = mine.unwrap_or_else(empty);
        let others = (self.others)(realm, id);
        for row in others.iter().filter(|row| row.is_object()) {
            for name in COUNTS {
                add(&mut out, name, count_of(row, name));
            }
            if js::text(row.get("lastAt")) > js::text(out.get("lastAt")) {
                for name in ["lastAt", "lastDecision", "lastAllowed"] {
                    out[name] = row[name].clone();
                }
            }
        }
        out
    }

    /// Every asker, with what was counted of it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn rows(&self, realm: &str) -> Vec<Json> {
        surface::rows("askers")
            .iter()
            .map(|one| {
                let id = one["id"].as_str().unwrap_or("");
                let mut row = self.merged(realm, id);
                if !enforces(one) {
                    row["allowed"] = Json::Null;
                    row["refused"] = Json::Null;
                }
                for name in [
                    "id", "label", "kind", "where", "module", "guards",
                    "enforces", "bias",
                ] {
                    row[name] = one[name].clone();
                }
                row["dischargesObligations"] = one["obligations"].clone();
                row
            })
            .collect()
    }

    /// `snapshot()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn snapshot(&self, realm: &str, facts: &Facts<'_>) -> Json {
        let rows = self.rows(realm);
        let remote: Vec<Json> = facts.remote.iter().map(remote_row).collect();
        let (here, there) = (total_of(&rows), total_of(&remote));
        let combined: Map<String, Json> = here
            .iter()
            .map(|(name, n)| (name.clone(), js::json_number(n + there[name])))
            .collect();
        let embedded =
            rows.iter().filter(|row| row["kind"] == "embedded").count();
        json!({
            "policies": facts.policies,
            "peps": { "embedded": embedded, "remote": remote.len(),
                      "total": embedded + remote.len() },
            "decisions": { "here": numbers(&here), "remote": numbers(&there),
                           "combined": combined },
            "since": self.since,
            "enabled": facts.enabled,
            "remotePepsEnabled": facts.remote_peps_enabled,
            "realm": facts.realm,
            "rows": rows,
            "remoteRows": remote,
        })
    }
}

type Totals = indexmap::IndexMap<String, f64>;

fn numbers(totals: &Totals) -> Json {
    totals
        .iter()
        .map(|(name, n)| (name.clone(), js::json_number(*n)))
        .collect::<Map<String, Json>>()
        .into()
}

fn total_of(rows: &[Json]) -> Totals {
    let mut out: Totals = [
        "decisions",
        "allowed",
        "refused",
        "unenforced",
        "undischargeable",
    ]
    .iter()
    .map(|name| (name.to_string(), 0.0))
    .collect();
    let mut add = |name: &str, n: f64| {
        if let Some(total) = out.get_mut(name) {
            *total += n;
        }
    };
    for row in rows {
        let decisions = count_of(row, "decisions");
        add("decisions", decisions);
        if row["allowed"].is_null() {
            add("unenforced", decisions);
        } else {
            add("allowed", count_of(row, "allowed"));
            add("refused", count_of(row, "refused"));
        }
        add("undischargeable", count_of(row, "undischargeable"));
    }
    out
}

// One remote enforcement point: what it reported of itself.
fn remote_row(row: &Json) -> Json {
    let or_null = |name: &str| match row.get(name) {
        held if js::truthy(held) => row[name].clone(),
        _ => Json::Null,
    };
    let count = |name: &str| js::json_number(count_of(row, name));
    let yes = |name: &str| js::truthy(row.get(name));
    let policy_count = match row.get("policyCount") {
        None => Json::Null,
        held => js::number(held).map_or(Json::Null, js::json_number),
    };
    json!({
        "id": row["name"], "label": row["name"], "kind": "remote",
        "where": js::text_or(row.get("notifyUrl"),
                             "pulls only — no notify URL"),
        "module": "another process",
        "guards": js::text_or(row.get("resource"), "not reported"),
        "enforces": true, "bias": or_null("bias"),
        "decisions": count("decisions"), "allowed": count("allowed"),
        "refused": count("refused"),
        "undischargeable": count("undischargeable"),
        "permit": null, "deny": null, "notApplicable": null,
        "indeterminate": null, "other": null,
        "lastAt": or_null("lastSeen"), "lastDecision": null,
        "lastAllowed": null,
        "remote": {
            "authenticated": yes("authenticated"),
            "certificateSubject": js::text(row.get("certificateSubject")),
            "current": yes("current"), "stale": yes("stale"),
            "enabled": row.get("enabled") != Some(&Json::Bool(false)),
            "registeredAt": or_null("registeredAt"),
            "lastSeen": or_null("lastSeen"),
            "syncToken": js::text(row.get("syncToken")),
            "policyCount": policy_count,
            "version": js::text(row.get("version")),
            "lastNotify": js::text(row.get("lastNotify")),
        },
    })
}
