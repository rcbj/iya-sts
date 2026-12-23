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
//! **THE COUNTS ARE THIS PROCESS'S OWN.** Node keeps them in a store its
//! nodes merge (`xacml_monitor.counters`); [`Elsewhere`] is where the other
//! nodes' rows come in, once there is such a store here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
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

/// What the other nodes counted.
pub trait Elsewhere: Send + Sync {
    /// The rows for one asker in one realm, one per other node.
    fn counted(&self, realm: &str, asker: &str) -> Vec<Json>;
}

/// One node, and nobody else.
pub struct Alone;

impl Elsewhere for Alone {
    fn counted(&self, _: &str, _: &str) -> Vec<Json> {
        Vec::new()
    }
}

#[derive(Debug, Clone, Default)]
struct Counted {
    counts: HashMap<&'static str, u64>,
    last_at: Option<String>,
    last_decision: Option<String>,
    last_allowed: Option<bool>,
}

impl Counted {
    fn add(&mut self, name: &'static str, n: u64) {
        let count = self.counts.entry(name).or_default();
        *count = count.saturating_add(n);
    }

    fn of(&self, name: &str) -> u64 {
        self.counts.get(name).copied().unwrap_or(0)
    }

    fn to_json(&self) -> Json {
        let mut out: Map<String, Json> = COUNTS
            .iter()
            .map(|name| (name.to_string(), json!(self.of(name))))
            .collect();
        out.insert("lastAt".into(), json!(self.last_at));
        out.insert("lastDecision".into(), json!(self.last_decision));
        out.insert("lastAllowed".into(), json!(self.last_allowed));
        Json::Object(out)
    }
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
pub struct Monitor {
    counters: Mutex<HashMap<String, HashMap<String, Counted>>>,
    elsewhere: Arc<dyn Elsewhere>,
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
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(elsewhere: Arc<dyn Elsewhere>) -> Monitor {
        Monitor {
            counters: Mutex::default(),
            elsewhere,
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
        let at = now();
        let mut counters =
            self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        let row = counters
            .entry(realm.to_string())
            .or_default()
            .entry(id.to_string())
            .or_default();
        row.add("decisions", 1);
        row.add(bucket, 1);
        if enforces(definition) {
            row.add(if allowed { "allowed" } else { "refused" }, 1);
            row.last_allowed = Some(allowed);
        }
        row.last_at = Some(at);
        row.last_decision =
            (!decision.is_empty()).then(|| decision.to_string());
    }

    /// This node's own row for one asker, as another node is told it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn counted(&self, realm: &str, id: &str) -> Json {
        self.own(realm, id).to_json()
    }

    /// Lets go of what was counted in a realm that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, realm: &str) {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(realm);
    }

    fn own(&self, realm: &str, id: &str) -> Counted {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(realm)
            .and_then(|askers| askers.get(id))
            .cloned()
            .unwrap_or_default()
    }

    // `merge()`: this node's counts and the others'. When the last one was
    // is this node's own, as Node has it.
    fn merged(&self, realm: &str, id: &str) -> Counted {
        let mut out = self.own(realm, id);
        for row in self.elsewhere.counted(realm, id) {
            for name in COUNTS {
                out.add(name, row[name].as_u64().unwrap_or(0));
            }
        }
        out
    }

    fn rows(&self, realm: &str) -> Vec<Json> {
        surface::rows("askers")
            .iter()
            .map(|one| {
                let id = one["id"].as_str().unwrap_or("");
                let mut row = self.merged(realm, id).to_json();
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
