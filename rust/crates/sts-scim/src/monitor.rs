// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What SCIM was asked to do (`common/admin_stats.js`'s `recordScim()`,
//! `scimSnapshot()` and `scimMonitorSnapshot()`): one realm's counts, in
//! memory, from the start of the process.
//!
//! * **A client is a name that authenticated**, never a connection, and a
//!   refused caller is not one, whatever name its credential carried.
//! * **What was not measured is `null` and not zero**: an average over no
//!   samples is absent.
//! * **A `/Bulk` is one call.** Node's sentence for `bulk` says that the
//!   operations inside are counted as well; its code counts one, and so
//!   does this.
//!
//! The table of operations is Node's own (`generated/surface.json`).

use std::sync::{LazyLock, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};

use crate::endpoint::{Answer, Call};
use crate::schema::ResourceKind;
use crate::service::Method;
use crate::surface;

/// `CommonProperties.SCIM_RECENT`: the requests kept one by one.
const RECENT: usize = 50;
/// `CommonProperties.SCIM_MAX_CLIENTS`: a name is whatever a caller typed,
/// so the breakdown by name is bounded; the totals go on counting.
const MAX_CLIENTS: usize = 200;

/// `SCIM_UNLISTED_OPERATION` has nothing to describe here: every operation
/// comes of a [`Call`], and all of them are listed.
static OPERATIONS: LazyLock<Vec<Json>> =
    LazyLock::new(|| surface::rows("operations"));
static RESOURCE_TYPES: LazyLock<Vec<Json>> =
    LazyLock::new(|| surface::rows("resourceTypes"));

/// One request, as it is counted.
#[derive(Debug, Clone, Copy)]
pub struct Seen<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub at_ms: i64,
    pub took_ms: i64,
}

#[derive(Debug, Default, Clone)]
struct Measured {
    calls: u64,
    ok: u64,
    failed: u64,
    ms: i64,
    max_ms: i64,
    bytes: usize,
}

impl Measured {
    fn add(&mut self, ok: bool, ms: i64, bytes: usize) {
        self.calls += 1;
        if ok {
            self.ok += 1;
        } else {
            self.failed += 1;
        }
        self.ms += ms;
        self.max_ms = self.max_ms.max(ms);
        self.bytes += bytes;
    }

    fn average(&self) -> Json {
        tenths(self.ms as f64, self.calls, 1.0)
    }
}

/// A caller let through by name.
#[derive(Debug, Clone)]
struct Client {
    principal: String,
    is_application: bool,
    schemes: Vec<String>,
    resource_types: Vec<String>,
    calls: u64,
    ok: u64,
    failed: u64,
    first_at: i64,
    last_at: i64,
    last_operation: &'static str,
    last_status: u16,
}

#[derive(Debug, Default)]
struct Counts {
    all: Measured,
    first_at: i64,
    last_at: i64,
    by_operation: Map<String, Json>,
    by_resource_type: Map<String, Json>,
    by_status: Map<String, Json>,
    by_status_class: Map<String, Json>,
    by_scim_type: Map<String, Json>,
    by_scheme: Map<String, Json>,
    anonymous: u64,
    refused: u64,
    detail: Vec<(&'static str, Measured)>,
    clients: Vec<Client>,
    capped: bool,
    recent: Vec<Json>,
}

// `n / of` to one decimal, times `scale`; `null` of nothing.
fn tenths(n: f64, of: u64, scale: f64) -> Json {
    if of == 0 {
        return Json::Null;
    }
    let value = (n / of as f64 * scale * 10.0).round() / 10.0;
    // A whole number is written as one, as JavaScript writes it.
    if value.fract() == 0.0 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

// `bump()`.
fn bump(table: &mut Map<String, Json>, key: &str) {
    let key = if key.is_empty() { "(none)" } else { key };
    let next = table.get(key).and_then(Json::as_u64).unwrap_or(0) + 1;
    table.insert(key.to_string(), json!(next));
}

// A status is an integer key, which JavaScript lists in order.
fn by_number(table: &Map<String, Json>) -> Json {
    let mut keys: Vec<&String> = table.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|k| (k.clone(), table[k].clone()))
        .collect::<Map<String, Json>>()
        .into()
}

fn note(held: &mut Vec<String>, one: &str) {
    if let Err(at) = held.binary_search_by(|h| h.as_str().cmp(one)) {
        held.insert(at, one.to_string());
    }
}

/// `CallInfo`: the operation and the resource type a call is counted as.
fn counted_as(call: &Call, method: Method) -> (&'static str, &'static str) {
    let of = |kind: &ResourceKind| match kind {
        ResourceKind::User => "User",
        ResourceKind::Group => "Group",
    };
    match call {
        Call::ServiceProviderConfig => ("discovery", "ServiceProviderConfig"),
        Call::ResourceTypes | Call::ResourceType(_) => {
            ("discovery", "ResourceType")
        }
        Call::Schemas | Call::Schema(_) => ("discovery", "Schema"),
        Call::List(kind) => ("list", of(kind)),
        Call::Create(kind) => ("create", of(kind)),
        Call::Search(kind) => ("search", of(kind)),
        Call::Read(kind, _) => ("read", of(kind)),
        Call::Replace(kind, _) => ("replace", of(kind)),
        Call::Modify(kind, _) => ("modify", of(kind)),
        Call::Delete(kind, _) => ("delete", of(kind)),
        Call::Me => match method {
            Method::Get => ("read", "Self"),
            Method::Post => ("create", "Self"),
            Method::Put => ("replace", "Self"),
            Method::Patch => ("modify", "Self"),
            Method::Delete => ("delete", "Self"),
        },
        Call::SearchAll => ("search", "User"),
        Call::Bulk => ("bulk", "Bulk"),
        Call::Unknown(_) => ("unknown", "None"),
    }
}

/// One realm's counts.
#[derive(Debug, Default)]
pub struct Monitor(Mutex<Counts>);

impl Monitor {
    #[tracing::instrument(level = "debug")]
    pub fn new() -> Monitor {
        Monitor::default()
    }

    /// Counts a request that has been answered. A hot path (every request),
    /// so it carries no span.
    pub fn answered(
        &self,
        call: &Call,
        method: Method,
        answer: &Answer,
        seen: &Seen<'_>,
    ) {
        let (operation, resource_type) = counted_as(call, method);
        let ok = answer.code.is_none();
        let scheme = match (&answer.caller, answer.admitted) {
            (Some(caller), _) => caller.scheme().facts().id,
            (None, true) => "anonymous",
            (None, false) => "refused",
        };
        let scim_type = if ok {
            String::new()
        } else {
            serde_json::from_str::<Json>(&answer.body)
                .ok()
                .and_then(|b| b["scimType"].as_str().map(str::to_string))
                .unwrap_or_default()
        };
        let status = answer.status.to_string();
        let bytes = answer.body.len();
        let ms = seen.took_ms.max(0);

        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let c = &mut *held;
        c.all.add(ok, ms, bytes);
        if c.first_at == 0 {
            c.first_at = seen.at_ms;
        }
        c.last_at = seen.at_ms;
        bump(&mut c.by_operation, operation);
        bump(&mut c.by_resource_type, resource_type);
        bump(&mut c.by_status, &status);
        bump(
            &mut c.by_status_class,
            &format!("{}xx", answer.status / 100),
        );
        bump(&mut c.by_scheme, scheme);
        if !ok {
            bump(&mut c.by_scim_type, &scim_type);
        }
        match (&answer.caller, answer.admitted) {
            (Some(_), _) => {}
            (None, true) => c.anonymous += 1,
            (None, false) => c.refused += 1,
        }
        match c.detail.iter_mut().find(|(name, _)| *name == operation) {
            Some((_, row)) => row.add(ok, ms, bytes),
            None => {
                let mut row = Measured::default();
                row.add(ok, ms, bytes);
                c.detail.push((operation, row));
            }
        }
        let principal =
            answer.caller.as_ref().map_or("", |c| c.principal().trim());
        if let Some(caller) = answer.caller.as_ref() {
            c.client(principal, caller.is_client(), seen.at_ms, |one| {
                if ok {
                    one.ok += 1;
                } else {
                    one.failed += 1;
                }
                note(&mut one.schemes, scheme);
                note(&mut one.resource_types, resource_type);
                one.last_operation = operation;
                one.last_status = answer.status;
            });
        }
        c.recent.insert(
            0,
            json!({
                "at": seen.at_ms, "operation": operation,
                "resourceType": resource_type, "status": status, "ok": ok,
                "scimType": scim_type, "scheme": scheme,
                "principal": principal, "ms": ms, "bytes": bytes,
                "method": seen.method, "path": seen.path,
            }),
        );
        c.recent.truncate(RECENT);
    }

    /// `scimSnapshot()`: the counts `GET /admin-api/scim` carries.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn snapshot(&self) -> Json {
        let c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let operations: Vec<Json> = OPERATIONS
            .iter()
            .map(|row| {
                let mut row = row.clone();
                let name = row["operation"].as_str().unwrap_or("");
                row["count"] = c.of(&c.by_operation, name);
                row
            })
            .collect();
        json!({
            "total": c.all.calls, "ok": c.all.ok, "failed": c.all.failed,
            "firstAt": c.first_at, "lastAt": c.last_at,
            "operations": operations,
            "resourceTypes": c.resource_types(),
            "byStatus": by_number(&c.by_status), "byScimType": c.by_scim_type,
            "byAuthScheme": c.by_scheme,
        })
    }

    /// `scimMonitorSnapshot()`, for the realm named, counted since
    /// `since_ms`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn metrics(&self, realm: &Json, since_ms: i64) -> Json {
        let c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let nothing = Measured::default();
        let operations: Vec<Json> = OPERATIONS
            .iter()
            .map(|row| {
                let name = row["operation"].as_str().unwrap_or("");
                let m = c
                    .detail
                    .iter()
                    .find(|(one, _)| *one == name)
                    .map_or(&nothing, |(_, m)| m);
                let mut row = row.clone();
                row["count"] = json!(m.calls);
                row["ok"] = json!(m.ok);
                row["failed"] = json!(m.failed);
                row["averageMs"] = m.average();
                row["maxMs"] = if m.calls == 0 {
                    Json::Null
                } else {
                    json!(m.max_ms)
                };
                row["bytes"] = json!(m.bytes);
                row
            })
            .collect();
        let mut clients: Vec<&Client> = c.clients.iter().collect();
        // Busiest first, then the most recent.
        clients.sort_by_key(|one| {
            (std::cmp::Reverse(one.calls), std::cmp::Reverse(one.last_at))
        });
        let applications =
            clients.iter().filter(|one| one.is_application).count();
        json!({
            "calls": c.all.calls, "ok": c.all.ok, "failed": c.all.failed,
            "successRate": tenths(c.all.ok as f64, c.all.calls, 100.0),
            "firstAt": c.first_at, "lastAt": c.last_at,
            "since": since_ms,
            "latency": {
                "totalMs": c.all.ms,
                "averageMs": c.all.average(),
                "maxMs": c.all.max_ms,
            },
            "bytesOut": c.all.bytes,
            "authentication": {
                "distinct": clients.len(),
                "applications": applications,
                "identities": clients.len() - applications,
                "anonymous": c.anonymous,
                "refused": c.refused,
                "capped": c.capped,
                "cap": MAX_CLIENTS,
                "byScheme": c.by_scheme,
            },
            "operations": operations,
            "resourceTypes": c.resource_types(),
            "byStatus": by_number(&c.by_status),
            "byStatusClass": c.by_status_class,
            "byScimType": c.by_scim_type,
            "clients": clients.iter().map(|one| json!({
                "principal": one.principal,
                "kind": if one.is_application { "application" }
                        else { "identity" },
                "calls": one.calls, "ok": one.ok, "failed": one.failed,
                "schemes": one.schemes,
                "resourceTypes": one.resource_types,
                "firstAt": one.first_at, "lastAt": one.last_at,
                "lastOperation": one.last_operation,
                "lastStatus": one.last_status.to_string(),
            })).collect::<Vec<_>>(),
            "recent": c.recent,
            "recentCap": RECENT,
            "realm": realm,
        })
    }
}

impl Counts {
    fn of(&self, table: &Map<String, Json>, name: &str) -> Json {
        table.get(name).cloned().unwrap_or(json!(0))
    }

    fn resource_types(&self) -> Vec<Json> {
        RESOURCE_TYPES
            .iter()
            .map(|name| {
                let count = self
                    .of(&self.by_resource_type, name.as_str().unwrap_or(""));
                json!({ "resourceType": name, "count": count })
            })
            .collect()
    }

    fn client(
        &mut self,
        principal: &str,
        is_application: bool,
        at: i64,
        f: impl FnOnce(&mut Client),
    ) {
        if principal.is_empty() {
            self.anonymous += 1;
            return;
        }
        let found = self
            .clients
            .iter()
            .position(|one| one.principal == principal);
        let at_row = match found {
            Some(at_row) => at_row,
            None if self.clients.len() >= MAX_CLIENTS => {
                self.capped = true;
                return;
            }
            None => {
                self.clients.push(Client {
                    principal: principal.to_string(),
                    is_application,
                    schemes: Vec::new(),
                    resource_types: Vec::new(),
                    calls: 0,
                    ok: 0,
                    failed: 0,
                    first_at: at,
                    last_at: at,
                    last_operation: "",
                    last_status: 0,
                });
                self.clients.len() - 1
            }
        };
        let one = &mut self.clients[at_row];
        one.calls += 1;
        one.last_at = at;
        // The last answer wins: a name used two ways is what it is now.
        one.is_application = is_application;
        f(one);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sts_core::errors::codes;

    fn answer(status: u16, admitted: bool, body: &str) -> Answer {
        Answer {
            status,
            headers: Vec::new(),
            body: body.to_string(),
            code: (status >= 400).then_some(codes::STS_SCIM_0021),
            caller: None,
            admitted,
        }
    }

    const SEEN: Seen<'static> = Seen {
        method: "GET",
        path: "/scim/v2/Users",
        at_ms: 1000,
        took_ms: 5,
    };

    #[test]
    fn nothing_called_has_no_average_and_no_success_rate() {
        let m = Monitor::new().metrics(&json!({}), 1);
        assert_eq!(m["successRate"], Json::Null);
        assert_eq!(m["latency"]["averageMs"], Json::Null);
        assert_eq!(m["operations"].as_array().map(Vec::len), Some(10));
    }

    #[test]
    fn a_refused_caller_is_counted_and_is_no_client() {
        let m = Monitor::new();
        let call = Call::List(ResourceKind::User);
        m.answered(&call, Method::Get, &answer(401, false, "{}"), &SEEN);
        let body = r#"{"scimType":"invalidFilter"}"#;
        m.answered(&call, Method::Get, &answer(400, true, body), &SEEN);
        let out = m.metrics(&json!({}), 1);
        assert_eq!(out["authentication"]["refused"], 1);
        assert_eq!(out["authentication"]["anonymous"], 1);
        assert_eq!(out["authentication"]["distinct"], 0);
        assert_eq!(out["byScimType"]["(none)"], 1);
        assert_eq!(out["byScimType"]["invalidFilter"], 1);
        assert_eq!(out["successRate"], 0);
    }

    #[test]
    fn the_requests_kept_are_bounded_and_newest_first() {
        let m = Monitor::new();
        for at_ms in 0..(RECENT as i64 + 5) {
            let seen = Seen { at_ms, ..SEEN };
            let ok = answer(200, true, "");
            m.answered(&Call::Schemas, Method::Get, &ok, &seen);
        }
        let out = m.metrics(&json!({}), 1);
        let recent = out["recent"].as_array().map_or(0, Vec::len);
        assert_eq!(recent, RECENT);
        assert_eq!(out["recent"][0]["at"], RECENT as i64 + 4);
        assert_eq!(m.snapshot()["total"], RECENT + 5);
    }
}
