// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE PERSON'S SESSIONS AND THE TOKENS ISSUED ON THEM (#444):
//! `admin_views.ts`'s `signOnSessionRows()`, `sessionRowsFor()` and
//! `tokensBySession()`, as `userDetailJson()` publishes them — each list a
//! page of its own, every session's tokens paged beside it.
//!
//! The person's tokens are handed in by the caller, each with its state,
//! so one read of the register serves the whole answer. **NOT HERE YET**:
//! `artifacts`, whose register this runtime does not read.

use serde_json::{json, Map, Value as Json};
use sts_logout::ports::AuthnPort;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_registers::js;

/// `DEFAULT_BLOCKS_PER_PAGE`: the sessions drawn at once.
const SESSIONS_PER_PAGE: i64 = 5;

/// `DEFAULT_ACTIVITY_PER_PAGE`: each table of tokens.
const TOKENS_PER_PAGE: i64 = 10;

/// `USER_EVENTS_PER_PAGE`: how they authenticated.
const EVENTS_PER_PAGE: i64 = 10;

/// `TOKEN_VIEW_FALLBACK.holding`: the members of a token record a view of
/// what a person holds may carry, which are the model's.
const HOLDING: [&str; 29] = [
    "state",
    "key",
    "jti",
    "kind",
    "typ",
    "revocable",
    "sub",
    "iss",
    "username",
    "client_id",
    "audience",
    "scope",
    "jkt",
    "x5t",
    "x5tSpki",
    "iat",
    "nbf",
    "exp",
    "sessionId",
    "sessionAuthenticated",
    "setId",
    "grant",
    "grantId",
    "grantRefresh",
    "originGrant",
    "issuedAt",
    "revoked",
    "revokedAt",
    "revokedVia",
];

/// `viewOfTokenRecord(record, 'holding')`, its state first.
// A hot path: once per token a person holds; no span.
pub(super) fn token_view(record: &Json, state: &str) -> Json {
    let mut out = Map::new();
    out.insert("state".into(), json!(state));
    for name in HOLDING.iter().chain(["length"].iter()) {
        if let Some(value) = record.get(*name) {
            out.insert((*name).to_string(), value.clone());
        }
    }
    Json::Object(out)
}

fn started(row: &Json) -> f64 {
    row["startedAt"].as_f64().unwrap_or(0.0)
}

/// `signOnSessionRows(given)`: a row per session, newest first.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn sign_on_rows(
    authn: &dyn AuthnPort,
    sessions: &[Json],
    now_ms: f64,
) -> Vec<Json> {
    let mut rows: Vec<Json> = sessions
        .iter()
        .map(|session| {
            let view = authn.session_view(session);
            let of = |k: &str| js::or_empty(view.get(k));
            let methods: Vec<String> = view["methods"]
                .as_array()
                .map(|l| l.iter().map(|m| js::or_empty(Some(m))).collect())
                .unwrap_or_default();
            let number = |k: &str| view[k].as_f64().unwrap_or(0.0);
            let events = view["events"].as_array().map_or(1, Vec::len) as f64;
            let expires = number("expires");
            let realms: Vec<String> = session["wsfedRealms"]
                .as_object()
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default();
            let mut row = json!({
                "id": view["id"], "username": of("username"),
                "sub": of("sub"), "amr": methods.join(", "),
                "acr": of("assuranceLevel"),
                "startedAt": sts_logout::js::num(authn.session_started_at(session)),
                "authTime": sts_logout::js::num(number("authTime") * 1000.0),
                "authentications":
                    sts_logout::js::num(events + number("eventsDropped")),
                "expires": sts_logout::js::num(expires),
                "expired": expires != 0.0 && expires <= now_ms,
                "wsfedRealms": realms,
                "deviceBound": authn.device_binding_of(session),
            });
            let set = of("accountSetId");
            if !set.is_empty() {
                row["accountSet"] = json!(set);
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| started(b).total_cmp(&started(a)));
    rows
}

fn page_of(
    query: &Query,
    rows: &[Json],
    name: &str,
    noun: &str,
    per: i64,
) -> (Vec<Json>, Paging) {
    let options = Options {
        name,
        noun,
        default_per: Some(per),
        ..Options::default()
    };
    let paging = Paging::of(query, rows.len(), options);
    (paging.slice(rows), paging)
}

/// The members of `userDetailJson()` about sessions, tokens and how the
/// person authenticated, put on `out`. `tokens` is what the person holds,
/// newest first, as [`token_view`] draws each.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn put_activity(
    out: &mut Json,
    query: &Query,
    sessions: &[Json],
    tokens: Vec<Json>,
) {
    // `tokensBySession()`: a token whose session is no longer held outlived
    // it, which is not a token issued on none.
    let mut held: Map<String, Json> = sessions
        .iter()
        .map(|s| (js::or_empty(s.get("id")), json!([])))
        .collect();
    let (mut ended, mut sessionless) = (Vec::new(), Vec::new());
    for token in tokens {
        let session = js::or_empty(token.get("sessionId"));
        if session.is_empty() {
            sessionless.push(token);
        } else if let Some(Json::Array(list)) = held.get_mut(&session) {
            list.push(token);
        } else {
            ended.push(token);
        }
    }
    let (mut shown, paging) =
        page_of(query, sessions, "sessions", "sessions", SESSIONS_PER_PAGE);
    for session in &mut shown {
        let id = js::or_empty(session.get("id"));
        let rows = held
            .get(&id)
            .and_then(Json::as_array)
            .map_or(&[][..], Vec::as_slice);
        let name = format!("session-{id}");
        let (rows, paging) =
            page_of(query, rows, &name, "tokens", TOKENS_PER_PAGE);
        session["tokens"] = json!(rows);
        session["tokensPaging"] = paging.to_json();
    }
    out["sessions"] = json!(shown);
    out["sessionsPaging"] = paging.to_json();
    for (name, rows) in [
        ("tokensOnEndedSessions", ended),
        ("tokensWithNoSession", sessionless),
    ] {
        let (rows, paging) =
            page_of(query, &rows, name, "tokens", TOKENS_PER_PAGE);
        out[name] = json!(rows);
        out[format!("{name}Paging")] = paging.to_json();
    }
    let events: Vec<Json> = out["user"]["events"]
        .as_array()
        .map(|l| l.iter().rev().cloned().collect())
        .unwrap_or_default();
    let name = "authenticationHistory";
    let (rows, paging) =
        page_of(query, &events, name, "events", EVENTS_PER_PAGE);
    out[name] = json!(rows);
    out[format!("{name}Paging")] = paging.to_json();
}
