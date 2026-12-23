// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/deliveries` (`oauth-oidc/provider_commands_api.ts`'s
//! `deliveriesView()`, `outbound_delivery.ts`'s `kindReport()` and
//! `kindRetry()`): each kind of outbound delivery this process queues, a
//! page of its rows, and an operator's retry of a dead letter.
//!
//! **ONLY THE KINDS QUEUED HERE ARE LISTED.** Node has four; Back-Channel
//! Logout Tokens, inter-cell deliveries and Provider Commands join as they
//! are ported, and until then a retry of one is refused as a kind nobody
//! knows rather than answered about rows this runtime does not send.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_deliveries::{Deliveries, Listed};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;

/// One kind, as the page names it.
pub struct OutboundKind {
    pub id: &'static str,
    pub title: &'static str,
    /// The console's page about it.
    pub page: &'static str,
    /// What an operator's retry calls one.
    pub noun: &'static str,
    pub queue: Arc<Deliveries>,
}

fn text<'a>(from: &'a Json, member: &str) -> &'a str {
    from.get(member).and_then(Json::as_str).unwrap_or("")
}

/// `kindName(id)`: the id in camel case, which its page parameter begins
/// with.
fn name_of(id: &str) -> String {
    let mut parts = id.split('-');
    let mut out = parts.next().unwrap_or("").to_string();
    for part in parts {
        let mut letters = part.chars();
        out.extend(letters.next().map(|c| c.to_ascii_uppercase()));
        out.push_str(letters.as_str());
    }
    out
}

/// `deliveriesView(query)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn view(kinds: &[OutboundKind], asked: &Asked<'_>) -> Json {
    let said = |name: &str| {
        let given = asked.query.get(name).and_then(Json::as_str);
        given.unwrap_or("").to_string()
    };
    let only = said("kind");
    let listed = Listed {
        state: said("state"),
        since: 0.0,
        search: said("q"),
    };
    let shown: Vec<Json> = kinds
        .iter()
        .filter(|kind| only.is_empty() || kind.id == only)
        .map(|kind| {
            let rows = kind.queue.rows(&listed);
            let name = name_of(kind.id);
            let paging = Paging::of(
                asked.query,
                rows.len(),
                Options {
                    name: &name,
                    noun: "deliveries",
                    ..Options::default()
                },
            );
            let page: Vec<Json> = paging
                .slice(&rows)
                .iter()
                .map(|row| kind.queue.view(row))
                .collect();
            json!({ "id": kind.id, "title": kind.title, "page": kind.page,
                    "counts": kind.queue.counts(), "rows": page,
                    "matched": rows.len(), "paging": paging.to_json() })
        })
        .collect();
    json!({ "kinds": shown, "states": ["pending", "sent", "dead"] })
}

/// `kindRetry(kind, id, actor)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn retry(kinds: &[OutboundKind], asked: &Asked<'_>) -> Answered {
    let refused = |code, why: String| Answered {
        status: 400,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    };
    let wanted = text(asked.body, "kind");
    let Some(kind) = kinds.iter().find(|kind| kind.id == wanted) else {
        let known: Vec<&str> = kinds.iter().map(|kind| kind.id).collect();
        return refused(
            codes::STS_OAUTH_0774,
            format!(
                "Unknown kind \"{wanted}\". This service queues: {}.",
                known.join(", ")
            ),
        );
    };
    let id = text(asked.body, "delivery");
    match kind.queue.retry(id, "admin-api", kind.noun) {
        Err(no) => refused(no.code, no.message),
        Ok(row) => Answered {
            status: 200,
            body: json!({ "ok": true, "message": format!(
                    "The notification to {} was queued again; it is sent \
                     after this answer.", text(&row, "clientId")) }),
            code: None,
        },
    }
}
