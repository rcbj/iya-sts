// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS REALM'S STREAM AT A FEDERATION PARTNER (`ssf_transmitters.ts`): its
//! row before there is one and after it is gone, what is asked of the
//! partner about it (SSF 1.0 section 8.1), and what the console shows.
//!
//! Nothing here asks anybody anything: the runtime makes the requests, with
//! nothing held, and writes what came of them.

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};
use url::Url;

use crate::model::{self, Holding};
use crate::streams::{DELIVERY_POLL, DELIVERY_PUSH};
use crate::text::{as_object, count, field, iso, set, str_of};
use crate::transmitters::{adopt_stream, PUSH_PATH};

/// `freshState(fedId)`.
#[tracing::instrument(level = "debug")]
pub fn fresh(fed_id: &str, now_ms: i64) -> Object {
    as_object(json!({
        "fedId": fed_id, "config": null, "streamId": "", "stream": null,
        "streamAud": [], "pollEndpoint": "", "pushSecretDigest": "",
        "delivery": "", "verifyState": "", "verifiedAt": 0, "state": "new",
        "streamStatus": "", "lastPollAt": 0, "lastPollResult": "",
        "lastError": "",
        "counts": { "received": 0, "verified": 0, "refused": 0, "acted": 0 },
        "createdAt": now_ms,
    }))
}

/// `clearStream(state)`: what a deleted stream leaves.
#[tracing::instrument(level = "debug", skip_all)]
pub fn clear(row: &mut Object) {
    for name in [
        "streamId",
        "pollEndpoint",
        "pushSecretDigest",
        "delivery",
        "streamStatus",
    ] {
        set(row, name, "");
    }
    set(row, "stream", Json::Null);
    set(row, "streamAud", Json::Array(Vec::new()));
    set(row, "state", "discovered");
}

/// `markForgotten()`: the marker a deleted relationship leaves, so that
/// another node's late write is merged into it and brings nothing back.
#[tracing::instrument(level = "debug")]
pub fn forgotten(fed_id: &str, epoch: &str, now_ms: i64) -> Object {
    let mut row = fresh(fed_id, now_ms);
    set(&mut row, "state", "forgotten");
    set(&mut row, "deleted", true);
    set(&mut row, "deletedAt", now_ms);
    set(&mut row, "epoch", epoch);
    row
}

/// Whether a row is such a marker.
// Hot path: a look at one member.
pub fn is_forgotten(row: &Object) -> bool {
    row.get("deleted") == Some(&Json::Bool(true))
}

/// What a change relies on of the row it read: the relationship was not
/// made anew, the stream is the same one, and no other change to it was
/// recorded since.
#[tracing::instrument(level = "debug", skip_all)]
pub fn version_of(row: &Object) -> [String; 4] {
    let issuer = row.get("config").and_then(|config| config.get("issuer"));
    [
        field(row, "epoch"),
        field(row, "streamId"),
        field(row, "lastChange"),
        js::string_or(issuer, ""),
    ]
}

/// A URL of the partner's, with this stream named in its query; '' where
/// the partner's configuration names no such endpoint.
#[tracing::instrument(level = "debug", skip(row))]
pub fn endpoint_for_stream(row: &Object, endpoint: &str) -> String {
    with_stream(&endpoint_of(row, endpoint), str_of(row, "streamId"))
}

/// `u.searchParams.set('stream_id', id)`.
#[tracing::instrument(level = "debug")]
pub fn with_stream(url: &str, id: &str) -> String {
    let Ok(mut out) = Url::parse(url) else {
        return String::new();
    };
    let others: Vec<(String, String)> = out
        .query_pairs()
        .filter(|(name, _)| name != "stream_id")
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    out.query_pairs_mut()
        .clear()
        .extend_pairs(others)
        .append_pair("stream_id", id);
    out.into()
}

/// One of the endpoints the partner's configuration names, or ''.
// Hot path: a look at one member.
pub fn endpoint_of(row: &Object, name: &str) -> String {
    let config = row.get("config").and_then(Json::as_object);
    config.map(|config| field(config, name)).unwrap_or_default()
}

/// `heldTo(id, value, { partial, supplier }, 'sent')`: what this realm is
/// about to send is held to the model, and sent as it is.
#[tracing::instrument(level = "debug", skip(value))]
pub fn sending(id: &str, value: Json, partial: bool) -> Json {
    let how = Holding {
        partial,
        supplier: partial.then_some("receiver"),
        ..Holding::default()
    };
    let problems = model::undeclared(id, &value, how);
    if !problems.is_empty() {
        tracing::warn!(
            "{}the {id} sent is not the shape models/ssf/ssf.tsp gives it: \
             {}.",
            sts_core::log::tag(sts_core::errors::codes::STS_SSF_0162),
            problems.join("; ")
        );
    }
    value
}

/// How a stream is to be delivered: `push`, or `poll` for anything else.
// Hot path: a comparison.
pub fn delivery_of(named: &str) -> &'static str {
    if named == "push" {
        "push"
    } else {
        "poll"
    }
}

/// Whether the partner's configuration offers a delivery.
#[tracing::instrument(level = "debug", skip(row))]
pub fn offers(row: &Object, delivery: &str) -> bool {
    let offered = row
        .get("config")
        .and_then(|config| config["delivery_methods_supported"].as_array());
    offered
        .into_iter()
        .flatten()
        .any(|one| one.as_str() == Some(method_of(delivery)))
}

fn method_of(delivery: &str) -> &'static str {
    if delivery == "push" {
        DELIVERY_PUSH
    } else {
        DELIVERY_POLL
    }
}

/// EVERY PROPERTY A RECEIVER SUPPLIES (SSF 1.0 section 8.1.1): what a
/// creation sends, and what a replacement must send in full (8.1.1.4).
#[derive(Clone, PartialEq)]
pub struct Supplied {
    pub asked: Json,
    /// A push stream's new secret, which only this realm and the partner
    /// know, and which this realm keeps as a digest; '' for a poll stream.
    pub secret: String,
}

/// `receiverSupplied()`. `base` is this realm's own address, and `secret`
/// new for each request.
#[tracing::instrument(level = "debug", skip(secret, events))]
pub fn supplied(
    fed_id: &str,
    delivery: &str,
    base: &str,
    events: &[String],
    secret: impl FnOnce() -> String,
) -> Supplied {
    let mut asked = json!({
        "delivery": { "method": method_of(delivery) },
        "description": format!("iya-sts federation relationship {fed_id}"),
    });
    let mut kept = String::new();
    if delivery == "push" {
        kept = secret();
        asked["delivery"]["endpoint_url"] =
            json!(format!("{base}{}", push_endpoint(fed_id)));
        asked["delivery"]["authorization_header"] =
            json!(format!("Bearer {kept}"));
    }
    if !events.is_empty() {
        asked["events_requested"] = json!(events);
    }
    Supplied {
        asked,
        secret: kept,
    }
}

/// Where a relationship's partner pushes, in this realm.
#[tracing::instrument(level = "debug")]
pub fn push_endpoint(fed_id: &str) -> String {
    let id = sts_credentials::totp::encode_uri_component(fed_id);
    format!("{PUSH_PATH}/{id}")
}

/// The secret of a push stream, as it is kept.
#[tracing::instrument(level = "debug", skip_all)]
pub fn secret_digest(secret: &str) -> Option<String> {
    sts_crypto::secrets::credential_digest(&format!("Bearer {secret}")).ok()
}

/// The stream the partner made, on the row.
#[tracing::instrument(level = "debug", skip_all)]
pub fn created(
    row: &mut Object,
    delivery: &str,
    stream: &Json,
    digest: Option<String>,
) {
    set(row, "delivery", delivery);
    adopt_stream(row, stream);
    if let Some(digest) = digest {
        set(row, "pushSecretDigest", digest);
    }
    set(row, "state", "streaming");
    set(row, "lastError", "");
}

/// What the relationship itself says, for [`view`].
#[derive(Clone, Debug, Default)]
pub struct Configured {
    pub fed_id: String,
    pub name: String,
    pub signs_in: bool,
    pub enabled: bool,
    pub signals_enabled: bool,
    pub issuer: String,
    pub delivery: String,
    pub events: Vec<String>,
    /// `{ method, tokenEndpoint, clientId, scope, secretHeld }`: never a
    /// secret.
    pub credential: Json,
    pub missing: Vec<String>,
}

/// An instant as the console shows it; '' for none.
// Hot path: every row of every page.
pub fn iso_at(ms: i64) -> String {
    match ms {
        0 => String::new(),
        ms => iso(ms),
    }
}

fn at(row: &Object, name: &str) -> String {
    iso_at(count(row, name) as i64)
}

/// `view(record)`: a relationship's signals as a caller sees them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn view(of: &Configured, row: &Object, blocks: Vec<Json>) -> Json {
    let member = |name: &str| row.get(name).cloned().unwrap_or(Json::Null);
    json!({
        "relationship": of.fed_id,
        "name": if of.name.is_empty() { &of.fed_id } else { &of.name },
        "kind": if of.signs_in { "sign-in" } else { "signals-only" },
        "enabled": of.enabled,
        "signalsEnabled": of.signals_enabled,
        "receiving": of.enabled && of.signals_enabled,
        "issuer": of.issuer,
        "delivery": if of.delivery.is_empty() { "poll" } else { &of.delivery },
        "eventsRequested": of.events,
        "credential": of.credential,
        "ready": of.missing.is_empty(), "missing": of.missing,
        "config": member("config"),
        "discoveryUrl": field(row, "discoveryUrl"),
        "discoveredAt": at(row, "discoveredAt"),
        "streamId": field(row, "streamId"), "stream": member("stream"),
        "streamDelivery": field(row, "delivery"),
        "streamAud": row.get("streamAud").cloned().unwrap_or(json!([])),
        "pollEndpoint": field(row, "pollEndpoint"),
        "pushEndpoint": push_endpoint(&of.fed_id),
        "pushEndpointSet": !field(row, "pushSecretDigest").is_empty(),
        "state": if is_forgotten(row) { json!("new") } else { member("state") },
        "streamStatus": field(row, "streamStatus"),
        "verifiedAt": at(row, "verifiedAt"),
        "lastPollAt": at(row, "lastPollAt"),
        "lastPollResult": field(row, "lastPollResult"),
        "lastError": field(row, "lastError"),
        "counts": row.get("counts").cloned().unwrap_or(json!({})),
        "blocks": blocks,
    })
}

/// Rows with a time, newest first, and that time as the console shows it.
#[tracing::instrument(level = "debug", skip(rows))]
pub fn newest_first(rows: Vec<Json>, time: &str) -> Vec<Json> {
    let mut rows: Vec<(i64, Json)> = rows
        .into_iter()
        .map(|mut row| {
            let ms = row[time].as_f64().unwrap_or(0.0) as i64;
            row[time] = json!(iso(ms));
            (ms, row)
        })
        .collect();
    rows.sort_by_key(|(ms, _)| std::cmp::Reverse(*ms));
    rows.into_iter().map(|(_, row)| row).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn streaming() -> Object {
        let mut row = fresh("p", 5);
        set(
            &mut row,
            "config",
            json!({
                "issuer": "https://p.example",
                "configuration_endpoint": "https://p.example/s?a=1",
                "delivery_methods_supported": [DELIVERY_POLL],
            }),
        );
        created(
            &mut row,
            "poll",
            &json!({ "stream_id": "s 1", "aud": "me", "delivery": {
                "method": DELIVERY_POLL,
                "endpoint_url": "https://p.example/poll" } }),
            None,
        );
        row
    }

    #[test]
    fn a_stream_is_named_in_the_query_beside_what_the_endpoint_has() {
        let row = streaming();
        let url = endpoint_for_stream(&row, "configuration_endpoint");
        assert_eq!(url, "https://p.example/s?a=1&stream_id=s+1");
        assert_eq!(
            with_stream(&url, "2"),
            "https://p.example/s?a=1&stream_id=2"
        );
        assert_eq!(endpoint_for_stream(&row, "status_endpoint"), "");
    }

    #[test]
    fn a_push_secret_goes_to_the_partner_and_is_kept_as_a_digest() {
        let events = vec!["e".to_string()];
        let push =
            supplied("a/b", "push", "https://me", &events, || "x".into());
        assert_eq!(
            push.asked["delivery"]["endpoint_url"],
            "https://me/federation/signals/a%2Fb"
        );
        assert_eq!(push.asked["delivery"]["authorization_header"], "Bearer x");
        let mut row = streaming();
        created(
            &mut row,
            "push",
            &json!({ "stream_id": "2" }),
            secret_digest(&push.secret),
        );
        assert!(
            crate::transmitters::admit_push(Some(&row), true, "Bearer x")
                .is_ok()
        );
        assert!(!Json::Object(row).to_string().contains("Bearer"));
        let poll = supplied("p", "poll", "https://me", &[], || "x".into());
        assert!(poll.secret.is_empty());
        assert!(poll.asked.get("events_requested").is_none());
    }

    #[test]
    fn every_change_that_matters_is_another_version() {
        let row = streaming();
        for (name, value) in
            [("epoch", "e"), ("streamId", "9"), ("lastChange", "c")]
        {
            let mut other = row.clone();
            set(&mut other, name, value);
            assert_ne!(version_of(&row), version_of(&other), "{name}");
        }
        // What arrives meanwhile is no change to the stream.
        let mut other = row.clone();
        set(&mut other, "verifiedAt", 7);
        assert_eq!(version_of(&row), version_of(&other));
        let mut gone = row.clone();
        clear(&mut gone);
        assert_ne!(version_of(&row), version_of(&gone));
        assert!(is_forgotten(&forgotten("p", "e", 1)));
    }

    #[test]
    fn a_forgotten_relationship_is_shown_as_new() {
        let of = Configured {
            fed_id: "p".into(),
            ..Configured::default()
        };
        let shown = view(&of, &forgotten("p", "e", 1), Vec::new());
        assert_eq!(shown["state"], "new");
        assert_eq!(shown["streamId"], "");
        assert_eq!(shown["delivery"], "poll");
    }
}
