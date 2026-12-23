// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A POINT PULLS of its own configuration (`pull()` of
//! `xacml/xacml_pep_settings.ts`). Each document is sent with a token over
//! itself, which the point sends back to say what it has. A stored document
//! that does not validate is never sent.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pdp::js::{self, Object};

use super::registry::{token_of, PepRow};
use super::settings::Permits;
use super::{listeners, settings as managed, tuning};

/// The document with its `syncToken` before it, and the token.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn with_token(sent: Object) -> (String, Json) {
    let sent = Json::Object(sent);
    let token = token_of(&sent.to_string());
    let mut body = json!({ "syncToken": token });
    if let (Some(body), Json::Object(sent)) = (body.as_object_mut(), sent) {
        body.extend(sent);
    }
    (token, body)
}

/// The settings a point applies, and the listeners it binds. `row` is the
/// point with its cluster's documents over its own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn settings(
    row: Option<&PepRow>,
    name: &str,
    permits: Permits,
) -> (String, Json) {
    let mut sent = Object::new();
    sent.insert("pep".into(), json!(row.map_or(name, |row| &row.name)));
    let read = row.map(|row| managed::stored(&row.settings, permits));
    let (held, note) = match read {
        None => (
            None,
            "No Policy Enforcement Point is registered under this name in \
             this realm, so none of its settings is set here: every setting \
             is the environment's or the default.",
        ),
        Some(Ok(Some(held))) => (Some(held), ""),
        Some(Ok(None)) => (
            None,
            "This service sets none of this PEP's settings: every setting \
             is the environment's or the default.",
        ),
        Some(Err(refused)) => {
            tracing::warn!(
                "{}xacml: the settings stored for remote PEP \"{}\" do not \
                 validate ({}); they are pulled as configured: false.",
                tag(codes::STS_XACML_0242),
                row.map_or(name, |row| &row.name),
                refused.why
            );
            (
                None,
                "The settings stored for this PEP do not validate, so none \
                 is sent and every setting is the environment's or the \
                 default. An administrator sees why on the PEP's page and \
                 saves them again.",
            )
        }
    };
    sent.insert("configured".into(), json!(held.is_some()));
    match held {
        Some(held) => sent.insert("settings".into(), Json::Object(held)),
        None => sent.insert("note".into(), json!(note)),
    };
    let stored = row.map_or("", |row| row.listeners.as_str());
    match listeners::stored(stored, permits) {
        Ok(read) => {
            if !read.listeners.is_empty() {
                let list: Vec<Json> =
                    read.listeners.into_iter().map(tuned).collect();
                sent.insert("listeners".into(), json!(list));
            }
            let environment = tuning::environment_effective(&read.environment);
            sent.insert("environmentTuning".into(), Json::Object(environment));
        }
        Err(why) => tracing::warn!(
            "{}xacml: the listeners stored for remote PEP \"{}\" do not \
             validate ({why}); none is pulled.",
            tag(codes::STS_XACML_0252),
            row.map_or(name, |row| &row.name),
        ),
    }
    with_token(sent)
}

// A listener with every setting it runs with.
fn tuned(mut one: Json) -> Json {
    let tuning = tuning::effective(
        one.get("tuning"),
        &js::text(one.get("purpose")),
        one["protocol"] == "https",
    );
    one["tuning"] = Json::Object(tuning);
    one
}
