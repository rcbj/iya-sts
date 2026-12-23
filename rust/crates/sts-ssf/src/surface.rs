// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS FAMILY SAYS OF ITSELF: Node's own sentences, exported by
//! `tests/tools/export-ssf-surface.js` into `generated/surface.json`, with
//! what the realm decides put where Node's `description()` has it.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js;

use crate::auth::{self, AuthMode, Need, Scopes};
use crate::ports::World;
use crate::{events, streams};

static SURFACE: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/surface.json")).unwrap_or_else(
        |e| {
            tracing::error!(
                "{}ssf: surface.json cannot be read: {e}",
                tag(codes::STS_SSF_0168)
            );
            Json::Null
        },
    )
});

/// `caepEventTypes()` and `riscEventTypes()`: a profile's event types with
/// their members.
#[tracing::instrument(level = "debug", skip(world))]
pub fn catalogue(world: World<'_>, family: &str) -> Json {
    let supported = events::supported_event_uris(world);
    let none = Vec::new();
    let said = SURFACE["eventTypes"].as_array().unwrap_or(&none);
    events::family(family)
        .map(|row| {
            let words = said.iter().find(|one| one["uri"] == row.uri);
            let members: Vec<Json> = row
                .members
                .iter()
                .map(|member| {
                    let what = words
                        .and_then(|one| one["members"].as_array())
                        .and_then(|all| {
                            all.iter().find(|m| m["name"] == member.name)
                        })
                        .map(|m| m["what"].clone());
                    json!({
                        "name": member.name, "required": member.required,
                        "type": member.kind, "values": member.values,
                        "what": what,
                    })
                })
                .collect();
            let required: Vec<&str> = row
                .members
                .iter()
                .filter(|member| member.required)
                .map(|member| member.name)
                .collect();
            let mut out = json!({
                "uri": row.uri, "name": row.name,
                "short": row.uri.rsplit('/').next(),
                "subject": row.subject,
            });
            if family == "risc" {
                out["subjectFormats"] =
                    json!(row.subject_formats.clone().unwrap_or_default());
                out["deprecated"] = json!(row.deprecated.unwrap_or(""));
            }
            out["offered"] = json!(supported.iter().any(|u| u == row.uri));
            out["members"] = json!(members);
            out["required"] = json!(required);
            out["what"] = words.map_or(Json::Null, |one| one["what"].clone());
            out
        })
        .collect()
}

/// `protocolEndpoints` of `GET /admin-api/ssf`, under `base`.
#[tracing::instrument(level = "debug")]
pub fn protocol_endpoints(base: &str) -> Json {
    let none = Vec::new();
    SURFACE["protocolEndpoints"]
        .as_array()
        .unwrap_or(&none)
        .iter()
        .map(|row| {
            let mut row = row.clone();
            let path = row["url"].as_str().unwrap_or("").to_string();
            row["url"] = json!(format!("{base}{path}"));
            row
        })
        .collect()
}

/// What the runtime says of its realm.
pub struct Situation<'a> {
    /// `baseUrlOf(req)`.
    pub base: &'a str,
    pub issuer: &'a str,
    pub metadata: Json,
    pub signing_algorithm: &'a str,
    pub mode: AuthMode,
    /// `ssf.pushSkipTlsVerification`, as it is in force.
    pub skips_tls_verification: bool,
    /// A row for each stream.
    pub streams: Vec<Json>,
}

// `offered`, of a table's row, as this realm has it.
fn offer(rows: &mut Json, is: impl Fn(&Json) -> bool) {
    for row in rows.as_array_mut().into_iter().flatten() {
        let offered = is(row);
        row["offered"] = json!(offered);
    }
}

/// `description(req)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(world: World<'_>, at: Situation<'_>) -> Json {
    let table = |name: &str| SURFACE[name].clone();
    let on = |key: &str| js::truthy(&world.settings.value(key));
    let base = at.base;

    let methods = streams::offered_methods(world);
    let mut delivery = table("delivery");
    offer(&mut delivery, |row| {
        methods.iter().any(|one| row["method"] == json!(one))
    });
    let supported = events::supported_event_uris(world);
    let mut types = table("eventTypes");
    offer(&mut types, |row| {
        supported.iter().any(|one| row["uri"] == json!(one))
    });

    let retries = world.settings.value("ssf.pushRetries");
    let note = if js::number(&retries) > 0.0 {
        json!(format!(
            "A failed push is tried again up to {} time(s) \
             (ssf.pushRetries) \u{2014} only a connection failure, a \
             timeout, a 5xx or a 429, never a receiver's 400 refusal.",
            js::string(&retries)
        ))
    } else {
        SURFACE["push"]["note"].clone()
    };
    let hosts: Vec<String> = match world.settings.value("ssf.pushAllowedHosts")
    {
        Json::Array(all) => all.iter().map(js::string).collect(),
        other => js::string_or(Some(&other), "")
            .split(',')
            .map(str::to_string)
            .collect(),
    };
    let hosts: Vec<String> = hosts
        .iter()
        .map(|one| js::trim(one).to_lowercase())
        .filter(|one| !one.is_empty())
        .collect();

    let mut endpoints = table("endpoints");
    for row in endpoints.as_array_mut().into_iter().flatten() {
        let path = row["path"].as_str().unwrap_or("");
        // The well-known path is said as it is, and the rest where they are.
        if !path.starts_with("/.well-known/") {
            row["path"] = json!(format!("{base}{path}"));
        }
    }
    let scopes = Scopes::of(world);
    let mut negatives = table("reachableNegatives");
    for row in negatives.as_array_mut().into_iter().flatten() {
        let what = row["what"].as_str().unwrap_or("");
        if what.starts_with("Read a stream with a token carrying only ") {
            row["what"] = json!(format!(
                "Read a stream with a token carrying only {}, then change it",
                scopes.configured_read()
            ));
        }
    }
    json!({
        "enabled": world.settings.value("ssf.enabled") != json!(false),
        "issuer": at.issuer,
        "metadataUrl": format!("{base}/.well-known/ssf-configuration"),
        "metadata": at.metadata,
        "signingAlgorithm": at.signing_algorithm,
        "delivery": delivery,
        "push": {
            "allowed": on("ssf.pushDelivery"),
            "transport": {
                "allowHttp": on("ssf.pushAllowHttp"),
                "skipTlsVerificationSet": on("ssf.pushSkipTlsVerification"),
                "skipTlsVerification": on("ssf.pushSkipTlsVerification")
                    && at.skips_tls_verification,
                "caFile": js::string_or(
                    Some(&world.settings.value("ssf.pushCaFile")), ""),
            },
            "allowedHosts": hosts,
            "retries": retries,
            "maxResponseBytes": world.settings.value(
                "ssf.pushMaxResponseBytes"),
            "note": note,
        },
        "eventTypes": types,
        "subjectFormats": table("subjectFormats"),
        "complexSubjectMembers": table("complexSubjectMembers"),
        "criticalSubjectMembers": streams::critical_members(world),
        "authentication": authentication(world, at.mode),
        "streams": at.streams,
        "endpoints": endpoints,
        "reachableNegatives": negatives,
        "doesNotDo": table("doesNotDo"),
    })
}

// `ssfAuth.describe()`.
fn authentication(world: World<'_>, mode: AuthMode) -> Json {
    let scopes = Scopes::of(world);
    let mut out = SURFACE["authentication"].clone();
    out["required"] = json!(mode.gates_shared_signals);
    out["scopes"] = json!({
        "read": scopes.configured_read(),
        "write": scopes.configured_write(),
        "readAlso": scopes.names_granting(Need::Read),
        "writeAlso": scopes.names_granting(Need::Write),
        "writeIncludesRead": true,
    });
    out["passwordVerified"] = json!(mode.verifies_credentials);
    offer(&mut out["schemes"], |row| {
        auth::offered(world, row["id"].as_str().unwrap_or(""))
    });
    if mode.verifies_credentials {
        out["note"] = json!(
            "Product mode: a Basic password is verified against the \
             person's directory entry, and a verified person is granted both \
             scopes. An access token still has to be one this service \
             issued, carrying the scope the operation needs, to a client \
             that still declares it."
        );
    }
    out
}
