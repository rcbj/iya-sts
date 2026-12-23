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
use sts_pdp::ports::Asked;

use super::ports::PepRegisters;
use super::registry::{token_of, PepRow};
use super::settings::Permits;
use super::{clusters, listeners, proxy as configured, resolve};
use super::{settings as managed, tuning};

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

/// Where a point's own validation calls go (`validationUrls()`).
fn validation_urls(base: &str) -> Json {
    let at = |door: &str| format!("{base}/xacml/pep/{door}");
    json!({
        "introspect": at("introspect"), "basic": at("basic"),
        "saml": at("saml"), "session": at("session"),
        "identity": at("identity"),
    })
}

/// The reverse proxy a point runs, each of its routes resolved against the
/// realm's register, with `facts` of the realm (`realmFacts()`) and the
/// credential the proxy signs people in with. One that is not usable is
/// sent saying so: the point refuses it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn proxy(
    registers: &dyn PepRegisters,
    realm: &str,
    row: Option<&PepRow>,
    name: &str,
    base: &str,
    facts: Object,
) -> Asked<(String, Json)> {
    let name = row.map_or(name, |row| &row.name);
    let owner = match row.and_then(|row| row.cluster.as_deref()) {
        Some(cluster) => clusters::owner_of(cluster),
        None => name.to_string(),
    };
    let read = row.map(|row| {
        configured::stored(&row.proxy, &owner, registers.permits(realm))
    });
    let (document, note) = match read {
        None => (
            None,
            "No Policy Enforcement Point is registered under this name in \
             this realm, so it holds no proxy configuration: register first \
             (POST /xacml/pep/register), then an administrator configures \
             it (set-pep-proxy). The proxy answers 404 to everything until \
             then.",
        ),
        Some(Ok(Some(document))) => (Some(document), ""),
        Some(Ok(None)) => (
            None,
            "This PEP holds no proxy configuration; an administrator sets \
             one on the Remote PEPs tab or with POST \
             /admin-api/xacml/set-pep-proxy. The proxy answers 404 to \
             everything until then.",
        ),
        Some(Err(refused)) => {
            tracing::warn!(
                "{}xacml: the proxy configuration stored for remote PEP \
                 \"{name}\" does not validate ({}: {}); it is pulled as \
                 configured: false.",
                tag(codes::STS_XACML_0200),
                refused.code.as_str(),
                refused.why
            );
            (
                None,
                "The stored proxy configuration does not validate, so it is \
                 not sent and the proxy answers 404 to everything. An \
                 administrator sees why on the Remote PEPs tab and saves it \
                 again.",
            )
        }
    };
    let mut sent = Object::new();
    sent.insert("pep".into(), json!(name));
    sent.insert("configured".into(), json!(document.is_some()));
    let Some(mut document) = document else {
        sent.insert("note".into(), json!(note));
        return Ok(with_token(sent));
    };
    let mut clients = Object::new();
    let mut routes = Vec::new();
    for route in configured::routes(&document) {
        let mut route_sent = route.clone();
        route_sent["resolved"] =
            match resolve::route(registers, realm, route, &document)? {
                Ok(resolved) => {
                    if let (Some(id), Some(client)) =
                        (&resolved.client_id, &resolved.client)
                    {
                        clients.insert(id.clone(), client.clone());
                    }
                    resolved.view()
                }
                Err(refused) => {
                    tracing::warn!(
                        "{}xacml: remote PEP \"{name}\" route \"{}\" is not \
                         usable: {}",
                        tag(refused.code),
                        js::text(route.get("id")),
                        refused.why
                    );
                    json!({ "usable": false, "code": refused.code.as_str(),
                            "why": refused.why })
                }
            };
        routes.push(route_sent);
    }
    document["routes"] = json!(routes);
    let mut facts = facts;
    facts.insert("clients".into(), Json::Object(clients));
    sent.insert("proxy".into(), document);
    sent.insert("realm".into(), Json::Object(facts));
    sent.insert("validation".into(), validation_urls(base));
    Ok(with_token(sent))
}
