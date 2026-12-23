// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `xacml/xacml_pep_listeners.ts`: the listeners of a remote enforcement
//! point, the four its environment opens and those defined here.

use std::net::IpAddr;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js::{self, Object};
use sts_pdp::store::Refused;

use super::settings::Permits;
use super::{control, iso_of, parsed, safe_integer, table, tuning};

/// `MAX_LISTENERS`.
pub const MAX_LISTENERS: usize = 32;
/// `MAX_NAMES`.
pub const MAX_NAMES: usize = 16;

const MEMBERS: [&str; 10] = [
    "id",
    "protocol",
    "purpose",
    "address",
    "port",
    "dnsNames",
    "ipAddresses",
    "keyAlg",
    "renew",
    "tuning",
];

const CERTIFICATE_MEMBERS: [&str; 7] = [
    "subject",
    "issuer",
    "serialHex",
    "subjectAltName",
    "validFrom",
    "validTo",
    "fingerprint256",
];

/// `net.isIP()`. A hot path, so it carries no span (the logging rule's
/// exemption).
pub fn is_ip(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok()
}

/// Whether the text is one to 64 letters, digits, dots, dashes or
/// underscores. A hot path, as [`is_ip`].
pub fn is_id(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn is_dns_name(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            let b = label.as_bytes();
            (1..=63).contains(&b.len())
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric()
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

/// The rows of the environment's own listeners. A hot path, as [`is_ip`].
pub fn bootstrap() -> &'static [Json] {
    table("listeners")["bootstrap"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn listed(name: &str) -> Vec<String> {
    js::strings(table("listeners").get(name))
}

/// `catalogue()`.
#[tracing::instrument(level = "debug")]
pub fn catalogue(permits: Permits) -> Json {
    let mut out = Map::new();
    for (key, value) in table("listeners").as_object().into_iter().flatten() {
        out.insert(key.clone(), value.clone());
        if key == "maxListeners" {
            out.insert(
                "plainHttpProxyAllowed".into(),
                json!(permits.plain_http_proxy),
            );
        }
    }
    Json::Object(out)
}

fn refused(code: sts_core::errors::ErrorCode, why: String) -> Refused {
    Refused::new(code, why)
}

// `namesOf()`: none for a value that is not a list of names.
fn names_of(value: Option<&Json>) -> Option<Vec<String>> {
    let raw: Vec<String> = match value {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::String(s)) => s
            .split(|c: char| c == ',' || js::is_space(c))
            .map(str::to_string)
            .collect(),
        Some(Json::Array(items)) => items
            .iter()
            .map(|one| one.as_str().map(str::to_string))
            .collect::<Option<_>>()?,
        Some(_) => return None,
    };
    let mut out: Vec<String> = Vec::new();
    for one in raw {
        let one = js::trim(&one).to_lowercase();
        if !one.is_empty() && !out.contains(&one) {
            out.push(one);
        }
    }
    Some(out)
}

fn integer_of(value: Option<&Json>) -> Option<i64> {
    match value {
        Some(Json::String(s)) => {
            let s = js::trim(s);
            let plain = (1..=10).contains(&s.len())
                && s.bytes().all(|b| b.is_ascii_digit());
            plain.then(|| s.parse().ok()).flatten()
        }
        other => safe_integer(other),
    }
}

/// `overlaps()`. A hot path, as [`is_ip`].
pub fn overlaps(a: &str, b: &str) -> bool {
    let every = |one: &str| one == "0.0.0.0" || one == "::";
    a == b || every(a) || every(b)
}

/// `one()`: `place` is how a refusal names the listener.
#[tracing::instrument(level = "debug", skip(raw))]
pub fn one(raw: &Json, place: &str, permits: Permits) -> Result<Json, Refused> {
    let Some(given) = raw.as_object() else {
        return Err(refused(
            codes::STS_XACML_0243,
            format!("{place} is not an object of {}.", MEMBERS.join(", ")),
        ));
    };
    if let Some(stray) = given.keys().find(|k| !MEMBERS.contains(&k.as_str())) {
        return Err(refused(
            codes::STS_XACML_0243,
            format!(
                "{place} carries \"{stray}\", which a listener does not have. \
                 A listener has {}.",
                MEMBERS.join(", ")
            ),
        ));
    }
    let id = given.get("id").and_then(Json::as_str).unwrap_or_default();
    if !is_id(id) {
        return Err(refused(
            codes::STS_XACML_0244,
            format!(
                "{place}'s `id` must be 1 to 64 letters, digits, dots, dashes \
                 or underscores."
            ),
        ));
    }
    if bootstrap().iter().any(|row| row["id"] == id) {
        let ids: Vec<&str> = bootstrap()
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        return Err(refused(
            codes::STS_XACML_0244,
            format!(
                "\"{id}\" is one of the environment's listeners ({}); a \
                 listener defined here takes another id.",
                ids.join(", ")
            ),
        ));
    }
    let place = format!("{place} (\"{id}\")");
    let among = |name: &str, list: &str| {
        let value = given.get(name).and_then(Json::as_str)?;
        listed(list)
            .iter()
            .any(|one| one == value)
            .then(|| value.to_string())
    };
    let (Some(protocol), Some(purpose)) =
        (among("protocol", "protocols"), among("purpose", "purposes"))
    else {
        return Err(refused(
            codes::STS_XACML_0245,
            format!(
                "{place}: `protocol` is one of {} and `purpose` one of {}.",
                listed("protocols").join(", "),
                listed("purposes").join(", ")
            ),
        ));
    };
    let https = protocol == "https";
    let address = match given.get("address") {
        None => Some("0.0.0.0"),
        Some(Json::String(s)) if s.is_empty() => Some("0.0.0.0"),
        Some(other) => other.as_str().filter(|a| is_ip(a)),
    };
    let port = integer_of(given.get("port"))
        .filter(|port| (1..=65_535).contains(port));
    let (Some(address), Some(port)) = (address, port) else {
        return Err(refused(
            codes::STS_XACML_0246,
            format!(
                "{place}: `address` is an IPv4 or IPv6 address (0.0.0.0 or :: \
                 for every one) and `port` an integer from 1 to 65535."
            ),
        ));
    };
    let dns_names = names_of(given.get("dnsNames"));
    let ip_addresses = names_of(given.get("ipAddresses"));
    let algs = listed("keyAlgorithms");
    let unset = json!("");
    let key_alg = given.get("keyAlg").filter(|v| **v != unset);
    let some = |names: &Option<Vec<String>>| {
        names.as_ref().is_some_and(|list| !list.is_empty())
    };
    if !https
        && (some(&dns_names) || some(&ip_addresses) || js::truthy(key_alg))
    {
        return Err(refused(
            codes::STS_XACML_0248,
            format!(
                "{place} is plain HTTP and names a certificate's names or \
                 key: only an HTTPS listener has a certificate."
            ),
        ));
    }
    let key_alg = match key_alg {
        None => algs.first().cloned(),
        Some(alg) => alg
            .as_str()
            .filter(|alg| algs.iter().any(|one| one == alg))
            .map(str::to_string),
    };
    let dns_names = dns_names.filter(|names| {
        names.len() <= MAX_NAMES && names.iter().all(|n| is_dns_name(n))
    });
    let ip_addresses = ip_addresses.filter(|names| {
        names.len() <= MAX_NAMES && names.iter().all(|n| is_ip(n))
    });
    let (Some(dns_names), Some(ip_addresses), true) =
        (dns_names, ip_addresses, !https || key_alg.is_some())
    else {
        return Err(refused(
            codes::STS_XACML_0248,
            format!(
                "{place}: `dnsNames` are at most {MAX_NAMES} DNS names, \
                 `ipAddresses` at most {MAX_NAMES} IPv4 or IPv6 addresses, \
                 and `keyAlg` one of {}.",
                algs.join(", ")
            ),
        ));
    };
    if !https && purpose == "proxy" && !permits.plain_http_proxy {
        return Err(refused(
            codes::STS_XACML_0249,
            format!(
                "{place} is a plain-HTTP reverse proxy listener, which \
                 product mode refuses: a browser signs in through the proxy \
                 and carries its session cookie there. Define it as https, \
                 or — when something in front of it terminates TLS — turn on \
                 xacml.pepPlainHttpProxyListeners."
            ),
        ));
    }
    let renew = match given.get("renew") {
        None => Some(0),
        some => integer_of(some).filter(|n| *n >= 0),
    };
    let Some(renew) = renew else {
        return Err(refused(
            codes::STS_XACML_0243,
            format!("{place}: `renew` is a non-negative integer."),
        ));
    };
    let tuned = match given.get("tuning") {
        None => None,
        Some(raw) => Some(tuning::parse(raw, &place, &purpose, https)?),
    };
    let mut out = json!({
        "id": id, "protocol": protocol, "purpose": purpose,
        "address": address, "port": port, "dnsNames": dns_names,
        "ipAddresses": ip_addresses,
        "keyAlg": if https { key_alg.unwrap_or_default() } else { String::new() },
        "renew": renew,
    });
    if let Some(tuned) = tuned {
        out["tuning"] = Json::Object(tuned);
    }
    Ok(out)
}

struct Held {
    id: String,
    address: String,
    port: i64,
}

impl Held {
    fn of(row: &Json) -> Held {
        Held {
            id: js::text(row.get("id")),
            address: js::text_or(row.get("address"), "0.0.0.0"),
            port: row["port"].as_i64().unwrap_or(0),
        }
    }
}

fn reported<'a>(in_use: Option<&'a Json>, id: &str) -> Option<&'a Json> {
    in_use?["listeners"]
        .as_array()?
        .iter()
        .find(|one| one["id"] == id)
}

// `environmentOf()`: what the environment's listeners hold, as the point
// last said, or their defaults.
fn environment_of(in_use: Option<&Json>) -> Vec<Held> {
    bootstrap()
        .iter()
        .filter_map(|row| {
            let id = js::text(row.get("id"));
            let said = reported(in_use, &id)
                .filter(|one| one["source"] == "environment");
            match said {
                Some(said) if said["state"] == "off" => None,
                Some(said) => Some(Held::of(said)),
                None => Some(Held::of(row)),
            }
        })
        .collect()
}

/// `validate()`: `environment` is whether the environment's own listeners
/// are in the way too.
#[tracing::instrument(level = "debug", skip(list, in_use))]
pub fn validate(
    list: &Json,
    in_use: Option<&Json>,
    environment: bool,
    permits: Permits,
) -> Result<Vec<Json>, Refused> {
    let parsed_list;
    let list = match list {
        Json::String(s) => {
            parsed_list = parsed(s).unwrap_or(Json::Null);
            &parsed_list
        }
        other => other,
    };
    let Some(given) = list.as_array() else {
        return Err(refused(
            codes::STS_XACML_0243,
            "The listeners are a JSON array of listener objects.".into(),
        ));
    };
    if given.len() > MAX_LISTENERS {
        return Err(refused(
            codes::STS_XACML_0243,
            format!(
                "A PEP may have at most {MAX_LISTENERS} listeners defined \
                 here; this is {}.",
                given.len()
            ),
        ));
    }
    let environment = if environment {
        environment_of(in_use)
    } else {
        Vec::new()
    };
    let mut out: Vec<Json> = Vec::new();
    for (i, raw) in given.iter().enumerate() {
        let row = one(raw, &format!("Listener {}", i + 1), permits)?;
        let mine = Held::of(&row);
        if out.iter().any(|other| other["id"] == row["id"]) {
            return Err(refused(
                codes::STS_XACML_0244,
                format!(
                    "Two listeners are called \"{}\"; a listener `id` is \
                     unique.",
                    mine.id
                ),
            ));
        }
        let defined: Vec<Held> = out.iter().map(Held::of).collect();
        let clash = defined.iter().chain(&environment).find(|other| {
            other.port == mine.port && overlaps(&other.address, &mine.address)
        });
        if let Some(clash) = clash {
            return Err(refused(
                codes::STS_XACML_0247,
                format!(
                    "Listener \"{}\" would listen on {}:{}, which listener \
                     \"{}\" holds ({}:{}).",
                    mine.id,
                    mine.address,
                    mine.port,
                    clash.id,
                    clash.address,
                    clash.port
                ),
            ));
        }
        out.push(row);
    }
    Ok(out)
}

/// What an entry stores: the listeners defined here, and the environment's
/// tuning.
#[derive(Debug, Clone, Default)]
pub struct Stored {
    pub listeners: Vec<Json>,
    pub environment: Object,
}

/// `stored()`; the error is why it cannot be used.
#[tracing::instrument(level = "debug", skip(text))]
pub fn stored(text: &str, permits: Permits) -> Result<Stored, String> {
    if text.is_empty() {
        return Ok(Stored::default());
    }
    let (list, held) = tuning::split(text)?;
    let environment = tuning::environment(&held).map_err(|r| r.why)?;
    let listeners = validate(&list, None, false, permits).map_err(|r| r.why)?;
    Ok(Stored {
        listeners,
        environment,
    })
}

/// `withListener()`: one listener added, or put in the place of the one of
/// its id, whose certificate's count and tuning it keeps.
#[tracing::instrument(level = "debug", skip(current, given, in_use))]
pub fn with_listener(
    current: &[Json],
    given: &Json,
    in_use: Option<&Json>,
    environment: bool,
    permits: Permits,
) -> Result<Vec<Json>, Refused> {
    let mut row = one(given, "The listener", permits)?;
    let mut list = current.to_vec();
    match list.iter().position(|other| other["id"] == row["id"]) {
        Some(at) => {
            row["renew"] = list[at]["renew"].clone();
            let kept = list[at].get("tuning").filter(|t| js::truthy(Some(t)));
            if let (None, Some(kept)) = (row.get("tuning"), kept) {
                let purpose = js::text(row.get("purpose"));
                let tuned = tuning::effective(
                    Some(kept),
                    &purpose,
                    row["protocol"] == "https",
                );
                row["tuning"] = Json::Object(tuned);
            }
            list[at] = row;
        }
        None => list.push(row),
    }
    validate(&json!(list), in_use, environment, permits)
}

/// `without()`: one listener removed, or its certificate asked for again.
#[tracing::instrument(level = "debug", skip(current))]
pub fn without(
    current: &[Json],
    id: &str,
    renew: bool,
) -> Result<Vec<Json>, Refused> {
    let mut list = current.to_vec();
    let Some(at) = list.iter().position(|row| row["id"] == id) else {
        let environments = if bootstrap().iter().any(|row| row["id"] == id) {
            "It is one of the environment's, which only the PEP's \
             environment changes."
        } else {
            ""
        };
        return Err(refused(
            codes::STS_XACML_0250,
            format!(
                "No listener \"{id}\" is defined here for this PEP. \
                 {environments}"
            ),
        ));
    };
    if !renew {
        list.remove(at);
        return Ok(list);
    }
    if list[at]["protocol"] != "https" {
        return Err(refused(
            codes::STS_XACML_0250,
            format!(
                "Listener \"{id}\" is plain HTTP and has no certificate to \
                 renew."
            ),
        ));
    }
    let count = list[at]["renew"].as_i64().unwrap_or(0);
    list[at]["renew"] = json!(count.saturating_add(1));
    Ok(list)
}

/// `slotOf()`: the slot a listener's certificate is issued to. A hot path,
/// as [`is_ip`].
pub fn slot_of(name: &str, id: &str) -> String {
    format!("{name}/{id}")
}

fn reported_listener(one: &Json) -> Option<Json> {
    let id = one["id"].as_str().filter(|id| is_id(id))?;
    let closed = |name: &str, set: &[String], fallback: &str| -> String {
        let said = one[name].as_str().unwrap_or_default();
        let known = set.iter().any(|v| v == said);
        (if known { said } else { fallback }).to_string()
    };
    let port = safe_integer(one.get("port"))
        .filter(|port| (0..=65_535).contains(port))
        .unwrap_or(0);
    let address = one["address"].as_str().filter(|a| is_ip(a));
    let certificate = match &one["certificate"] {
        held @ (Json::Object(_) | Json::Array(_)) => CERTIFICATE_MEMBERS
            .iter()
            .map(|name| {
                let text = held[*name]
                    .as_str()
                    .filter(|s| js::length(s) <= 2048 && !control(s));
                (name.to_string(), json!(text.unwrap_or_default()))
            })
            .collect::<Object>()
            .into(),
        _ => Json::Null,
    };
    let texts = |list: &[&str]| -> Vec<String> {
        list.iter().map(|one| one.to_string()).collect()
    };
    let mut out = json!({
        "id": id,
        "source": closed(
            "source", &texts(&["environment", "service"]), "service"),
        "protocol": closed("protocol", &listed("protocols"), "http"),
        "purpose": closed("purpose", &texts(&["api", "proxy", "crl"]), "api"),
        "address": address.unwrap_or_default(),
        "port": port,
        "state": closed("state", &js::strings(Some(table("states"))), "failed"),
        "reason": closed(
            "reason", &js::strings(Some(table("reasons"))), "other"),
        "renew": super::counted(one.get("renew")).unwrap_or(0),
        "certificate": certificate,
    });
    if let Some(stats) = tuning::stats_of(&one["stats"]) {
        out["stats"] = stats;
    }
    Some(out)
}

/// `inUseOf()`: a point's report of its listeners.
#[tracing::instrument(level = "debug", skip_all)]
pub fn in_use_of(raw: &Json, at: Option<&str>) -> Option<Json> {
    let said = match raw {
        Json::String(s) => parsed(s)?,
        other => other.clone(),
    };
    let list = match &said {
        Json::Array(list) => list,
        other => other.get("listeners")?.as_array()?,
    };
    let mut kept: Vec<Json> = Vec::new();
    for raw in list.iter().take(MAX_LISTENERS + bootstrap().len()) {
        let Some(row) = reported_listener(raw) else {
            continue;
        };
        if !kept.iter().any(|other| other["id"] == row["id"]) {
            kept.push(row);
        }
    }
    let at = match at {
        Some(at) => at.to_string(),
        None => iso_of(said.get("at")).unwrap_or_default(),
    };
    let mut out = json!({ "at": at, "listeners": kept });
    let member = |name: &str| said.get(name).unwrap_or(&Json::Null);
    if let Some(memory) = tuning::memory_of(member("memory")) {
        out["memory"] = memory;
    }
    if let Some(paths) = tuning::paths_of(member("paths")) {
        out["paths"] = paths;
    }
    Some(out)
}

/// `rows()`: every listener of a point as its page draws it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rows(
    defined: &[Json],
    in_use: Option<&Json>,
    environment: &Object,
) -> Vec<Json> {
    let said = |id: &Json| {
        reported(in_use, id.as_str().unwrap_or_default())
            .cloned()
            .unwrap_or(Json::Null)
    };
    let mut out: Vec<Json> = Vec::new();
    for row in bootstrap() {
        let mut one = json!({
            "id": row["id"], "source": "environment",
            "protocol": row["protocol"], "purpose": row["purpose"],
            "env": row["env"], "enable": row["enable"],
            "defaultPort": row["port"], "definition": null,
            "reported": said(&row["id"]),
        });
        let id = row["id"].as_str().unwrap_or_default();
        if let Some(saved) = environment.get(id) {
            one["tuning"] = saved.clone();
        }
        out.push(one);
    }
    for row in defined {
        out.push(json!({
            "id": row["id"], "source": "service",
            "protocol": row["protocol"], "purpose": row["purpose"],
            "env": "", "enable": "", "defaultPort": row["port"],
            "definition": row, "reported": said(&row["id"]),
        }));
    }
    out
}
