// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `xacml/xacml_pep_listener_tuning.ts`: how one listener of a remote
//! enforcement point is run (its TLS, its client certificates, its limits
//! and its threads), and what a point reports of it.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js::{self, Object};
use sts_pdp::store::Refused;

use super::{control, counted, parsed, safe_integer, table};

const PQ_SUITES: [&str; 2] =
    ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];

const NOT_A_LIST: &str = "The listeners are a JSON array of listener objects.";

fn refused(why: impl Into<String>) -> Refused {
    Refused::new(codes::STS_XACML_0281, why)
}

fn keys() -> Vec<String> {
    js::strings(Some(table("tuningKeys")))
}

/// The environment's own listeners: their id, purpose and whether HTTPS.
fn environment_listeners(
) -> impl Iterator<Item = (&'static str, &'static str, bool)> {
    let rows = table("listeners")["bootstrap"].as_array();
    rows.into_iter().flatten().map(|row| {
        (
            row["id"].as_str().unwrap_or_default(),
            row["purpose"].as_str().unwrap_or_default(),
            row["protocol"] == "https",
        )
    })
}

/// `defaultsFor()`.
#[tracing::instrument(level = "debug")]
pub fn defaults_for(purpose: &str, https: bool) -> Object {
    let all = &table("listeners")["tuningDefaults"];
    let purpose = match purpose {
        "proxy" | "crl" => purpose,
        _ => "api",
    };
    let mut out = all[purpose].as_object().cloned().unwrap_or_default();
    if !https {
        for name in [
            "trustIssuedClientCertificates",
            "askClientCertificate",
            "http2",
        ] {
            out.insert(name.into(), json!(false));
        }
    }
    out
}

fn absent(value: Option<&Json>) -> bool {
    match value {
        None | Some(Json::Null) => true,
        Some(Json::String(s)) => s.is_empty(),
        Some(_) => false,
    }
}

fn flag(given: &Object, name: &str, base: &Object) -> Result<bool, Refused> {
    let value = given.get(name);
    if absent(value) {
        return Ok(js::is_true(base.get(name)));
    }
    let number = js::finite(value);
    let text = value.and_then(Json::as_str);
    if js::is_true(value)
        || matches!(text, Some("true" | "on" | "1"))
        || number == Some(1.0)
    {
        return Ok(true);
    }
    if js::is_false(value)
        || matches!(text, Some("false" | "off" | "0"))
        || number == Some(0.0)
    {
        return Ok(false);
    }
    Err(refused(format!("`{name}` is on or off.")))
}

fn integer(
    given: &Object,
    name: &str,
    (min, max): (i64, i64),
    base: &Object,
) -> Result<i64, Refused> {
    let value = given.get(name);
    if absent(value) {
        return Ok(base.get(name).and_then(Json::as_i64).unwrap_or(min));
    }
    let n = match value {
        Some(Json::String(s)) => {
            let s = js::trim(s);
            let digits = s.strip_prefix('-').unwrap_or(s);
            let plain = (1..=10).contains(&digits.len())
                && digits.bytes().all(|b| b.is_ascii_digit());
            plain.then(|| s.parse::<i64>().ok()).flatten()
        }
        other => safe_integer(other),
    };
    n.filter(|n| (min..=max).contains(n)).ok_or_else(|| {
        refused(format!("`{name}` is an integer from {min} to {max}."))
    })
}

fn text(
    given: &Object,
    name: &str,
    most: usize,
    fallback: &str,
) -> Result<String, Refused> {
    let value = given.get(name);
    if absent(value) {
        return Ok(fallback.to_string());
    }
    match value.and_then(Json::as_str) {
        Some(s) if js::length(s) <= most && !control(s) => Ok(s.to_string()),
        _ => Err(refused(format!(
            "`{name}` is text of at most {most} characters, with no control \
             character."
        ))),
    }
}

fn tokens(text: &str, separators: &[char]) -> Vec<String> {
    text.split(|c: char| separators.contains(&c) || js::is_space(c))
        .filter(|one| !one.is_empty())
        .map(str::to_string)
        .collect()
}

/// The two texts "only post-quantum key exchange" narrows.
fn post_quantum(
    place: &str,
    suites: &[String],
    groups: &str,
    base: &Object,
) -> Result<(String, String), Refused> {
    let every = tokens(&js::text(base.get("tls13CipherSuites")), &[',']);
    let suites = if suites.is_empty() { &every } else { suites };
    let kept: Vec<&str> = suites
        .iter()
        .map(String::as_str)
        .filter(|one| PQ_SUITES.contains(one))
        .collect();
    if kept.is_empty() {
        return Err(refused(format!(
            "{place}: `pqcOnly` leaves no TLS 1.3 suite. The two it keeps are \
             {}.",
            PQ_SUITES.join(", ")
        )));
    }
    let groups: Vec<String> = tokens(groups, &[':', '/'])
        .into_iter()
        .filter(|one| {
            let one = one.to_ascii_lowercase();
            one.contains("mlkem") || one.contains("ml-kem")
        })
        .collect();
    if groups.is_empty() {
        return Err(refused(format!(
            "{place}: `pqcOnly` leaves no key-exchange group whose name \
             contains ML-KEM."
        )));
    }
    Ok((kept.join(","), groups.join(":")))
}

/// `parse()`: `place` is how a refusal names the listener.
#[tracing::instrument(level = "debug", skip(raw))]
pub fn parse(
    raw: &Json,
    place: &str,
    purpose: &str,
    https: bool,
) -> Result<Object, Refused> {
    let Some(given) = raw.as_object() else {
        return Err(refused(format!(
            "{place}: `tuning` is an object of the listener's settings."
        )));
    };
    let known = keys();
    if let Some(stray) = given.keys().find(|key| !known.contains(key)) {
        return Err(refused(format!(
            "{place}: `tuning` carries \"{stray}\", which a listener's \
             settings do not have."
        )));
    }
    let base = defaults_for(purpose, https);
    let base_text = |name: &str| js::text(base.get(name));
    let versions = js::strings(table("listeners").get("minVersions"));
    let min_version = match given.get("minVersion") {
        None => base_text("minVersion"),
        Some(Json::String(s)) if s.is_empty() => base_text("minVersion"),
        Some(Json::String(s)) if versions.contains(s) => s.clone(),
        Some(_) => {
            return Err(refused(format!(
                "{place}: `minVersion` is one of {}.",
                versions.join(", ")
            )))
        }
    };
    let on = |name: &str| flag(given, name, &base);
    let disable_tls12 = on("disableTls12")?;
    let pqc_only = on("pqcOnly")?;
    let trust_issued = on("trustIssuedClientCertificates")?;
    let ask = on("askClientCertificate")?;
    let require = on("requireClientCertificate")?;
    let http2 = on("http2")?;
    let words =
        |name: &str, most: usize| text(given, name, most, &base_text(name));
    let ciphers = words("ciphers", 1024)?;
    let mut groups = words("groups", 1024)?;
    let signatures = words("signatureAlgorithms", 2048)?;
    let anchors = text(given, "trustAnchorsFile", 1024, "")?;
    let mut suites = words("tls13CipherSuites", 512)?;
    let named = tokens(&suites, &[',', ':']);
    let offered = js::strings(table("listeners").get("tls13CipherSuites"));
    if let Some(unknown) = named.iter().find(|one| !offered.contains(one)) {
        return Err(refused(format!(
            "{place}: `tls13CipherSuites` names \"{unknown}\", which is not \
             one of {}.",
            offered.join(", ")
        )));
    }
    if pqc_only {
        (suites, groups) = post_quantum(place, &named, &groups, &base)?;
    } else if !named.is_empty() {
        suites = named.join(",");
    }
    let mut numbers = Map::new();
    for (name, bounds) in [
        ("sessionTimeoutS", (1, 86_400)),
        ("sessionCacheSize", (0, 1_000_000)),
        ("keepAliveTimeoutS", (1, 3600)),
        ("headersTimeoutS", (0, 3600)),
        ("maxRequestsPerSocket", (0, 1_000_000)),
        ("maxConnections", (0, 1_000_000)),
        ("http2MaxConcurrentStreams", (1, 1000)),
        ("threadPoolMin", (1, 256)),
        ("threadPoolMax", (1, 1024)),
    ] {
        let n = integer(given, name, bounds, &base)?;
        numbers.insert(name.to_string(), json!(n));
    }
    let number = |name: &str| numbers[name].as_i64().unwrap_or(0);
    if number("threadPoolMax") < number("threadPoolMin") {
        return Err(refused(format!(
            "{place}: `threadPoolMax` is at least `threadPoolMin` ({}).",
            number("threadPoolMin")
        )));
    }
    let api = purpose == "api";
    if https && require && anchors.is_empty() && !(api && trust_issued) {
        let or = if api {
            ", or `trustIssuedClientCertificates`"
        } else {
            ""
        };
        return Err(refused(format!(
            "{place}: `requireClientCertificate` needs a trust source to \
             verify a client certificate against: `trustAnchorsFile`{or}."
        )));
    }
    let tls13_only = disable_tls12 || pqc_only;
    let out = json!({
        "minVersion": if tls13_only { "TLSv1.3" } else { &min_version },
        "disableTls12": tls13_only,
        "ciphers": ciphers,
        "tls13CipherSuites": suites,
        "pqcOnly": pqc_only,
        "groups": groups,
        "signatureAlgorithms": signatures,
        "trustAnchorsFile": anchors,
        "trustIssuedClientCertificates": trust_issued,
        "askClientCertificate": https && ask,
        "requireClientCertificate": https && require,
        "sessionTimeoutS": numbers["sessionTimeoutS"],
        "sessionCacheSize": numbers["sessionCacheSize"],
        "keepAliveTimeoutS": numbers["keepAliveTimeoutS"],
        "headersTimeoutS": numbers["headersTimeoutS"],
        "maxRequestsPerSocket": numbers["maxRequestsPerSocket"],
        "maxConnections": numbers["maxConnections"],
        "http2": https && http2,
        "http2MaxConcurrentStreams": numbers["http2MaxConcurrentStreams"],
        "threadPoolMin": numbers["threadPoolMin"],
        "threadPoolMax": numbers["threadPoolMax"],
    });
    Ok(out.as_object().cloned().unwrap_or_default())
}

/// `effective()`: what is stored over the defaults.
#[tracing::instrument(level = "debug", skip(stored))]
pub fn effective(stored: Option<&Json>, purpose: &str, https: bool) -> Object {
    let mut out = defaults_for(purpose, https);
    let Some(stored) = stored.and_then(Json::as_object) else {
        return out;
    };
    for (key, value) in stored {
        out.insert(key.clone(), value.clone());
    }
    if !https {
        for name in
            ["http2", "askClientCertificate", "requireClientCertificate"]
        {
            out.insert(name.into(), json!(false));
        }
    }
    if js::truthy(out.get("pqcOnly")) || js::truthy(out.get("disableTls12")) {
        out.insert("disableTls12".into(), json!(true));
        out.insert("minVersion".into(), json!("TLSv1.3"));
    }
    out
}

/// `fromBody()`: the settings among a request's own members, or its
/// `tuning`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn from_body(body: &Json) -> Option<Json> {
    let out: Object = keys()
        .into_iter()
        .filter_map(|key| {
            let value = body.get(&key).filter(|v| **v != json!(""))?;
            Some((key, value.clone()))
        })
        .collect();
    if out.is_empty() {
        let under = body.get("tuning");
        return under.filter(|t| t.is_object() || t.is_array()).cloned();
    }
    Some(Json::Object(out))
}

/// `split()`: a stored text's listeners and its environment's tuning. An
/// array alone is the first form this had.
#[tracing::instrument(level = "debug", skip_all)]
pub fn split(text: &str) -> Result<(Json, Json), &'static str> {
    if text.is_empty() {
        return Ok((json!([]), json!({})));
    }
    let given = parsed(text).ok_or(NOT_A_LIST)?;
    if given.is_array() {
        return Ok((given, json!({})));
    }
    let doc = given.as_object().ok_or(NOT_A_LIST)?;
    let stray = doc
        .keys()
        .any(|key| key != "listeners" && key != "environment");
    let list = doc.get("listeners").filter(|l| l.is_array() && !stray);
    let list = list.ok_or(NOT_A_LIST)?;
    let environment = doc.get("environment").cloned();
    Ok((list.clone(), environment.unwrap_or_else(|| json!({}))))
}

/// `environment()`: the tuning of the environment's own listeners.
#[tracing::instrument(level = "debug", skip_all)]
pub fn environment(raw: &Json) -> Result<Object, Refused> {
    if raw.is_null() {
        return Ok(Object::new());
    }
    let Some(given) = raw.as_object() else {
        return Err(refused(
            "`environment` is an object whose keys are the environment's \
             listeners.",
        ));
    };
    let known: Vec<&str> =
        environment_listeners().map(|(id, _, _)| id).collect();
    if let Some(stray) = given.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(refused(format!(
            "\"{stray}\" is not one of the environment's listeners ({}).",
            known.join(", ")
        )));
    }
    let mut out = Object::new();
    for (id, purpose, https) in environment_listeners() {
        if let Some(one) = given.get(id) {
            let place = format!("Listener \"{id}\"");
            let tuning = parse(one, &place, purpose, https)?;
            out.insert(id.to_string(), Json::Object(tuning));
        }
    }
    Ok(out)
}

/// `documentText()`: what the entry stores; none to store nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn document_text(list: &[Json], environment: &Object) -> Option<String> {
    if environment.is_empty() {
        return (!list.is_empty()).then(|| json!(list).to_string());
    }
    Some(json!({ "listeners": list, "environment": environment }).to_string())
}

/// `withEnvironmentText()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn with_environment_text(listeners: &str, environment: &Object) -> String {
    let held = if listeners.is_empty() {
        "[]"
    } else {
        listeners
    };
    match split(held) {
        Ok((Json::Array(list), _)) => document_text(&list, environment)
            .unwrap_or_else(|| "[]".to_string()),
        _ => held.to_string(),
    }
}

/// `environmentFrom()`: a stored text's environment, none where it is not
/// one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn environment_from(text: &str) -> Object {
    split(text)
        .ok()
        .and_then(|(_, held)| environment(&held).ok())
        .unwrap_or_default()
}

/// The tuning of every environment listener, as a point pulls it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn environment_effective(saved: &Object) -> Object {
    environment_listeners()
        .map(|(id, purpose, https)| {
            let one = effective(saved.get(id), purpose, https);
            (id.to_string(), Json::Object(one))
        })
        .collect()
}

fn counts(raw: &Object, names: &[&str]) -> Object {
    names
        .iter()
        .filter_map(|name| {
            let n = counted(raw.get(*name))?;
            Some((name.to_string(), json!(n)))
        })
        .collect()
}

fn unless_empty(out: Object) -> Option<Json> {
    (!out.is_empty()).then_some(Json::Object(out))
}

/// `statsOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn stats_of(raw: &Json) -> Option<Json> {
    let given = raw.as_object()?;
    let mut out = counts(
        given,
        &[
            "accepted",
            "open",
            "refused",
            "http1",
            "http2",
            "handshakes",
            "handshakeFailures",
        ],
    );
    if let Some(pool) = given.get("pool").and_then(Json::as_object) {
        let names = [
            "min",
            "max",
            "current",
            "busy",
            "idle",
            "queued",
            "completed",
        ];
        let got = counts(pool, &names);
        if got.len() == names.len() {
            out.insert("pool".into(), Json::Object(got));
        }
    }
    unless_empty(out)
}

/// `memoryOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn memory_of(raw: &Json) -> Option<Json> {
    let names = ["rssBytes", "virtualBytes", "dataBytes", "threads"];
    unless_empty(counts(raw.as_object()?, &names))
}

/// `pathsOf()`: the paths a point answered, without a query.
#[tracing::instrument(level = "debug", skip_all)]
pub fn paths_of(raw: &Json) -> Option<Json> {
    let out: Vec<Json> = raw
        .as_array()?
        .iter()
        .take(256)
        .filter_map(|row| {
            let method = row["method"].as_str().filter(|m| {
                (1..=16).contains(&m.len())
                    && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'*')
            })?;
            let path = row["path"].as_str()?;
            let path = path.split('?').next().unwrap_or_default();
            let path: String = path.chars().take(200).collect();
            if path.is_empty() || control(&path) || path.contains(' ') {
                return None;
            }
            let count = counted(row.get("count"))?;
            let refused = counted(row.get("refused")).unwrap_or(0);
            Some(json!({ "method": method, "path": path, "count": count,
                         "refused": refused }))
        })
        .collect();
    (!out.is_empty()).then(|| json!(out))
}
