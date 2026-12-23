// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S IDENTITY VERIFICATIONS, AS AN ADMINISTRATOR RECORDS THEM
//! (`common/identity_assurance.ts`'s `record()`, `remove()` and `list()`,
//! OpenID Connect for Identity Assurance 1.0). What a client is released of
//! them is `sts_oauth::identity_assurance`'s.
//!
//! What is kept is what was checked: a member the specification does not name
//! is dropped, so a record says only what discovery says is supported. The
//! verified values are the entry's own, as they are when it is recorded.
//!
//! Everything here is a function of what it is given; the entry is the
//! caller's to read and to write.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_oauth::identity_assurance::{
    canonical, parse_ms, DEMO_FRAMEWORK, VERIFIABLE_CLAIMS,
};
use sts_registers::js::{len_utf16, slice_utf16, string, trim};

/// Section 5.1's evidence types.
pub const EVIDENCE_TYPES: [&str; 4] = [
    "document",
    "electronic_record",
    "vouch",
    "electronic_signature",
];
/// The predefined document types a verification may record.
pub const DOCUMENT_TYPES: [&str; 8] = [
    "idcard",
    "passport",
    "driving_permit",
    "residence_permit",
    "visa",
    "birth_certificate",
    "bank_statement",
    "utility_statement",
];
/// The schema's check methods.
pub const CHECK_METHODS: [&str; 13] = [
    "vpip", "vpiruv", "vri", "vdig", "vcrypt", "data", "auth", "token", "kbv",
    "pvp", "pvr", "bvp", "bvr",
];
/// The schema's electronic record types, and this service's own for a
/// credential a wallet presented.
pub const ELECTRONIC_RECORD_TYPES: [&str; 8] = [
    "bank_account",
    "utility_account",
    "mortgage_account",
    "loan_account",
    "tax",
    "social_security",
    "prison_record",
    "urn:sts:verifiable-credential",
];
/// A vouch's two attestation types.
pub const ATTESTATION_TYPES: [&str; 2] =
    ["written_attestation", "digital_attestation"];

const MAX_RECORDS: usize = 16;
const MAX_RECORD_BYTES: usize = 8192;

/// This service's own namespace of a person's identity assurance level.
const IAL_NAMESPACE: &str = "urn:sts:ial";
const NIST_FRAMEWORK: &str = "nist_800_63a";

static DATE_TIME: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        "^[0-9]{4}-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})\
         (?::([0-9]{2})(?:\\.[0-9]+)?)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$",
    )
    .ok()
});
// The end of a day, which has no parts.
static END_OF_DAY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        "^[0-9]{4}-([0-9]{2})-([0-9]{2})T24:00\
         (?::00(?:\\.0(?:0(?:0[0-9]*)?)?)?)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$",
    )
    .ok()
});
static DATE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new("^[0-9]{4}-([0-9]{2})-([0-9]{2})$").ok());

// Whether every number a pattern found is in its range, as `Date.parse()`
// has them: a day of the month is one of 31 whichever month it is.
fn in_ranges(
    pattern: &LazyLock<Option<Regex>>,
    value: &Json,
    ranges: &[(u32, u32)],
) -> bool {
    let found = pattern.as_ref().zip(value.as_str());
    let Some(found) = found.and_then(|(re, text)| re.captures(text)) else {
        return false;
    };
    ranges.iter().enumerate().all(|(at, (least, most))| {
        found.get(at + 1).is_none_or(|one| {
            let n = one.as_str().parse::<u32>().unwrap_or(u32::MAX);
            (*least..=*most).contains(&n)
        })
    })
}

/// `isDateTime()`: with a zone.
// A hot path, a pattern: no span.
pub fn is_date_time(value: &Json) -> bool {
    let (month, day, hour, sixty) = ((1, 12), (1, 31), (0, 23), (0, 59));
    let of_day = [month, day, hour, sixty, sixty, hour, sixty];
    in_ranges(&DATE_TIME, value, &of_day)
        || in_ranges(&END_OF_DAY, value, &[month, day, hour, sixty])
}

/// `isDate()`: a full-date.
// A hot path, a pattern: no span.
pub fn is_date(value: &Json) -> bool {
    in_ranges(&DATE, value, &[(1, 12), (1, 31)])
}

// `undefined`, `null` or ''.
fn is_absent(value: Option<&Json>) -> bool {
    value.is_none_or(|v| v.is_null() || v == "")
}

fn one_of(value: Option<&Json>, list: &[&str]) -> bool {
    let named = value.and_then(Json::as_str);
    named.is_some_and(|named| list.contains(&named))
}

/// `list()`, with every member a record keeps: the records, newest first. A
/// value that is no list of them reads as none, and is logged.
#[tracing::instrument(level = "debug", skip_all)]
pub fn records_of(raw: &str, username: &str) -> Vec<Json> {
    if raw.is_empty() {
        return Vec::new();
    }
    let damaged = |why: &str| {
        tracing::error!(
            "{}identity-assurance: the verifications recorded for \
             {username} are {why}; read as none.",
            tag(codes::STS_OAUTH_0623)
        );
        Vec::new()
    };
    let items = match serde_json::from_str(raw) {
        Ok(Json::Array(items)) => items,
        Ok(_) => return damaged("not a list"),
        Err(e) => return damaged(&format!("not JSON ({e})")),
    };
    let is_one = |one: &Json| {
        one["verification"].is_object() && one["claims"].is_object()
    };
    items
        .iter()
        .filter(|one| is_one(one))
        .map(|one| {
            let mut kept = json!({
                "verification": one["verification"], "claims": one["claims"],
            });
            for name in ["id", "recorded", "source", "by", "evidenceRemoved"] {
                if one[name].is_string() {
                    kept[name] = one[name].clone();
                }
            }
            kept
        })
        .collect()
}

/// `trustFrameworks()`: the configured ones, once each, and never the one
/// development invents under.
#[tracing::instrument(level = "debug", skip_all)]
pub fn trust_frameworks(configured: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in configured {
        let one = trim(one);
        let is_new = !out.iter().any(|held| held == one);
        if !one.is_empty() && one != DEMO_FRAMEWORK && is_new {
            out.push(one.to_string());
        }
    }
    out
}

/// What an administrator sends: `fromForm()`'s answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Input {
    /// The element, or the sentence that says why it cannot be read.
    pub verification: Json,
    pub claims: Vec<String>,
}

fn list_of(value: Option<&Json>) -> Vec<String> {
    let parts: Vec<String> = match value {
        Some(Json::Array(all)) => all.iter().map(string).collect(),
        Some(value) if sts_registers::js::truthy(value) => {
            string(value).split(',').map(str::to_string).collect()
        }
        _ => Vec::new(),
    };
    let parts = parts.iter().map(|one| trim(one).to_string());
    parts.filter(|one| !one.is_empty()).collect()
}

/// `fromForm(body)`: the element as JSON or a string of it, or one evidence
/// element as the console's flat fields.
#[tracing::instrument(level = "debug", skip_all)]
pub fn from_form(body: &Json) -> Input {
    let mut claims = list_of(body.get("claims"));
    let mut verification = body["verification"].clone();
    let sent = verification.as_str().filter(|text| !trim(text).is_empty());
    if let Some(sent) = sent {
        match serde_json::from_str(sent) {
            Ok(read) => verification = read,
            Err(e) => {
                let why = format!("verification is not JSON: {e}");
                return Input {
                    verification: json!(why),
                    claims,
                };
            }
        }
    }
    if !verification.is_object() {
        verification = of_fields(body);
    }
    // A checkbox for each claim: a form keeps the last of a repeated name.
    for name in VERIFIABLE_CLAIMS {
        let is_ticked = body[format!("claim_{name}")] == "on";
        if is_ticked && !claims.iter().any(|held| held == name) {
            claims.push(name.to_string());
        }
    }
    Input {
        verification,
        claims,
    }
}

// The element the flat fields name.
fn of_fields(body: &Json) -> Json {
    let field = |name: &str| {
        let value = body[name].as_str().unwrap_or("");
        trim(value).to_string()
    };
    let put = |target: &mut Json, name: &str, from: &str| {
        let value = field(from);
        if !value.is_empty() {
            target[name] = json!(value);
        }
    };
    let mut out = json!({ "trust_framework": field("trust_framework") });
    for name in ["assurance_level", "verification_process", "time"] {
        put(&mut out, name, name);
    }
    let kind = field("evidence_type");
    if kind.is_empty() {
        return out;
    }
    let mut evidence = json!({ "type": kind });
    let method = field("check_method");
    if !method.is_empty() {
        evidence["check_details"] = json!([{ "check_method": method }]);
    }
    put(&mut evidence, "time", "evidence_time");
    match kind.as_str() {
        "document" => {
            let mut details = json!({ "type": field("document_type") });
            for name in
                ["document_number", "date_of_issuance", "date_of_expiry"]
            {
                put(&mut details, name, name);
            }
            let mut issuer = json!({});
            put(&mut issuer, "name", "issuer_name");
            put(&mut issuer, "country_code", "issuer_country");
            if issuer != json!({}) {
                details["issuer"] = issuer;
            }
            evidence["document_details"] = details;
        }
        "electronic_record" => {
            evidence["record"] = json!({ "type": field("record_type") });
            let source = field("source_name");
            if !source.is_empty() {
                evidence["record"]["source"] = json!({ "name": source });
            }
        }
        "vouch" => {
            let mut said = json!({ "type": field("attestation_type") });
            put(&mut said, "reference_number", "reference_number");
            let voucher = field("voucher_name");
            if !voucher.is_empty() {
                said["voucher"] = json!({ "name": voucher });
            }
            evidence["attestation"] = said;
        }
        "electronic_signature" => {
            put(&mut evidence, "signature_type", "signature_type");
            put(&mut evidence, "issuer", "signature_issuer");
            put(&mut evidence, "serial_number", "serial_number");
            put(&mut evidence, "created_at", "created_at");
        }
        _ => {}
    }
    out["evidence"] = json!([evidence]);
    out
}

fn iso(now_ms: i64, form: &str) -> String {
    chrono::DateTime::from_timestamp_millis(now_ms)
        .map(|at| at.format(form).to_string())
        .unwrap_or_default()
}

/// `checkVerification()`: the element as it is kept.
#[tracing::instrument(level = "debug", skip_all)]
pub fn check_verification(
    raw: &Json,
    frameworks: &[String],
    now_ms: i64,
) -> Result<Json, String> {
    if !raw.is_object() {
        return Err("verification must be a JSON object.".into());
    }
    let framework = sts_registers::js::or_empty(raw.get("trust_framework"));
    let framework = trim(&framework);
    if framework.is_empty() {
        return Err("verification.trust_framework is required (Identity \
                    Assurance section 5.1)."
            .into());
    }
    if !frameworks.iter().any(|one| one == framework) {
        let known = match frameworks.join(", ") {
            none if none.is_empty() => "none".to_string(),
            known => known,
        };
        return Err(format!(
            "trust framework \"{framework}\" is not one this service is \
             configured for (oauth2.idaTrustFrameworks: {known})."
        ));
    }
    let mut out = json!({ "trust_framework": framework });
    for (name, most) in
        [("assurance_level", 128), ("verification_process", 256)]
    {
        if is_absent(raw.get(name)) {
            continue;
        }
        let text = raw[name].as_str().filter(|t| len_utf16(t) <= most);
        let Some(text) = text else {
            return Err(format!(
                "verification.{name} must be a string of at most {most} \
                 characters."
            ));
        };
        out[name] = json!(text);
    }
    let process = &raw["assurance_process"];
    if !process.is_null() {
        if !process.is_object() {
            return Err("verification.assurance_process must be a JSON \
                        object."
                .into());
        }
        out["assurance_process"] = process.clone();
    }
    if is_absent(raw.get("time")) {
        out["time"] = json!(iso(now_ms, "%Y-%m-%dT%H:%M:%SZ"));
    } else if is_date_time(&raw["time"]) {
        out["time"] = raw["time"].clone();
    } else {
        return Err("verification.time must be an ISO 8601 date-time with a \
                    time zone, such as 2026-09-23T10:00:00Z."
            .into());
    }
    let evidence = &raw["evidence"];
    if !evidence.is_null() {
        let Some(all) = evidence.as_array() else {
            return Err("verification.evidence must be an array.".into());
        };
        let all: Vec<Json> = all
            .iter()
            .enumerate()
            .map(|(index, one)| {
                check_evidence(one).map_err(|why| {
                    format!("verification.evidence[{index}] {why}")
                })
            })
            .collect::<Result<_, _>>()?;
        if !all.is_empty() {
            out["evidence"] = json!(all);
        }
    }
    Ok(out)
}

// `check_details`, as they are kept.
fn checks_of(raw: &Json) -> Result<Vec<Json>, String> {
    let Some(all) = raw.as_array() else {
        return Err("check_details must be an array.".into());
    };
    let mut out = Vec::new();
    for (index, check) in all.iter().enumerate() {
        if !one_of(check.get("check_method"), &CHECK_METHODS) {
            return Err(format!(
                "check_details[{index}].check_method must be one of {}.",
                CHECK_METHODS.join(", ")
            ));
        }
        let mut kept = json!({ "check_method": check["check_method"] });
        for name in ["organization", "txn"] {
            let said = check[name].as_str().filter(|text| !text.is_empty());
            if let Some(said) = said {
                kept[name] = json!(slice_utf16(said, 256));
            }
        }
        if is_date_time(&check["time"]) {
            kept["time"] = check["time"].clone();
        }
        out.push(kept);
    }
    Ok(out)
}

// The object that describes a document, a record or a vouch.
fn details_of(raw: &Json, name: &str, types: &[&str]) -> Result<Json, String> {
    let value = &raw[name];
    if !value.is_object() {
        return Err(format!("{name} is required, as a JSON object."));
    }
    if !one_of(value.get("type"), types) {
        let types = types.join(", ");
        return Err(format!("{name}.type must be one of {types}."));
    }
    for date in ["date_of_issuance", "date_of_expiry"] {
        if value.get(date).is_some_and(|held| !is_date(held)) {
            return Err(format!("{name}.{date} must be a date, YYYY-MM-DD."));
        }
    }
    if value.get("created_at").is_some_and(|at| !is_date_time(at)) {
        return Err(format!(
            "{name}.created_at must be an ISO 8601 date-time."
        ));
    }
    Ok(value.clone())
}

// `checkEvidence()`: by its type, section 5.1.1.
fn check_evidence(raw: &Json) -> Result<Json, String> {
    if !raw.is_object() {
        return Err("must be a JSON object.".into());
    }
    if !one_of(raw.get("type"), &EVIDENCE_TYPES) {
        let named = raw.get("type").map_or("undefined".to_string(), string);
        return Err(format!(
            "has type \"{named}\"; one of {} is required.",
            EVIDENCE_TYPES.join(", ")
        ));
    }
    let mut out = json!({ "type": raw["type"] });
    if !is_absent(raw.get("time")) {
        if !is_date_time(&raw["time"]) {
            return Err(
                "time must be an ISO 8601 date-time with a zone.".into()
            );
        }
        out["time"] = raw["time"].clone();
    }
    if !raw["check_details"].is_null() {
        let checks = checks_of(&raw["check_details"])?;
        if !checks.is_empty() {
            out["check_details"] = json!(checks);
        }
    }
    let described: (&str, &[&str]) = match raw["type"].as_str() {
        Some("document") => ("document_details", &DOCUMENT_TYPES),
        Some("electronic_record") => ("record", &ELECTRONIC_RECORD_TYPES),
        Some("vouch") => ("attestation", &ATTESTATION_TYPES),
        _ => return signature_of(raw, out),
    };
    out[described.0] = details_of(raw, described.0, described.1)?;
    Ok(out)
}

fn signature_of(raw: &Json, mut out: Json) -> Result<Json, String> {
    for name in ["signature_type", "issuer", "serial_number"] {
        let value = raw[name].as_str().filter(|text| {
            let length = len_utf16(text);
            (1..=512).contains(&length)
        });
        let Some(value) = value else {
            return Err(format!(
                "{name} is required, as a string of at most 512 characters."
            ));
        };
        out[name] = json!(value);
    }
    if let Some(at) = raw.get("created_at") {
        if !is_date_time(at) {
            return Err("created_at must be an ISO 8601 date-time.".into());
        }
        out["created_at"] = at.clone();
    }
    Ok(out)
}

/// What the entry holds now of the claims named (`currentValues()`).
#[derive(Clone, Debug, Default)]
pub struct Current {
    pub values: Map<String, Json>,
    pub is_there: bool,
}

impl Current {
    /// What the catalogue made of an entry; a value the directory does not
    /// hold was verified by nobody.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(
        made: sts_oauth::requested_claims::Produced,
        names: &[String],
    ) -> Current {
        let invented: HashSet<&str> = made
            .report
            .iter()
            .filter(|row| row["source"] != "directory")
            .filter_map(|row| row["requested"].as_str())
            .collect();
        let held = names.iter().filter_map(|name| {
            let value = made.claims.get(name)?;
            let is_held = !invented.contains(name.as_str());
            is_held.then(|| (name.clone(), value.clone()))
        });
        Current {
            values: held.collect(),
            is_there: made.entry_found,
        }
    }
}

/// `record()`: an administrator's verification, in front of those held. The
/// record, and the list to write.
#[tracing::instrument(level = "debug", skip_all, fields(username))]
pub fn record(
    username: &str,
    input: &Input,
    by: &str,
    frameworks: &[String],
    held: &[Json],
    now_ms: i64,
    current: impl FnOnce(&[String]) -> Current,
) -> Result<(Json, Vec<Json>), String> {
    let name = trim(username);
    if name.is_empty() {
        return Err("a person is required.".into());
    }
    if let Some(why) = input.verification.as_str() {
        return Err(why.to_string());
    }
    let verification =
        check_verification(&input.verification, frameworks, now_ms)?;
    let mut names: Vec<String> = Vec::new();
    for one in &input.claims {
        let one = trim(one).to_string();
        if !one.is_empty() && !names.contains(&one) {
            names.push(one);
        }
    }
    if names.is_empty() {
        return Err("name at least one claim the verification covered.".into());
    }
    let those = |wanted: &dyn Fn(&str) -> bool| {
        let found = names.iter().map(String::as_str).filter(|n| wanted(n));
        found.collect::<Vec<&str>>().join(", ")
    };
    let outside = those(&|name| !VERIFIABLE_CLAIMS.contains(&name));
    if !outside.is_empty() {
        return Err(format!(
            "not a claim a verification covers here: {outside}. The claims \
             are {}.",
            VERIFIABLE_CLAIMS.join(", ")
        ));
    }
    let current = current(&names);
    if !current.is_there {
        return Err(format!(
            "there is no directory entry for \"{name}\" in this realm."
        ));
    }
    let missing = those(&|name| !current.values.contains_key(name));
    if !missing.is_empty() {
        return Err(format!(
            "the entry holds no value for {missing}, so there is nothing to \
             have verified."
        ));
    }
    added("admin", by, &verification, &current.values, held, now_ms)
}

// `add()`: one record in front of those held.
fn added(
    source: &str,
    by: &str,
    verification: &Json,
    claims: &Map<String, Json>,
    held: &[Json],
    now_ms: i64,
) -> Result<(Json, Vec<Json>), String> {
    let id = sts_crypto::random::or_stop(sts_crypto::random::random_uuid());
    let one = json!({
        "id": id, "recorded": iso(now_ms, "%Y-%m-%dT%H:%M:%S%.3fZ"),
        "source": source, "by": by, "verification": verification,
        "claims": claims,
    });
    if one.to_string().len() > MAX_RECORD_BYTES {
        return Err(format!(
            "a verification may be at most {MAX_RECORD_BYTES} bytes as JSON."
        ));
    }
    let mut all = vec![one.clone()];
    all.extend_from_slice(held);
    all.truncate(MAX_RECORDS);
    Ok((one, all))
}

/// What a sign-in verified (`recordAutomatic()`'s `facts`).
#[derive(Clone, Debug)]
pub enum Verified<'a> {
    /// A credential from a wallet, and its format or ''.
    Wallet { format: &'a str },
    /// A client certificate; `not_before` as a date-time, or null.
    Certificate {
        issuer: &'a str,
        serial: &'a str,
        not_before: &'a Json,
    },
}

const WALLET_RECORD_TYPE: &str = "urn:sts:verifiable-credential";
const CERTIFICATE_SIGNATURE_TYPE: &str = "urn:sts:x509-client-certificate";

/// `recordAutomatic()`: this service's own verification after a sign-in,
/// of the claims `presented` that the entry agrees with, under the first
/// framework. It takes the place of the sign-in's earlier one. `Err` says
/// why nothing is recorded.
#[tracing::instrument(level = "debug", skip_all)]
pub fn automatic(
    by: &Verified<'_>,
    presented: &Map<String, Json>,
    framework: Option<&str>,
    held: &[Json],
    now_ms: i64,
    current: impl FnOnce(&[String]) -> Current,
) -> Result<(Json, Vec<Json>), String> {
    let framework = framework.ok_or("no trust framework is configured")?;
    let names: Vec<String> = presented
        .keys()
        .filter(|name| VERIFIABLE_CLAIMS.contains(&name.as_str()))
        .cloned()
        .collect();
    let now_held = if names.is_empty() {
        Map::new()
    } else {
        current(&names).values
    };
    let agreed: Map<String, Json> = now_held
        .into_iter()
        .filter(|(name, value)| {
            canonical(Some(value)) == canonical(presented.get(name))
        })
        .collect();
    if agreed.is_empty() {
        return Err("the sign-in verified no claim the entry holds".into());
    }
    let now = iso(now_ms, "%Y-%m-%dT%H:%M:%SZ");
    let named = |text: &str| match slice_utf16(text, 512) {
        text if text.is_empty() => "unknown".to_string(),
        text => text,
    };
    let (source, evidence) = match by {
        Verified::Wallet { format } => {
            let mut record = json!({
                "type": WALLET_RECORD_TYPE,
                "source": { "name": "this service's credential issuer" },
            });
            if !format.is_empty() {
                record["format"] = json!(format);
            }
            let one = json!({
                "type": "electronic_record",
                "check_details": [{ "check_method": "vcrypt" }],
                "time": now, "record": record,
            });
            ("wallet", one)
        }
        Verified::Certificate {
            issuer,
            serial,
            not_before,
        } => {
            let mut one = json!({
                "type": "electronic_signature",
                "signature_type": CERTIFICATE_SIGNATURE_TYPE,
                "issuer": named(issuer), "serial_number": named(serial),
            });
            if is_date_time(not_before) {
                one["created_at"] = (*not_before).clone();
            }
            ("certificate", one)
        }
    };
    let verification = json!({
        "trust_framework": framework, "time": now, "evidence": [evidence],
    });
    let others: Vec<Json> = held
        .iter()
        .filter(|one| one["source"] != source)
        .cloned()
        .collect();
    let by = "the sign-in";
    added(source, by, &verification, &agreed, &others, now_ms)
}

/// `verifiedAt()`: when a record was verified, else recorded; 0 when
/// neither reads.
// A hot path (every record of a person), so it carries no span.
pub fn verified_at(record: &Json) -> i64 {
    let at =
        |value: &Json| value.as_str().and_then(parse_ms).filter(|at| *at > 0);
    at(&record["verification"]["time"])
        .or_else(|| at(&record["recorded"]))
        .unwrap_or(0)
}

/// `holdsEvidence()`.
// A hot path (every record of a person), so it carries no span.
pub fn holds_evidence(record: &Json) -> bool {
    let evidence = record["verification"]["evidence"].as_array();
    evidence.is_some_and(|all| !all.is_empty())
}

/// `oldestEvidence()`: when the oldest record that still holds evidence was
/// verified; `None` when none holds any. A time that does not read is 1.
#[tracing::instrument(level = "debug", skip_all)]
pub fn oldest_evidence(records: &[Json]) -> Option<i64> {
    let holding = records.iter().filter(|one| holds_evidence(one));
    holding.map(|one| verified_at(one).max(1)).min()
}

/// `expireEvidence()`: the evidence off every record verified at or before
/// `cutoff_ms`. What a released claim stands on stays, and the record says
/// when its evidence went. The ids of the records it left, and the list.
#[tracing::instrument(level = "debug", skip_all)]
pub fn without_evidence(
    records: &[Json],
    cutoff_ms: i64,
    now_ms: i64,
) -> (Vec<String>, Vec<Json>) {
    let mut removed = Vec::new();
    let stamp = iso(now_ms, "%Y-%m-%dT%H:%M:%SZ");
    let after = records.iter().map(|one| {
        let at = verified_at(one);
        let mut one = one.clone();
        if !holds_evidence(&one) || at <= 0 || at > cutoff_ms {
            return one;
        }
        if let Some(kept) = one["verification"].as_object_mut() {
            kept.remove("evidence");
        }
        one["evidenceRemoved"] = json!(stamp);
        removed.push(one["id"].as_str().unwrap_or("").to_string());
        one
    });
    let after = after.collect();
    (removed, after)
}

/// `assuranceOf()`: a person's identity assurance level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assurance {
    pub namespace: &'static str,
    pub level: String,
    /// The order of the levels, where they have one.
    pub rank: u8,
}

/// `assuranceOf()`: the newest record that states a level decides.
#[tracing::instrument(level = "debug", skip_all)]
pub fn assurance_of(records: &[Json]) -> Assurance {
    let own = |level: &str, rank| Assurance {
        namespace: IAL_NAMESPACE,
        level: level.to_string(),
        rank,
    };
    let text = |of: &Json| {
        let said = sts_registers::js::or_empty(Some(of));
        trim(&said).to_string()
    };
    let stated = records.iter().find_map(|one| {
        let verification = &one["verification"];
        let level = text(&verification["assurance_level"]);
        let framework = text(&verification["trust_framework"]);
        (!level.is_empty()).then_some((framework.to_lowercase(), level))
    });
    let Some((framework, level)) = stated else {
        return match records.is_empty() {
            true => own("none", 0),
            false => own("verified", 1),
        };
    };
    let nist = match level.to_ascii_lowercase().as_str() {
        "ial1" => 1,
        "ial2" => 2,
        "ial3" => 3,
        _ => 0,
    };
    if nist > 0 && framework == NIST_FRAMEWORK {
        return Assurance {
            namespace: "NIST-IAL",
            level: format!("IAL{nist}"),
            rank: nist,
        };
    }
    own(&level, 2)
}

/// What a write of the records is to tell the receivers (`announce()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// Whether what a token could carry moved.
    pub claims: bool,
    /// The level it is now, where it is another.
    pub level: Option<LevelChange>,
}

/// CAEP's `assurance-level-change`, of a person's identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelChange {
    pub namespace: &'static str,
    pub current: String,
    /// '' where it was of another namespace, which CAEP then leaves out.
    pub previous: String,
    /// '' where the two have no order.
    pub direction: &'static str,
}

/// `announce()`: what moved between two lists.
#[tracing::instrument(level = "debug", skip_all)]
pub fn told(before: &[Json], after: &[Json]) -> Told {
    let (was, now) = (assurance_of(before), assurance_of(after));
    let is_same = was.namespace == now.namespace;
    let direction = match now.rank.cmp(&was.rank) {
        _ if !is_same => "",
        std::cmp::Ordering::Equal => "",
        std::cmp::Ordering::Greater => "increase",
        std::cmp::Ordering::Less => "decrease",
    };
    let level = (!is_same || was.level != now.level).then(|| LevelChange {
        namespace: now.namespace,
        current: now.level,
        previous: if is_same { was.level } else { String::new() },
        direction,
    });
    Told {
        claims: moved(before, after),
        level,
    }
}

// A framework, a level or a claim, and not a time or an id.
fn moved(before: &[Json], after: &[Json]) -> bool {
    let shape = |records: &[Json]| {
        let all = records.iter().map(|one| {
            let verification = &one["verification"];
            let level = sts_registers::js::or_empty(
                verification.get("assurance_level"),
            );
            json!({ "f": verification["trust_framework"], "l": level,
                    "c": one["claims"] })
        });
        canonical(Some(&all.collect::<Json>()))
    };
    shape(before) != shape(after)
}

/// `remove()`: the list without a record; `None` where it holds none of
/// that id.
#[tracing::instrument(level = "debug", skip(held))]
pub fn without(held: &[Json], id: &str) -> Option<Vec<Json>> {
    let kept: Vec<Json> =
        held.iter().filter(|one| one["id"] != id).cloned().collect();
    (kept.len() < held.len()).then_some(kept)
}

/// What the entry is given to hold: nothing, where there is no record.
#[tracing::instrument(level = "debug", skip_all)]
pub fn written(records: &[Json]) -> Vec<String> {
    if records.is_empty() {
        return Vec::new();
    }
    vec![Json::from(records.to_vec()).to_string()]
}

/// The claims the records name, once each.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claims_named(records: &[Json]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in records {
        for name in one["claims"].as_object().into_iter().flat_map(Map::keys) {
            if !out.contains(name) {
                out.push(name.clone());
            }
        }
    }
    out
}

/// `releasable()`: what a token could carry as `verified_claims` now, never
/// the evidence; null where that is nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn releasable(records: &[Json], current: &Map<String, Json>) -> Json {
    let mut out = Vec::new();
    for one in records {
        let held: Map<String, Json> = one["claims"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(name, value)| {
                canonical(Some(value)) == canonical(current.get(*name))
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        if held.is_empty() {
            continue;
        }
        let verified = &one["verification"];
        let mut said =
            json!({ "trust_framework": verified["trust_framework"] });
        let level = &verified["assurance_level"];
        if sts_registers::js::truthy(level) {
            said["assurance_level"] = level.clone();
        }
        out.push(json!({ "verification": said, "claims": held }));
    }
    if out.is_empty() {
        Json::Null
    } else {
        json!(out)
    }
}
