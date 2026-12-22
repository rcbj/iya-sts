// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SUBJECT IDENTIFIERS (`ssf/ssf_subjects.js`): RFC 9493's formats, the
//! three SSF 1.0 section 3.5 adds, and the complex subject of section 3.3.
//!
//! Each format has a CLOSED set of members, and a subject with another one
//! is refused rather than read without it: a receiver cannot tell whether
//! the member it does not recognise narrows the identifier. So a refusal
//! names the member.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::model;
use crate::ports::World;
use crate::text::{order, quoted, stringify};

/// The complex subject's `format` (SSF 1.0 final, section 3.3).
pub const COMPLEX_FORMAT: &str = "complex";

/// One format of the grammar.
#[derive(Debug)]
pub struct Format {
    pub format: &'static str,
    /// Whether a person can be named in it.
    pub person: bool,
    pub members: Vec<Member>,
}

/// One member of a format.
#[derive(Debug)]
pub struct Member {
    pub name: &'static str,
    pub required: bool,
    check: &'static str,
}

impl Format {
    fn names(&self) -> Vec<&'static str> {
        self.members.iter().map(|m| m.name).collect()
    }
}

static FORMATS: LazyLock<Vec<Format>> = LazyLock::new(|| {
    let text = |v: &'static Json| v.as_str().unwrap_or("");
    model::rows("formats")
        .iter()
        .map(|row| Format {
            format: text(&row["format"]),
            person: row["person"].as_bool() == Some(true),
            members: row["members"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(|m| Member {
                    name: text(&m["name"]),
                    required: m["required"].as_bool() == Some(true),
                    check: text(&m["check"]),
                })
                .collect(),
        })
        .collect()
});

static COMPLEX_MEMBERS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    model::complex()["members"]
        .as_array()
        .map(|all| all.iter().filter_map(|m| m["name"].as_str()).collect())
        .unwrap_or_default()
});

/// Every format, in the model's order.
#[tracing::instrument(level = "debug")]
pub fn formats() -> &'static [Format] {
    &FORMATS
}

/// The formats a person can be named in.
#[tracing::instrument(level = "debug")]
pub fn person_formats() -> Vec<&'static str> {
    FORMATS
        .iter()
        .filter(|f| f.person)
        .map(|f| f.format)
        .collect()
}

fn format_of(name: &str) -> Option<&'static Format> {
    FORMATS.iter().find(|f| f.format == name)
}

fn format_names() -> String {
    let names: Vec<&str> = FORMATS.iter().map(|f| f.format).collect();
    names.join(", ")
}

/// `isComplex(subject)`.
// A hot path of every subject comparison: no span.
pub fn is_complex(subject: &Json) -> bool {
    subject.get("format").and_then(Json::as_str) == Some(COMPLEX_FORMAT)
}

// ---- the checks ----------------------------------------------------------

/// `[^\s@]+@[^\s@]+`.
fn addr_spec(text: &str) -> bool {
    let mut halves = text.split('@');
    let whole = |half: Option<&str>| {
        half.is_some_and(|h| !h.is_empty() && !h.chars().any(js::is_space))
    };
    whole(halves.next()) && whole(halves.next()) && halves.next().is_none()
}

fn unspaced(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(js::is_space)
}

/// `^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$`.
fn absolute_uri(text: &str) -> bool {
    text.split_once(':').is_some_and(|(scheme, rest)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
            && unspaced(rest)
    })
}

/// `^did:[a-z0-9]+:[^\s]+$`.
fn did_url(text: &str) -> bool {
    text.strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(method, id)| {
            !method.is_empty()
                && method
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && unspaced(id)
        })
}

/// `^\+[1-9][0-9]{1,14}$`.
fn e164(text: &str) -> bool {
    text.strip_prefix('+').is_some_and(|digits| {
        (2..=15).contains(&digits.len())
            && !digits.starts_with('0')
            && digits.chars().all(|c| c.is_ascii_digit())
    })
}

/// `net.isIP(text) !== 0`: an IPv6 address may name its zone.
fn is_ip(text: &str) -> bool {
    if text.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let (address, zone) = match text.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (text, None),
    };
    let zoned = zone.is_none_or(|z| {
        !z.is_empty()
            && z.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-.:".contains(c))
    });
    zoned && address.parse::<std::net::Ipv6Addr>().is_ok()
}

fn check_text(check: &str, value: &str) -> Option<&'static str> {
    let (holds, why) = match check {
        "acct" => (
            value.strip_prefix("acct:").is_some_and(addr_spec),
            "is not an \"acct\" URI (RFC 7565) — it has to begin \"acct:\" \
             and carry a user and a host, as in acct:alice@example.com",
        ),
        "addrSpec" => (
            addr_spec(value),
            "is not an email address — one \"@\", something either side of \
             it, and no whitespace",
        ),
        "e164" => (
            e164(value),
            "is not an E.164 number — RFC 9493 section 3.2.5 wants a leading \
             \"+\" and digits only, so \"+1 206 555 0100\" is a DIFFERENT \
             subject from \"+12065550100\" to any receiver that compares them",
        ),
        "did" => (
            did_url(value),
            "is not a DID or a DID URL — it has to begin \"did:\", name a \
             method and carry a method-specific identifier",
        ),
        "absoluteUri" => (
            absolute_uri(value),
            "is not an absolute URI — it needs a scheme and a colon",
        ),
        "issuer" => (
            absolute_uri(value),
            "is not an absolute URI. An issuer identifier is one, always — \
             it is the same string the ID Token carries",
        ),
        "jwtIssuer" => (
            absolute_uri(value),
            "is not an absolute URI — it is the \"iss\" claim of the JWT \
             being identified",
        ),
        _ => (true, ""),
    };
    (!holds).then_some(why)
}

fn check_ip_addresses(value: &Json) -> Option<String> {
    let Some(list) = value.as_array().filter(|l| !l.is_empty()) else {
        return Some(
            "must be a non-empty array of IP address strings (SSF 1.0 \
             section 3.5.3)"
                .to_string(),
        );
    };
    let bad: Vec<String> = list
        .iter()
        .filter(|one| !one.as_str().is_some_and(is_ip))
        .map(stringify)
        .collect();
    (!bad.is_empty()).then(|| {
        format!(
            "holds {}, which {} not the RFC 4001 string form of an IPv4 or \
             IPv6 address",
            bad.join(", "),
            if bad.len() == 1 { "is" } else { "are" }
        )
    })
}

fn check_member(check: &str, value: &Json) -> Option<String> {
    if check == "ipAddresses" {
        return check_ip_addresses(value);
    }
    match value.as_str().filter(|text| !text.is_empty()) {
        None => Some("must be a non-empty string".to_string()),
        Some(text) => check_text(check, text).map(str::to_string),
    }
}

/// What reading a subject comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectVerdict {
    pub complex: bool,
    pub format: String,
    pub errors: Vec<String>,
}

impl SubjectVerdict {
    /// Whether the subject is one a conforming receiver takes.
    // A hot path, one comparison: no span.
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// `validateSubject(subject, path)`: a SIMPLE Subject Identifier.
#[tracing::instrument(level = "debug", skip(subject))]
pub fn validate_subject(subject: &Json, path: &str) -> SubjectVerdict {
    let mut errors = Vec::new();
    let format = simple(subject, path, &mut errors);
    SubjectVerdict {
        complex: false,
        format,
        errors,
    }
}

fn simple(subject: &Json, at: &str, errors: &mut Vec<String>) -> String {
    let Some(given) = subject.as_object() else {
        errors.push(format!("{at} must be a JSON object."));
        return String::new();
    };
    let Some(format) = given
        .get("format")
        .and_then(Json::as_str)
        .filter(|f| !f.is_empty())
    else {
        errors.push(format!(
            "{at} has no \"format\" member. RFC 9493 makes it REQUIRED on \
             every Subject Identifier — without it a receiver cannot know \
             which members to read. The formats are: {}.",
            format_names()
        ));
        return String::new();
    };
    let Some(row) = format_of(format) else {
        errors.push(format!(
            "{at} names the format \"{format}\", which neither RFC 9493 nor \
             SSF 1.0 section 3.5 defines. The formats are: {}{}.",
            format_names(),
            if format == COMPLEX_FORMAT {
                " — \"complex\" is a sub_id of its own and cannot sit \
                 inside one"
            } else {
                ""
            }
        ));
        return format.to_string();
    };
    let names = row.names();
    for name in given.keys() {
        if name != "format" && !names.contains(&name.as_str()) {
            errors.push(format!(
                "{at} carries \"{name}\", which the \"{format}\" format does \
                 not define. RFC 9493 section 3 gives each format a CLOSED \
                 set of members — a receiver that met an unrecognised one \
                 could not tell whether it narrows the subject, so it must \
                 reject the identifier rather than ignore the member. This \
                 format has: {}.",
                names.join(", ")
            ));
        }
    }
    for member in row.members.iter().filter(|m| m.required) {
        if !given.contains_key(member.name) {
            errors.push(format!(
                "{at} has no \"{}\", which the \"{format}\" format requires.",
                member.name
            ));
        }
    }
    for member in &row.members {
        if member.check == "identifiers" {
            aliases(given, format, at, errors);
            continue;
        }
        let Some(value) = given.get(member.name) else {
            continue;
        };
        if let Some(problem) = check_member(member.check, value) {
            errors.push(format!("{at}.{} {problem}.", member.name));
        }
    }
    format.to_string()
}

fn aliases(given: &Object, format: &str, at: &str, errors: &mut Vec<String>) {
    let Some(list) = given.get("identifiers").and_then(Json::as_array) else {
        errors.push(format!(
            "{at}.identifiers must be an array of Subject Identifiers."
        ));
        return;
    };
    if list.is_empty() {
        errors.push(format!(
            "{at}.identifiers is empty. An Aliases identifier that names \
             nobody identifies nobody."
        ));
        return;
    }
    for (index, one) in list.iter().enumerate() {
        let inner = format!("{at}.identifiers[{index}]");
        if one.get("format").and_then(Json::as_str) == Some(format) {
            errors.push(format!(
                "{inner} is itself an \"aliases\" identifier. RFC 9493 \
                 section 3.2.8 forbids the nesting outright. This service \
                 refuses it rather than flattening it, because flattening \
                 would accept a document a conforming receiver rejects — and \
                 the sender would never find out."
            ));
            continue;
        }
        simple(one, &inner, errors);
    }
}

/// `^[A-Za-z][A-Za-z0-9_.-]{0,63}$`, the model's `memberName`.
// A hot path of every subject held: no span.
pub(crate) fn is_member_name(name: &str) -> bool {
    name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// `validateSubjectId(subject, { path, criticalMembers })`: a `sub_id`,
/// simple or complex.
#[tracing::instrument(level = "debug", skip(subject))]
pub fn validate_subject_id(
    subject: &Json,
    path: &str,
    critical: &[String],
) -> SubjectVerdict {
    let mut errors = Vec::new();
    let Some(given) = subject.as_object() else {
        errors.push(format!("{path} must be a JSON object."));
        return SubjectVerdict {
            complex: false,
            format: String::new(),
            errors,
        };
    };
    if !is_complex(subject) {
        let format = simple(subject, path, &mut errors);
        if !given.contains_key("format")
            && given
                .keys()
                .any(|name| COMPLEX_MEMBERS.contains(&name.as_str()))
        {
            errors.push(format!(
                "{path} looks like a complex subject without its format. SSF \
                 1.0 final (section 3.3) gives a complex subject \"format\": \
                 \"complex\"; the drafts before it left the member out, and \
                 that shape is not accepted here."
            ));
        }
        return SubjectVerdict {
            complex: false,
            format,
            errors,
        };
    }
    if given.len() == 1 {
        errors.push(format!(
            "{path} is a complex subject with no members. SSF 1.0 section \
             3.3 requires one or more Simple Subject Members."
        ));
    }
    for (name, value) in given.iter().filter(|(name, _)| *name != "format") {
        if !COMPLEX_MEMBERS.contains(&name.as_str()) && !is_member_name(name) {
            errors.push(format!(
                "{path} carries a member named {}, which is not a name a \
                 receiver could refer to. The seven SSF defines are {}, and \
                 an additional one is a letter followed by letters, digits, \
                 \"_\", \".\" or \"-\".",
                quoted(name),
                COMPLEX_MEMBERS.join(", ")
            ));
            continue;
        }
        if is_complex(value) {
            errors.push(format!(
                "{path}.{name} is itself a complex subject. Each member of a \
                 complex subject is a SIMPLE Subject Identifier (SSF 1.0 \
                 section 3.3)."
            ));
            continue;
        }
        simple(value, &format!("{path}.{name}"), &mut errors);
    }
    for name in critical {
        if !given.contains_key(name) {
            errors.push(format!(
                "{path} has no \"{name}\" member, and this transmitter \
                 publishes \"{name}\" in critical_subject_members — which is \
                 a promise that every complex subject it sends carries one. \
                 A receiver is entitled to refuse an event without it."
            ));
        }
    }
    SubjectVerdict {
        complex: true,
        format: COMPLEX_FORMAT.to_string(),
        errors,
    }
}

// ---- making and comparing one --------------------------------------------

/// `complexSubject(members)`: the members given, the absent left out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn complex_subject(members: Vec<(&str, Option<Json>)>) -> Json {
    let mut out = Object::new();
    out.insert("format".into(), COMPLEX_FORMAT.into());
    for (name, value) in members {
        if let Some(value) = value.filter(js::truthy) {
            out.insert(name.to_string(), value);
        }
    }
    Json::Object(out)
}

/// `complexMembers(subject)`: the names beside `format`.
// A hot path of every subject comparison: no span.
pub fn complex_members(subject: &Json) -> Vec<&str> {
    match subject.as_object().filter(|_| is_complex(subject)) {
        None => Vec::new(),
        Some(map) => map
            .keys()
            .map(String::as_str)
            .filter(|name| *name != "format")
            .collect(),
    }
}

/// `String(v == null ? '' : v)`.
fn plain(value: Option<&Json>) -> String {
    js::string_or_empty(value)
}

/// `subjectKey(subject)`: what two subjects are the same by.
// A hot path, asked per subject of a stream for every event: no span.
pub fn subject_key(subject: &Json) -> String {
    let Some(given) = subject.as_object() else {
        // An array is an object to Node; no caller has one.
        return String::new();
    };
    if is_complex(subject) {
        let mut names = complex_members(subject);
        names.sort_by(|a, b| order(a, b));
        let parts: Vec<String> = names
            .iter()
            .map(|name| format!("{name}={}", subject_key(&given[*name])))
            .collect();
        return format!("complex{{{}}}", parts.join(";"));
    }
    let format = given.get("format");
    if format.and_then(Json::as_str) == Some("aliases") {
        if let Some(list) = given.get("identifiers").and_then(Json::as_array) {
            let mut parts: Vec<String> = list.iter().map(subject_key).collect();
            parts.sort_by(|a, b| order(a, b));
            return format!("aliases[{}]", parts.join("|"));
        }
    }
    let mut names: Vec<&str> =
        match format.and_then(Json::as_str).and_then(format_of) {
            Some(row) => row.names(),
            None => given
                .keys()
                .map(String::as_str)
                .filter(|name| *name != "format")
                .collect(),
        };
    names.sort_by(|a, b| order(a, b));
    let body: Vec<String> = names
        .iter()
        .map(|name| format!("{name}={}", plain(given.get(*name))))
        .collect();
    let format = format.map_or("undefined".to_string(), js::string);
    format!("{format}{{{}}}", body.join(";"))
}

/// `describeSubject(subject)`: a sentence for a page and a log line.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe_subject(subject: &Json) -> String {
    describe(subject)
}

fn describe(subject: &Json) -> String {
    let Some(given) = subject.as_object() else {
        return "(no subject)".to_string();
    };
    if is_complex(subject) {
        let parts: Vec<String> = complex_members(subject)
            .iter()
            .map(|name| format!("{name}: {}", describe(&given[*name])))
            .collect();
        return if parts.is_empty() {
            "(empty complex subject)".to_string()
        } else {
            parts.join(", ")
        };
    }
    let format = given.get("format").and_then(Json::as_str);
    if format == Some("aliases") {
        return match given.get("identifiers").and_then(Json::as_array) {
            Some(list) => list
                .iter()
                .map(describe)
                .collect::<Vec<String>>()
                .join(" = "),
            None => "(no identifiers)".to_string(),
        };
    }
    let names = format.and_then(format_of).map(Format::names);
    let values: Vec<String> = names
        .unwrap_or_default()
        .iter()
        .map(|name| match given.get(*name) {
            Some(Json::Array(list)) => list
                .iter()
                .map(|one| plain(Some(one)))
                .collect::<Vec<String>>()
                .join(", "),
            other => plain(other),
        })
        .filter(|text| !text.is_empty())
        .collect();
    if values.is_empty() {
        return plain(given.get("format"));
    }
    values.join(" / ")
}

// ---- naming somebody -----------------------------------------------------

/// What the directory says of a person; '' is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersonFacts {
    pub mail: String,
    pub phone: String,
    pub did: String,
    /// The subject already known, asked of nobody.
    pub subject: String,
}

fn mail_of(world: World<'_>, name: &str, facts: &PersonFacts) -> String {
    let mail = js::trim(&facts.mail);
    if !mail.is_empty() {
        return mail.to_string();
    }
    if name.find('@').is_some_and(|at| at > 0) {
        return name.to_string();
    }
    if world.settings.invents_claim_values() {
        return world.people.invented_mail_of(name);
    }
    String::new()
}

/// `subjectForUser(userid, format, issuer, facts)`: a person in the format
/// asked for, and in `iss_sub` where the directory does not hold what that
/// format needs and the mode invents nothing.
#[tracing::instrument(level = "debug", skip(world, facts))]
pub fn subject_for_user(
    world: World<'_>,
    name: &str,
    format: &str,
    issuer: &str,
    facts: &PersonFacts,
) -> Json {
    let subject = [facts.subject.clone(), world.people.subject_for_name(name)]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| name.to_string());
    let fallback = json!({ "format": "iss_sub", "iss": issuer,
                           "sub": subject });
    let invents = world.settings.invents_claim_values();
    match format {
        "email" => match mail_of(world, name, facts) {
            mail if mail.is_empty() => fallback,
            mail => json!({ "format": "email", "email": mail }),
        },
        "account" => match mail_of(world, name, facts) {
            mail if mail.is_empty() => fallback,
            mail => json!({ "format": "account",
                            "uri": format!("acct:{mail}") }),
        },
        "opaque" => json!({ "format": "opaque", "id": name }),
        "uri" => json!({ "format": "uri",
                         "uri": format!("{issuer}/users/{name}") }),
        "did" => match js::trim(&facts.did) {
            "" if invents => json!({ "format": "did",
                                     "url": format!("did:example:{name}") }),
            "" => fallback,
            did => json!({ "format": "did", "url": did }),
        },
        "phone_number" => match js::trim(&facts.phone) {
            "" => fallback,
            phone => json!({ "format": "phone_number",
                             "phone_number": phone }),
        },
        "aliases" => {
            let mut all = vec![fallback];
            let mail = mail_of(world, name, facts);
            if !mail.is_empty() {
                all.push(json!({ "format": "email", "email": mail }));
            }
            json!({ "format": "aliases", "identifiers": all })
        }
        _ => fallback,
    }
}

fn opaque(id: &str) -> Option<Json> {
    (!id.is_empty()).then(|| json!({ "format": "opaque", "id": id }))
}

/// `applicationSubject(identifier, sessionId)`: an application, with its
/// session where there is one.
#[tracing::instrument(level = "debug")]
pub fn application_subject(id: &str, session: &str) -> Option<Json> {
    let member = opaque(id)?;
    Some(complex_subject(vec![
        ("application", Some(member)),
        ("session", opaque(session)),
    ]))
}

/// `workloadComplexSubject(spiffeId, sessionId)`.
#[tracing::instrument(level = "debug")]
pub fn workload_subject(spiffe_id: &str, session: &str) -> Option<Json> {
    if spiffe_id.is_empty() {
        return None;
    }
    Some(complex_subject(vec![
        (
            "application",
            Some(json!({ "format": "uri", "uri": spiffe_id })),
        ),
        ("session", opaque(session)),
    ]))
}

/// `applicationIdOf(subject)`: the application a complex subject names by
/// an opaque identifier, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_id_of(subject: &Json) -> String {
    let member = &subject["application"];
    if is_complex(subject) && member["format"].as_str() == Some("opaque") {
        return js::string_or(member.get("id"), "");
    }
    String::new()
}
