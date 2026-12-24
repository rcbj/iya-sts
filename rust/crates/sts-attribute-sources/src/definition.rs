// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SOURCE'S DEFINITION (`AttributeSources.normalise()`, `problemOf()` and
//! `recordOf()`): kept as JSON on one entry of the realm's directory, held
//! to its members' kinds when it is read back, because an LDAP client can
//! write that attribute too.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::js as numbers;
use sts_registers::js;

/// The refresh modes, and what a failure does.
pub const MODES: [&str; 4] = ["once", "sign-in", "schedule", "on-demand"];
pub const ON_FAILURE: [&str; 2] = ["keep", "refuse"];
pub const PASSWORD_PROVIDERS: [&str; 6] =
    ["none", "file", "aws", "gcp", "azure", "vault"];
pub const DIALECTS: [&str; 2] = ["postgres", "mysql"];
/// The attribute of the entry the definition is in.
pub const DATA: &str = "stsAttributeSourceData";
/// The most PEM a source's own CA chain may hold.
const MAX_CA_TEXT: usize = 65_536;

enum Kind {
    Text,
    Number,
    Flag,
    Map,
    List,
}

/// `DEFINITION_KINDS`: every member a definition has, in its order.
const KINDS: [(&str, Kind); 21] = [
    ("dialect", Kind::Text),
    ("host", Kind::Text),
    ("port", Kind::Number),
    ("database", Kind::Text),
    ("user", Kind::Text),
    ("passwordProvider", Kind::Text),
    ("passwordRef", Kind::Text),
    ("passwordField", Kind::Text),
    ("caFile", Kind::Text),
    ("caCertificates", Kind::Text),
    ("trustPublicRoots", Kind::Flag),
    ("serverName", Kind::Text),
    ("table", Kind::Text),
    ("keyColumn", Kind::Text),
    ("keyAttribute", Kind::Text),
    ("columns", Kind::Map),
    ("refresh", Kind::List),
    ("scheduleS", Kind::Number),
    ("timeoutMs", Kind::Number),
    ("onFailure", Kind::Text),
    ("enabled", Kind::Flag),
];

/// Why a definition, or an act on one, is refused.
#[derive(Clone, Debug, PartialEq)]
pub struct Problem {
    pub code: ErrorCode,
    pub why: String,
}

impl Problem {
    // Hot path: a constructor.
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Problem {
        Problem {
            code,
            why: why.into(),
        }
    }
}

/// One source, as it is stored. A member of the wrong kind is not there.
#[derive(Clone, Debug, PartialEq)]
pub struct Source(Map<String, Json>);

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn is_identifier(text: &str) -> bool {
    let first = text.chars().next();
    first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && text.len() <= 63
        && text.chars().all(is_name)
}

/// `identifierProblem()`: why a name is not one a statement is built from.
// Hot path (every lookup): no span.
pub fn identifier_problem(kind: &str, text: &str) -> Option<String> {
    let parts: Vec<&str> = text.split('.').collect();
    let ok = match (kind, parts.as_slice()) {
        ("table", [schema, table]) => {
            is_identifier(schema) && is_identifier(table)
        }
        _ => is_identifier(text),
    };
    (!ok).then(|| {
        format!(
            "\"{text}\" is not a {kind} name: letters, digits, _ and $, not \
             starting with a digit{}.",
            if kind == "table" {
                ", optionally schema.table"
            } else {
                ""
            }
        )
    })
}

fn is_attribute(text: &str) -> bool {
    text.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && text.len() <= 64
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn is_id(text: &str) -> bool {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    text.chars().next().is_some_and(plain)
        && text.len() <= 63
        && text.chars().all(|c| plain(c) || c == '-')
}

/// Whether `text` is what `pattern` says, `*` standing for any run of
/// characters. In time linear in both for each `*`.
fn matches(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    let [first, middle @ .., last] = parts.as_slice() else {
        return pattern == text;
    };
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    for part in middle {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// `hostAllowed()`: whether `attributeSources.hostPatterns` allows a host.
/// None allows any.
#[tracing::instrument(level = "debug", skip(patterns))]
pub fn host_allowed(patterns: &str, host: &str) -> bool {
    let all = list_of_text(patterns);
    let host = host.to_lowercase();
    all.is_empty() || all.iter().any(|p| matches(&p.to_lowercase(), &host))
}

fn list_of_text(text: &str) -> Vec<String> {
    js::split_on(text, |c| js::is_space(c) || c == ',')
}

fn default_port(dialect: &str) -> f64 {
    match dialect {
        "postgres" => 5432.0,
        "mysql" => 3306.0,
        _ => 0.0,
    }
}

/// `columnsOf()`: an object, or lines of `column=attribute`.
fn columns_of(given: &Json) -> Map<String, Json> {
    let mut out = Map::new();
    if let Json::Object(map) = given {
        for (column, attribute) in map {
            let attribute = numbers::string(attribute);
            out.insert(
                js::trim(column).to_string(),
                json!(js::trim(&attribute)),
            );
        }
        return out;
    }
    let text = js::or_empty(Some(given));
    for line in js::split_on(&text, |c| matches!(c, '\r' | '\n' | ',')) {
        if let Some((column, attribute)) = line.split_once('=') {
            if !column.is_empty() {
                out.insert(
                    js::trim(column).to_string(),
                    json!(js::trim(attribute)),
                );
            }
        }
    }
    out
}

/// `listOf()`: a list, or a form's comma-separated field.
fn list_of(given: &Json) -> Json {
    let all = match given {
        Json::Array(list) => list
            .iter()
            .map(|one| js::trim(&numbers::string(one)).to_string())
            .filter(|one| !one.is_empty())
            .collect(),
        other => list_of_text(&js::or_empty(Some(other))),
    };
    numbers::strings(&all)
}

/// `tidyChain()`: one block for each certificate, or the text as given
/// where not all of it is certificates, for `problem_of()` to refuse.
fn tidy_chain(given: &str) -> String {
    let text = js::trim(given);
    if text.is_empty() {
        return String::new();
    }
    let (certificates, unreadable) = sts_pki::foreign::certificate_bundle(text);
    if unreadable > 0 || certificates.is_empty() {
        return text.to_string();
    }
    let blocks: Vec<String> = certificates
        .iter()
        .map(|one| js::trim(&one.pem).to_string())
        .collect();
    blocks.join("\n") + "\n"
}

impl Source {
    /// `recordOf()`: the definition an entry holds, with the id of its
    /// `cn`; nothing where it does not parse.
    // Hot path (each source at each sign-in): no span.
    pub fn read(cn: &str, data: &str) -> Option<Source> {
        let parsed = match serde_json::from_str::<Json>(if data.is_empty() {
            "{}"
        } else {
            data
        }) {
            Ok(parsed) => parsed,
            Err(e) => {
                tracing::warn!(
                    "{}attribute sources: the entry {cn} does not hold a \
                     definition that parses, and is ignored.",
                    tag(codes::STS_ATTR_0005)
                );
                tracing::debug!("the entry {cn}: {e}");
                return None;
            }
        };
        let mut out = Map::new();
        for (name, kind) in &KINDS {
            let Some(value) = parsed.get(name) else {
                continue;
            };
            let kept = match kind {
                Kind::Text => value.is_string(),
                Kind::Number => value.is_number(),
                Kind::Flag => value.is_boolean(),
                Kind::Map => value
                    .as_object()
                    .is_some_and(|map| map.values().all(Json::is_string)),
                Kind::List => value
                    .as_array()
                    .is_some_and(|list| list.iter().all(Json::is_string)),
            };
            if kept {
                out.insert(name.to_string(), value.clone());
            }
        }
        let id = if cn.is_empty() {
            js::or_empty(parsed.get("id"))
        } else {
            cn.to_string()
        };
        out.insert("id".to_string(), json!(id));
        Some(Source(out))
    }

    /// `normalise()`: a definition from a body, over the source it changes:
    /// an update names only what it changes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_body(body: &Json, was: Option<&Source>) -> Source {
        let empty = Map::new();
        let was = was.map_or(&empty, |source| &source.0);
        let pick = |name: &str, fallback: Json| -> Json {
            body.get(name)
                .or_else(|| was.get(name))
                .cloned()
                .unwrap_or(fallback)
        };
        let text = |name: &str, fallback: &str| -> String {
            let picked = numbers::string(&pick(name, json!(fallback)));
            js::trim(&picked).to_string()
        };
        // `Number(x) || fallback`.
        let number = |name: &str, fallback: f64| -> Json {
            let n = numbers::number(&pick(name, json!(fallback)));
            numbers::num(if n.is_nan() || n == 0.0 { fallback } else { n })
        };
        let id = ["id", "source"]
            .iter()
            .map(|name| js::or_empty(body.get(name)))
            .find(|id| !id.is_empty())
            .unwrap_or_else(|| js::or_empty(was.get("id")));
        let dialect = text("dialect", "postgres");
        let port = number("port", default_port(&dialect));
        let chain = pick("caCertificates", json!(""));
        let chain = tidy_chain(&js::unless_null(Some(&chain)));
        let columns = match body.get("columns") {
            Some(given) => Json::Object(columns_of(given)),
            None => was.get("columns").cloned().unwrap_or_else(|| json!({})),
        };
        let refresh = match body.get("refresh") {
            Some(given) => list_of(given),
            None => was
                .get("refresh")
                .cloned()
                .unwrap_or_else(|| json!(["sign-in"])),
        };
        let public = numbers::string(&pick("trustPublicRoots", json!(false)));
        let enabled = numbers::string(&pick("enabled", json!(true)));
        let members = json!({
            "id": js::trim(&id),
            "dialect": dialect,
            "host": text("host", ""),
            "port": port,
            "database": text("database", ""),
            "user": text("user", ""),
            "passwordProvider": text("passwordProvider", "none"),
            "passwordRef": text("passwordRef", ""),
            "passwordField": text("passwordField", ""),
            "caFile": text("caFile", ""),
            "caCertificates": chain,
            "trustPublicRoots": public == "true",
            "serverName": text("serverName", ""),
            "table": text("table", ""),
            "keyColumn": text("keyColumn", ""),
            "keyAttribute": text("keyAttribute", "uid"),
            "columns": columns,
            "refresh": refresh,
            "scheduleS": number("scheduleS", 3600.0),
            "timeoutMs": number("timeoutMs", 2000.0),
            "onFailure": text("onFailure", "keep"),
            "enabled": enabled != "false",
        });
        match members {
            Json::Object(members) => Source(members),
            _ => Source(empty),
        }
    }

    /// A member that is text, '' where it is not there.
    // Hot path: an accessor.
    pub fn text(&self, name: &str) -> &str {
        self.0.get(name).and_then(Json::as_str).unwrap_or("")
    }

    fn number(&self, name: &str) -> f64 {
        self.0.get(name).and_then(Json::as_f64).unwrap_or(f64::NAN)
    }

    fn flag(&self, name: &str) -> bool {
        self.0.get(name).and_then(Json::as_bool).unwrap_or(false)
    }

    // Hot path: an accessor.
    pub fn id(&self) -> &str {
        self.text("id")
    }

    // Hot path: an accessor.
    pub fn enabled(&self) -> bool {
        self.flag("enabled")
    }

    // Hot path: an accessor.
    pub fn trusts_public_roots(&self) -> bool {
        self.flag("trustPublicRoots")
    }

    /// Whether a failure refuses the sign-in it happens in.
    // Hot path: an accessor.
    pub fn refuses(&self) -> bool {
        self.text("onFailure") == "refuse"
    }

    /// Whether the source is read in a mode.
    // Hot path: an accessor.
    pub fn has_mode(&self, mode: &str) -> bool {
        self.modes().any(|one| one == mode)
    }

    fn modes(&self) -> impl Iterator<Item = &str> {
        let list = self.0.get("refresh").and_then(Json::as_array);
        list.into_iter().flatten().filter_map(Json::as_str)
    }

    /// Each column and the attribute it is written to.
    // Hot path: an accessor.
    pub fn columns(&self) -> impl Iterator<Item = (&str, &str)> {
        let map = self.0.get("columns").and_then(Json::as_object);
        map.into_iter()
            .flatten()
            .map(|(column, to)| (column.as_str(), to.as_str().unwrap_or("")))
    }

    /// `Number(source.port) || the dialect's`; nothing outside a port's
    /// range.
    // Hot path: an accessor.
    pub fn port(&self) -> Option<u16> {
        let given = self.number("port");
        let port = if given.is_nan() || given == 0.0 {
            default_port(self.text("dialect"))
        } else {
            given
        };
        (port.trunc() == port && (1.0..=65535.0).contains(&port))
            .then_some(port as u16)
    }

    /// `Number(source.timeoutMs) || 2000`, within what a definition allows.
    // Hot path: an accessor.
    pub fn timeout_ms(&self) -> u64 {
        let given = self.number("timeoutMs");
        if given.is_nan() || given == 0.0 {
            return 2000;
        }
        given.clamp(100.0, 30_000.0) as u64
    }

    /// How long after a finished scheduled cycle the next is due, in ms.
    // Hot path: an accessor.
    pub fn interval_ms(&self) -> f64 {
        self.number("scheduleS").max(60.0) * 1000.0
    }

    /// The name the server's certificate must hold.
    // Hot path: an accessor.
    pub fn server_name(&self) -> &str {
        match self.text("serverName") {
            "" => self.text("host"),
            named => named,
        }
    }

    /// The definition as it is answered.
    // Hot path: an accessor.
    pub fn members(&self) -> &Map<String, Json> {
        &self.0
    }

    /// `JSON.stringify(record)`: what is stored, and what tells one
    /// definition of a source from another.
    // Hot path (each lookup): no span.
    pub fn stored(&self) -> String {
        Json::Object(self.0.clone()).to_string()
    }

    /// What a connection is made from: a change to any of it makes the
    /// connections anew (`fingerprint()`).
    // Hot path (each lookup): no span.
    pub fn fingerprint(&self, pool_size: usize) -> String {
        let of = |name: &str| self.0.get(name).cloned().unwrap_or(Json::Null);
        json!([
            of("dialect"),
            of("host"),
            of("port"),
            of("database"),
            of("user"),
            of("passwordProvider"),
            of("passwordRef"),
            of("passwordField"),
            of("caFile"),
            of("caCertificates"),
            of("trustPublicRoots"),
            of("serverName"),
            of("timeoutMs"),
            pool_size
        ])
        .to_string()
    }

    /// `trustOf()`: the source's own CA chain, for a page.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn trust(&self, now_ms: i64) -> Json {
        let chain = self.text("caCertificates");
        let mut out = if chain.is_empty() {
            json!({ "certificates": [], "unreadable": 0 })
        } else {
            sts_pki::foreign::describe_certificate_bundle(chain, now_ms)
        };
        out["caFile"] = json!(self.text("caFile"));
        // The system's store is trusted where the source asks for it, and
        // where it names no chain of its own, which would trust nothing.
        out["publicRoots"] = json!(
            self.trusts_public_roots()
                || (chain.is_empty() && self.text("caFile").is_empty())
        );
        out
    }

    /// `problemOf()`: why a definition may not be stored beside the realm's
    /// others.
    #[tracing::instrument(level = "debug", skip_all, fields(id = self.id()))]
    pub fn problem(
        &self,
        others: &[Source],
        host_patterns: &str,
        now_ms: i64,
    ) -> Option<Problem> {
        let bad = |why: String| Some(Problem::new(codes::STS_ATTR_0005, why));
        let id = self.id();
        if !is_id(id) {
            return bad(format!(
                "A source's id is lower-case letters, digits and -, up to \
                 63; \"{id}\" is not."
            ));
        }
        let dialect = self.text("dialect");
        if !DIALECTS.contains(&dialect) {
            return bad(format!(
                "\"{dialect}\" is not a dialect this service reads: {}. SQL \
                 Server and Oracle arrive with #94's next step.",
                DIALECTS.join(", ")
            ));
        }
        let host = self.text("host");
        if host.is_empty() || host.chars().any(js::is_space) {
            return bad("Name the database's host.".into());
        }
        if !host_allowed(host_patterns, host) {
            return Some(host_problem(host));
        }
        if self.port().is_none() {
            return bad("The port is 1 to 65535.".into());
        }
        if self.text("database").is_empty() || self.text("user").is_empty() {
            return bad("Name the database and the user.".into());
        }
        if let Some(why) = self.chain_problem(now_ms) {
            return Some(Problem::new(codes::STS_ATTR_0015, why));
        }
        if !PASSWORD_PROVIDERS.contains(&self.text("passwordProvider")) {
            return bad(format!(
                "The password comes from one of: {}.",
                PASSWORD_PROVIDERS.join(", ")
            ));
        }
        let name = identifier_problem("table", self.text("table"))
            .or_else(|| identifier_problem("column", self.text("keyColumn")));
        if let Some(why) = name {
            return bad(why);
        }
        let key = self.text("keyAttribute");
        if !is_attribute(key) {
            return bad(format!("\"{key}\" is not an attribute name."));
        }
        if let Some(problem) = self.columns_problem(others) {
            return Some(problem);
        }
        let mut modes = self.modes().peekable();
        if modes.peek().is_none() || modes.any(|m| !MODES.contains(&m)) {
            return bad(format!("Refresh is any of: {}.", MODES.join(", ")));
        }
        // A number that is none compares false, and is refused with these.
        let within = |name: &str, low: f64, high: f64| {
            (low..=high).contains(&self.number(name))
        };
        if !within("scheduleS", 60.0, f64::MAX) {
            return bad("The scheduled interval is at least 60 s.".into());
        }
        if !within("timeoutMs", 100.0, 30_000.0) {
            return bad("The timeout is 100 to 30000 ms.".into());
        }
        if !ON_FAILURE.contains(&self.text("onFailure")) {
            return bad("On failure is keep or refuse.".into());
        }
        None
    }

    fn chain_problem(&self, now_ms: i64) -> Option<String> {
        let chain = self.text("caCertificates");
        if chain.is_empty() {
            return None;
        }
        if js::len_utf16(chain) > MAX_CA_TEXT {
            return Some(format!(
                "The CA chain is at most {MAX_CA_TEXT} characters of PEM."
            ));
        }
        let read = sts_pki::foreign::describe_certificate_bundle(chain, now_ms);
        let unreadable = read["unreadable"].as_u64().unwrap_or(0);
        let none = Vec::new();
        let certificates = read["certificates"].as_array().unwrap_or(&none);
        if unreadable > 0 || certificates.is_empty() {
            return Some(format!(
                "The CA chain is PEM certificates \
                 (-----BEGIN CERTIFICATE-----); {}",
                if unreadable > 0 {
                    format!("{unreadable} block(s) did not parse.")
                } else {
                    "none was found.".to_string()
                }
            ));
        }
        let text = |one: &Json, name: &str| {
            one[name].as_str().unwrap_or("").to_string()
        };
        let stale = certificates
            .iter()
            .find(|one| one["expired"] == true || one["notYetValid"] == true)?;
        Some(format!(
            "The CA certificate {} is {}; a connection could not be verified \
             against it.",
            text(stale, "subject"),
            if stale["expired"] == true {
                format!("expired ({})", text(stale, "notAfter"))
            } else {
                format!("not valid until {}", text(stale, "notBefore"))
            }
        ))
    }

    fn columns_problem(&self, others: &[Source]) -> Option<Problem> {
        let bad = |why: String| Some(Problem::new(codes::STS_ATTR_0005, why));
        let mut targets: Vec<String> = Vec::new();
        for (column, attribute) in self.columns() {
            let problem = identifier_problem("column", column).or_else(|| {
                (!is_attribute(attribute)).then(|| {
                    format!("\"{attribute}\" is not an attribute name.")
                })
            });
            if let Some(why) = problem {
                return bad(why);
            }
            if let Some(why) = refused_target(attribute) {
                return Some(Problem::new(
                    codes::STS_ATTR_0008,
                    format!("A source may not write \"{attribute}\": {why}."),
                ));
            }
            let lower = attribute.to_lowercase();
            if targets.contains(&lower) {
                return bad(format!(
                    "Two columns map onto {attribute}; one source writes an \
                     attribute from one column."
                ));
            }
            let owner = others.iter().find(|other| {
                other.id() != self.id()
                    && other.columns().any(|(_, to)| to.to_lowercase() == lower)
            });
            if let Some(owner) = owner {
                return Some(Problem::new(
                    codes::STS_ATTR_0009,
                    format!(
                        "{attribute} is written by source {}; an attribute \
                         has one source.",
                        owner.id()
                    ),
                ));
            }
            targets.push(lower);
        }
        if targets.is_empty() {
            return bad("Map at least one column onto an attribute, as \
                        column=attribute."
                .into());
        }
        None
    }
}

/// The refusal of a host the realm's patterns do not allow.
// Hot path: a constructor.
pub fn host_problem(host: &str) -> Problem {
    Problem::new(
        codes::STS_ATTR_0010,
        format!(
            "\"{host}\" is not a host attributeSources.hostPatterns allows \
             in this realm."
        ),
    )
}

/// Why no source may write an attribute, or nothing where one may.
// Hot path (each column at each lookup): no span.
pub fn refused_target(attribute: &str) -> Option<String> {
    if attribute.eq_ignore_ascii_case("mail") {
        return Some(
            "mail is the mail flow's: its verification and change notice are \
             not a source's to skip"
                .into(),
        );
    }
    sts_federation::surface::sourced_refusal(attribute)
}

/// The register's rules, as a page and the API state them (`view()`),
/// without its sources.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rules(host_patterns: &str) -> Map<String, Json> {
    let (prefixes, names) = sts_federation::surface::sourced_rule();
    let mut out = Map::new();
    out.insert("dialects".into(), json!(DIALECTS));
    out.insert("modes".into(), json!(MODES));
    out.insert("onFailure".into(), json!(ON_FAILURE));
    out.insert("passwordProviders".into(), json!(PASSWORD_PROVIDERS));
    out.insert("hostPatterns".into(), json!(host_patterns));
    out.insert(
        "refused".into(),
        json!({ "prefixes": prefixes, "names": names }),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> Json {
        json!({ "id": "hr", "host": "db.example.com", "database": "hr",
                "user": "reader", "table": "public.people",
                "keyColumn": "login", "columns": { "cc": "costCenter" } })
    }

    fn with(name: &str, value: Json) -> Json {
        let mut out = body();
        out[name] = value;
        out
    }

    fn why(body: &Json) -> Option<(ErrorCode, String)> {
        Source::from_body(body, None)
            .problem(&[], "", 0)
            .map(|p| (p.code, p.why))
    }

    #[test]
    fn a_definition_is_completed_and_kept_in_order() {
        let one = Source::from_body(&body(), None);
        assert_eq!(one.problem(&[], "", 0), None);
        assert_eq!(one.port(), Some(5432));
        assert_eq!(one.members()["refresh"], json!(["sign-in"]));
        assert_eq!(one.members()["scheduleS"], json!(3600));
        assert_eq!(one.members()["enabled"], json!(true));
        // Read back, and changed by an update that names one member.
        let read = Source::read("hr", &one.stored());
        let read = read.unwrap_or_else(|| Source(Map::new()));
        assert_eq!(read.text("host"), "db.example.com");
        let next = Source::from_body(
            &json!({ "id": "hr", "onFailure": "refuse",
                     "columns": "cc=costCenter\n grade = employeeType" }),
            Some(&read),
        );
        assert!(next.refuses());
        assert_eq!(next.text("table"), "public.people");
        let columns: Vec<_> = next.columns().collect();
        assert_eq!(columns, [("cc", "costCenter"), ("grade", "employeeType")]);
    }

    #[test]
    fn what_is_refused_and_by_which_name() {
        let coded = |name: &str, value: Json| {
            why(&with(name, value)).map(|(code, _)| code)
        };
        let general = Some(codes::STS_ATTR_0005);
        assert_eq!(coded("id", json!("HR")), general);
        assert_eq!(coded("dialect", json!("oracle")), general);
        assert_eq!(coded("host", json!("a b")), general);
        assert_eq!(coded("port", json!(65536)), general);
        assert_eq!(coded("port", json!(12.5)), general);
        assert_eq!(coded("table", json!("p; drop")), general);
        assert_eq!(coded("table", json!("a.b.c")), general);
        assert_eq!(coded("keyColumn", json!("a.b")), general);
        assert_eq!(coded("columns", json!({})), general);
        assert_eq!(coded("refresh", json!("sign-in,often")), general);
        assert_eq!(coded("scheduleS", json!(59)), general);
        assert_eq!(coded("timeoutMs", json!("Infinity")), general);
        assert_eq!(coded("onFailure", json!("ignore")), general);
        assert_eq!(coded("passwordProvider", json!("aws-kms")), general);
        assert_eq!(
            coded("caCertificates", json!("nothing")),
            Some(codes::STS_ATTR_0015)
        );
        for target in ["mail", "stsRole", "memberOf", "userPassword"] {
            assert_eq!(
                coded("columns", json!({ "a": target })),
                Some(codes::STS_ATTR_0008),
                "{target}"
            );
        }
        assert_eq!(coded("dialect", json!("mysql")), None);
        assert_eq!(coded("timeoutMs", json!("250")), None);
    }

    /// A chain nothing could be verified against is refused where it is
    /// given, on either side of its days.
    #[test]
    fn a_chain_out_of_its_days_is_refused() {
        let (key, public) = sts_crypto::pkcs7::generate_rsa(2048).unwrap();
        let pem = sts_pki::x509::issue::self_signed_cert_pem(&json!({
            "publicPem": public, "privatePem": key, "subject": "CN=HR DB CA",
        }))
        .unwrap();
        let one = Source::from_body(&with("caCertificates", json!(pem)), None);
        // The first days of 2026, 2036 and 2019; it is good from 2020 to 2035.
        let on = |ms: i64| one.problem(&[], "", ms).map(|p| (p.code, p.why));
        assert_eq!(on(1_767_225_600_000), None);
        for (at, said) in [
            (2_082_758_400_000, "expired"),
            (1_546_300_800_000, "not valid until"),
        ] {
            let (code, why) = on(at).unwrap();
            assert_eq!(code, codes::STS_ATTR_0015);
            assert!(why.contains(said), "{why}");
        }
    }

    #[test]
    fn an_attribute_has_one_source() {
        let one = Source::from_body(&body(), None);
        let two = Source::from_body(&with("id", json!("hr2")), None);
        let refused = two.problem(std::slice::from_ref(&one), "", 0);
        assert_eq!(refused.map(|p| p.code), Some(codes::STS_ATTR_0009));
        assert_eq!(one.problem(std::slice::from_ref(&one), "", 0), None);
    }

    #[test]
    fn hosts_are_held_to_the_patterns() {
        assert!(host_allowed("", "anything"));
        assert!(host_allowed("*.hr.example.com, db1", "DB.hr.example.com"));
        assert!(!host_allowed("*.hr.example.com", "hr.example.com.evil"));
        assert!(!host_allowed("*.hr.example.com", "xhr.example.com"));
        assert!(host_allowed("db*.a*.com", "db1.ab.com"));
        assert!(!host_allowed("ab*ab", "ab"));
        assert!(!host_allowed("10.0.0.1", "10x0.0.1"));
    }

    #[test]
    fn a_member_of_another_kind_is_not_there() {
        let read = Source::read(
            "hr",
            r#"{"port":"x","columns":{"a":1},"extra":1,"host":"h","id":"o"}"#,
        );
        assert_eq!(
            read.map(|s| s.stored()),
            Some(r#"{"host":"h","id":"hr"}"#.to_string())
        );
        assert_eq!(Source::read("hr", "{"), None);
    }
}
