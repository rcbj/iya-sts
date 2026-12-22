// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_context.ts`: a context as a request.
//!
//! Every condition a document may name has a SLOT, whether or not anybody
//! asked: its values, and whether they are there (`present`, `empty`), are
//! not known (`missing`) or do not apply (`na`). The request carries the
//! state beside the value, so a policy can tell "no" from "nobody knows".
//!
//! In a context, a member that is absent is Node's `undefined` and is not
//! the same as one that is null: no `risk` for an application does not
//! apply, and a null one is not known.
//!
//! Everything here runs inside a decision: a hot path, so nothing but the
//! door carries a span (the logging rule's exemption).

use chrono::{DateTime, Utc};
use serde_json::Value;
use sts_xacml::model::{category, types};
use sts_xacml::request::{
    Request, RequestAttribute, RequestCategory, RequestValue,
};

use super::compile::placement;
use super::document::attribute_text;
use super::network::{self, Named};
use super::time::{self, Clock};
use super::{names, store};
use crate::issuance::protocol_of;
use crate::js::{self, get, is_false, is_true, text, truthy};

/// Whether a fact is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Present,
    /// Known, and there are none.
    Empty,
    Missing,
    /// It does not apply to this request.
    NotApplicable,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            State::Present => "present",
            State::Empty => "empty",
            State::Missing => "missing",
            State::NotApplicable => "na",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub state: State,
    pub values: Vec<String>,
}

/// The facts, and the request made of them.
#[derive(Debug, Clone, PartialEq)]
pub struct Context {
    pub now: DateTime<Utc>,
    pub request: Request,
    slots: Slots,
}

impl Context {
    /// `availability()`, for a condition that is not a time window.
    pub fn state_of(&self, kind: &str) -> State {
        self.slots
            .get(kind)
            .map_or(State::Missing, |slot| slot.state)
    }

    /// The session's age, where it is known.
    pub fn session_age(&self) -> Option<f64> {
        let slot = self.slots.get("session.age")?;
        let first = slot.values.first()?;
        js::number_of_text(first).filter(|n| n.is_finite())
    }
}

/// The slots in the order they were filled, which is the request's.
#[derive(Debug, Clone, PartialEq, Default)]
struct Slots(Vec<(&'static str, Slot)>);

impl Slots {
    fn get(&self, kind: &str) -> Option<&Slot> {
        self.0
            .iter()
            .find(|(name, _)| *name == kind)
            .map(|(_, s)| s)
    }

    fn put(&mut self, kind: &'static str, state: State, values: Vec<String>) {
        self.0.push((kind, Slot { state, values }));
    }

    fn missing(&mut self, kinds: &[&'static str], state: State) {
        for kind in kinds {
            self.put(kind, state, Vec::new());
        }
    }

    /// `putBag()`: `None` is not known, and an empty list is.
    fn bag(&mut self, kind: &'static str, values: Option<Vec<String>>) {
        match values {
            None => self.put(kind, State::Missing, Vec::new()),
            Some(values) if values.is_empty() => {
                self.put(kind, State::Empty, values);
            }
            Some(values) => self.put(kind, State::Present, values),
        }
    }

    /// `putText()`: nothing is not known.
    fn text(&mut self, kind: &'static str, value: String) {
        if value.is_empty() {
            self.put(kind, State::Missing, Vec::new());
        } else {
            self.put(kind, State::Present, vec![value]);
        }
    }

    fn flag(&mut self, kind: &'static str, value: Option<bool>) {
        self.text(kind, value.map(|on| on.to_string()).unwrap_or_default());
    }
}

static NOTHING: Value = Value::Null;

fn trimmed(value: Option<&Value>) -> String {
    js::trim(&js::defined(value)).to_string()
}

/// `String(value || '').trim()`.
fn filled(value: Option<&Value>) -> String {
    js::trim(&text(value)).to_string()
}

/// A member that is an object, or nothing.
fn object<'a>(of: &'a Value, name: &str) -> Option<&'a Value> {
    get(of, name).filter(|value| value.is_object() || value.is_array())
}

fn push(into: &mut Vec<String>, one: String) {
    if !one.is_empty() && !into.contains(&one) {
        into.push(one);
    }
}

/// `list()`: a list, or words; anything else is not known.
fn list(value: Option<&Value>) -> Option<Vec<String>> {
    let mut out = Vec::new();
    match value? {
        Value::Array(all) => {
            for one in all {
                push(&mut out, trimmed(Some(one)));
            }
        }
        Value::String(words) => {
            for word in js::words(words) {
                push(&mut out, word);
            }
        }
        _ => return None,
    }
    Some(out)
}

fn attributes(value: Option<&Value>) -> Option<Vec<String>> {
    let all = value?.as_array()?;
    let mut out = Vec::new();
    for one in all {
        let text = attribute_text(one);
        if text.find('=').is_some_and(|at| at > 0) {
            push(&mut out, text);
        }
    }
    Some(out)
}

fn application(slots: &mut Slots, value: Option<&Value>) {
    let (id, classification, sensitivity) = match value {
        Some(Value::String(id)) => {
            (js::trim(id).to_string(), String::new(), String::new())
        }
        Some(row @ Value::Object(_)) => {
            let of = |name: &str| filled(get(row, name));
            let named = ["id", "clientId", "client_id"];
            let id = named.into_iter().find(|name| truthy(get(row, name)));
            (
                id.map(of).unwrap_or_default(),
                of("classification"),
                of("sensitivity"),
            )
        }
        _ => Default::default(),
    };
    // No application is a known answer: the request names none.
    slots.put("application.id", State::Present, vec![id]);
    slots.text("application.classification", classification);
    slots.text("application.sensitivity", sensitivity);
}

fn risk(slots: &mut Slots, raw: Option<&Value>, kind: &str) {
    let kinds = [
        "risk.score",
        "risk.level",
        "risk.user",
        "risk.indicator",
        "risk.indicator.critical",
    ];
    if raw.is_none() && !kind.is_empty() && kind != "user" {
        return slots.missing(&kinds, State::NotApplicable);
    }
    let Some(body) = raw.filter(|r| r.is_object() || r.is_array()) else {
        return slots.missing(&kinds, State::Missing);
    };
    let score = js::finite(get(body, "score"));
    let score = score.map(|n| js::string(Some(&js::json_number(n))));
    slots.text("risk.score", score.unwrap_or_default());
    slots.text("risk.level", trimmed(get(body, "level")));
    slots.text("risk.user", trimmed(get(body, "user")));
    let mut indicators = Vec::new();
    let mut critical = Vec::new();
    let all = |name: &str| {
        let listed = get(body, name).and_then(Value::as_array);
        listed.map(Vec::as_slice).unwrap_or_default()
    };
    for one in all("indicators") {
        if one.is_string() {
            push(&mut indicators, trimmed(Some(one)));
        } else if one.is_object() {
            let id = trimmed(get(one, "id"));
            push(&mut indicators, id.clone());
            let severity = text(get(one, "severity")).to_lowercase();
            if severity == "critical" {
                push(&mut critical, id);
            }
        }
    }
    for one in all("signals") {
        push(&mut indicators, trimmed(Some(one)));
    }
    for one in all("critical") {
        push(&mut indicators, trimmed(Some(one)));
        push(&mut critical, trimmed(Some(one)));
    }
    slots.bag("risk.indicator", Some(indicators));
    slots.bag("risk.indicator.critical", Some(critical));
}

fn authentication(slots: &mut Slots, asked: &Value) {
    let authn = object(asked, "authentication");
    let mfa = object(asked, "mfa");
    let of = |name: &str| authn.and_then(|authn| get(authn, name));
    slots.bag("amr", list(of("amr")));
    let acr = match authn {
        Some(_) => of("acr"),
        None => get(asked, "acr"),
    };
    slots.text("acr", filled(acr));
    let fresh = js::finite(get(asked, "freshness"));
    let fresh = fresh.or_else(|| js::finite(of("freshnessSeconds")));
    let fresh = fresh.filter(|n| *n >= 0.0).map(f64::floor);
    let fresh = fresh.map(|n| js::string(Some(&js::json_number(n))));
    slots.text("freshness", fresh.unwrap_or_default());
    let amr = of("amr").and_then(Value::as_array);
    let by_amr = amr.map(|amr| {
        amr.iter().any(|one| {
            let one = text(Some(one)).to_lowercase();
            matches!(one.as_str(), "mfa" | "otp" | "hwk" | "otp-app")
        })
    });
    let told = mfa.and_then(|mfa| get(mfa, "performed"));
    let performed = told.and_then(Value::as_bool).or(by_amr);
    let Some(performed) = performed else {
        return slots.missing(&["mfa.performed", "mfa.origin"], State::Missing);
    };
    slots.flag("mfa.performed", Some(performed));
    if !performed {
        return slots.missing(&["mfa.origin"], State::NotApplicable);
    }
    let origin = filled(mfa.and_then(|mfa| get(mfa, "origin")));
    let origin = origin.to_lowercase();
    let known = origin == "local" || origin == "upstream";
    slots.text("mfa.origin", if known { origin } else { String::new() });
}

/// The conditions of every document.
fn conditions(docs: &[Value]) -> impl Iterator<Item = &Value> {
    let lists = docs.iter().map(|doc| get(doc, "conditions"));
    lists
        .filter_map(|list| list.and_then(Value::as_array))
        .flatten()
}

fn is_kind(condition: &Value, kind: &str) -> bool {
    get(condition, "type").is_some_and(|said| said == kind)
}

fn network_facts(slots: &mut Slots, asked: &Value, docs: &[Value]) {
    let block = object(asked, "network").unwrap_or(&NOTHING);
    let risk = object(asked, "risk").unwrap_or(&NOTHING);
    let first = |of: [Option<&Value>; 4]| {
        let found = of.into_iter().flatten().find(|v| truthy(Some(v)));
        filled(found)
    };
    let address = first([
        get(block, "address"),
        get(block, "ip"),
        get(asked, "ip"),
        get(risk, "ip"),
    ]);
    let country = first([
        get(block, "country"),
        get(asked, "country"),
        get(risk, "country"),
        None,
    ]);
    slots.text("network.country", country);
    let mut networks: Vec<Named> = Vec::new();
    for one in conditions(docs).filter(|one| is_kind(one, "network.cidr")) {
        let values = get(one, "values").and_then(Value::as_array);
        for value in values.into_iter().flatten() {
            if let Some(named) = network::named(Some(value)) {
                if !networks.contains(&named) {
                    networks.push(named);
                }
            }
        }
    }
    let matched = network::matched_names(&address, &networks);
    slots.bag("network.cidr", matched);
}

fn device(slots: &mut Slots, body: Option<&Value>) {
    let (registered, compliant) = ("device.registered", "device.compliant");
    let platform = "device.platform";
    match body {
        None => {
            slots.missing(&[registered, compliant, platform], State::Missing);
        }
        Some(Value::Null) => {
            slots.flag(registered, Some(false));
            slots.flag(compliant, Some(false));
            slots.missing(&[platform], State::NotApplicable);
        }
        Some(body) => {
            let flag = |name: &str| get(body, name).and_then(Value::as_bool);
            slots.flag(registered, flag("registered"));
            slots.flag(compliant, flag("compliant"));
            slots.text(platform, filled(get(body, "platform")));
        }
    }
}

/// `federation()` and `delegation()`: a yes or a no, and by whom.
fn by_whom(
    slots: &mut Slots,
    body: Option<&Value>,
    members: [&str; 2],
    kinds: [&'static str; 2],
) {
    let on = body
        .and_then(|b| get(b, members[0]))
        .and_then(Value::as_bool);
    slots.flag(kinds[0], on);
    match on {
        Some(true) => {
            let who = body.and_then(|b| get(b, members[1]));
            slots.text(kinds[1], filled(who));
        }
        Some(false) => slots.missing(&kinds[1..], State::NotApplicable),
        None => slots.missing(&kinds[1..], State::Missing),
    }
}

fn session(slots: &mut Slots, body: Option<&Value>, now: DateTime<Utc>) {
    let of = |name: &str| body.and_then(|body| get(body, name));
    let started = || {
        let at = of("started").filter(|at| truthy(Some(at)));
        let since = now - time::instant(at)?;
        Some((since.num_milliseconds() as f64 / 1000.0).floor())
    };
    let age = js::finite(of("ageSeconds"))
        .or_else(|| js::finite(of("age")))
        .or_else(started);
    let age = age.filter(|age| *age >= 0.0).map(f64::floor);
    let age = age.map(|age| js::string(Some(&js::json_number(age))));
    slots.text("session.age", age.unwrap_or_default());
}

/// `signals()`: those kept and those the context brings; `None` of the
/// kept is a store that could not be read.
fn signals(
    slots: &mut Slots,
    asked: &Value,
    stored: Option<&store::Signals>,
) -> &'static str {
    let Some(stored) = stored else {
        slots.missing(&["signal.type"], State::Missing);
        return "unavailable";
    };
    let mut all = Vec::new();
    for one in &stored.types {
        push(&mut all, js::trim(one).to_string());
    }
    let brought = object(asked, "signal").and_then(|s| get(s, "type"));
    match brought {
        Some(Value::Array(brought)) => {
            for one in brought {
                push(&mut all, trimmed(Some(one)));
            }
        }
        Some(one @ Value::String(_)) => push(&mut all, trimmed(Some(one))),
        _ => {}
    }
    let state = if all.is_empty() { "empty" } else { "present" };
    slots.bag("signal.type", Some(all));
    state
}

/// The clock of each zone a document's window is in.
fn clocks(now: DateTime<Utc>, docs: &[Value]) -> Vec<(String, Option<Clock>)> {
    let mut out: Vec<(String, Option<Clock>)> = Vec::new();
    for one in conditions(docs).filter(|one| is_kind(one, "time.window")) {
        let window = get(one, "window");
        let zone = text(window.and_then(|window| get(window, "zone")));
        let key = time::zone_key(&zone);
        if !zone.is_empty() && !out.iter().any(|(held, _)| *held == key) {
            out.push((key, time::clock(now, &zone)));
        }
    }
    out
}

/// The request, a category at a time in the order they are first used.
struct Building(Vec<RequestCategory>);

impl Building {
    fn add(
        &mut self,
        category: &str,
        id: String,
        data_type: &str,
        values: Vec<String>,
    ) {
        let values = values.into_iter().map(|lexical| RequestValue {
            type_uri: data_type.to_string(),
            lexical,
        });
        let attribute = RequestAttribute {
            attribute_id: id,
            issuer: None,
            include_in_result: false,
            values: values.collect(),
        };
        let held = self.0.iter_mut().find(|c| c.category == category);
        match held {
            Some(held) => held.attributes.push(attribute),
            None => self.0.push(RequestCategory {
                category: category.to_string(),
                attributes: vec![attribute],
                ..Default::default()
            }),
        }
    }

    fn environment(&mut self, id: String, data_type: &str, value: String) {
        self.add(category::ENVIRONMENT, id, data_type, vec![value]);
    }
}

/// `canStepUp()`: the caller's door can ask for more, and there is somebody
/// at it.
fn can_step_up(asked: &Value, issuance: &str) -> bool {
    let supposed =
        is_true(get(asked, "hypothetical")) && is_true(get(asked, "canStepUp"));
    (is_true(get(asked, "caStepUp")) || supposed)
        && !is_false(get(asked, "browser"))
        && names::BROWSER_KINDS.contains(&issuance)
}

/// `prepare()`. `now` is the decision's instant, except where the context
/// names one, which a simulation may.
#[tracing::instrument(level = "debug", skip_all)]
pub fn prepare(
    asked: &Value,
    now: DateTime<Utc>,
    docs: &[Value],
    stored: Option<&store::Signals>,
) -> Context {
    let now = time::instant(get(asked, "now")).unwrap_or(now);
    let subject = object(asked, "subject").unwrap_or(&NOTHING);
    let of = |name: &str| get(asked, name);
    let name = [get(subject, "name"), of("username")];
    let name = filled(name.into_iter().flatten().find(|n| truthy(Some(n))));
    let kind = filled(get(subject, "kind"));
    let issuance = filled(of("kind"));

    let mut slots = Slots::default();
    slots.text("identity.subject", name);
    slots.text("identity.kind", kind.clone());
    slots.bag("identity.group", list(get(subject, "groups")));
    slots.bag("identity.role", list(get(subject, "roles")));
    let held = attributes(get(subject, "attributes"));
    slots.bag("identity.attribute", held);
    application(&mut slots, of("application"));
    let resource = match of("resource") {
        Some(Value::String(id)) => js::trim(id).to_string(),
        Some(row) => filled(get(row, "id")),
        None => String::new(),
    };
    slots.text("resource.id", resource);
    slots.bag("audience", list(of("audience")));
    slots.bag("scope", list(of("scopes").or_else(|| of("scope"))));
    let or = |said: String, other: String| {
        if said.is_empty() {
            other
        } else {
            said
        }
    };
    let protocol = trimmed(of("protocol"));
    let implied = protocol_of(&issuance).to_string();
    slots.text("protocol", or(protocol, implied));
    slots.text("flow", or(trimmed(of("flow")), trimmed(of("grant"))));
    let operation = trimmed(of("operation"));
    slots.text("operation", or(operation, issuance.clone()));
    let interactive = of("interactive").and_then(Value::as_bool);
    let interactive = interactive.unwrap_or_else(|| {
        !is_false(of("browser"))
            && names::BROWSER_KINDS.contains(&issuance.as_str())
    });
    slots.flag("interactive", Some(interactive));
    risk(&mut slots, of("risk"), &kind);
    authentication(&mut slots, asked);
    network_facts(&mut slots, asked, docs);
    device(&mut slots, of("device"));
    by_whom(
        &mut slots,
        of("federation"),
        ["federated", "idp"],
        ["federation.federated", "federation.idp"],
    );
    by_whom(
        &mut slots,
        of("delegation"),
        ["delegated", "actor"],
        ["delegation.delegated", "delegation.actor"],
    );
    session(&mut slots, of("session"), now);
    let signal_store = signals(&mut slots, asked, stored);

    let mut request = Building(Vec::new());
    for (kind, slot) in &slots.0 {
        let id = format!("{}{kind}", names::ATTR_AVAILABILITY);
        let state = slot.state.as_str().to_string();
        request.environment(id, types::STRING, state);
        if !matches!(slot.state, State::Present | State::Empty) {
            continue;
        }
        if let Some(at) = placement(kind) {
            let values = slot.values.clone();
            request.add(at.category, at.id.to_string(), at.data_type, values);
        }
    }
    let clocks = clocks(now, docs);
    for (zone, clock) in &clocks {
        let id = format!("{}{zone}", names::ATTR_TIME_AVAILABLE);
        let state = if clock.is_some() {
            State::Present
        } else {
            State::Missing
        };
        request.environment(id, types::STRING, state.as_str().to_string());
    }
    for (zone, clock) in &clocks {
        let Some(clock) = clock else { continue };
        let id = |prefix: &str| format!("{prefix}{zone}");
        let (minutes, dow) = (clock.minutes.to_string(), clock.dow.to_string());
        let integer = types::INTEGER;
        request.environment(id(names::ATTR_TIME_MINUTES), integer, minutes);
        request.environment(id(names::ATTR_TIME_DOW), integer, dow);
        let date = clock.date.clone();
        request.environment(id(names::ATTR_TIME_DATE), types::STRING, date);
    }
    let can = can_step_up(asked, &issuance).to_string();
    let id = names::ATTR_CAN_STEP_UP.to_string();
    request.environment(id, types::BOOLEAN, can);
    let id = names::ATTR_SIGNAL_STORE.to_string();
    request.environment(id, types::STRING, signal_store.to_string());
    Context {
        now,
        request: Request {
            return_policy_id_list: false,
            combined_decision: false,
            categories: request.0,
        },
        slots,
    }
}
