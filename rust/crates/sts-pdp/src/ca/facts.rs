// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_facts.ts`: an issuance question, and what the
//! gate already read for it, as a context.
//!
//! **THE ADDRESS OF THE REQUEST IS IN THE QUESTION**, as `requestAddress`:
//! Node takes it off the request being answered, which is ambient there.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use super::names;
use crate::issuance::Known;
use crate::js::{self, get, is_false, is_true, strings, text, truthy, Object};
use crate::ports::{Asked, Registers};

/// Who a person is, for conditional access.
pub trait People: Send + Sync {
    /// The person's `entryUUID` (`helpers.subjectForName()`), or `None`
    /// where this realm holds nobody of that name.
    fn uuid_of(&self, realm: &str, name: &str) -> Asked<Option<String>>;
    /// `roles.groupsOf()`.
    fn groups_of(&self, realm: &str, name: &str) -> Asked<Vec<String>>;
}

static NOTHING: Value = Value::Null;

fn object<'a>(of: &'a Value, name: &str) -> Option<&'a Value> {
    get(of, name).filter(|value| value.is_object() || value.is_array())
}

/// `number()`: anything that is not one is 0.
fn number(value: Option<&Value>) -> f64 {
    js::number(value).filter(|n| n.is_finite()).unwrap_or(0.0)
}

fn seconds_since(now: DateTime<Utc>, at: f64) -> Value {
    js::json_number((now.timestamp() as f64 - at).max(0.0))
}

/// Builds contexts.
pub struct Facts<'a> {
    pub people: &'a dyn People,
    pub registers: &'a dyn Registers,
    pub realm: &'a str,
    pub now: DateTime<Utc>,
}

impl Facts<'_> {
    /// `build(asked, known, now)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn build(&self, q: &Value, known: &Known) -> Asked<Value> {
        let session = object(q, "session");
        let events = session.and_then(|s| get(s, "events"));
        let events = events.and_then(Value::as_array);
        let event = get(q, "authenticationEvent")
            .filter(|event| truthy(Some(event)))
            .or_else(|| events.and_then(|all| all.last()))
            .filter(|event| event.is_object() || event.is_array());
        let subject = self.subject(q)?;
        let is_person = subject["kind"] == "user";
        let risk = known.risk.as_ref();
        let scopes = match get(q, "scopes") {
            Some(scopes @ Value::Array(_)) => scopes.clone(),
            _ => json!(js::words(&text(get(q, "scope")))),
        };
        let mut out = Object::new();
        let mut set = |name: &str, value: Value| {
            out.insert(name.to_string(), value);
        };
        set("kind", json!(text(get(q, "kind"))));
        set("now", json!(self.now.timestamp_millis()));
        set("subject", subject);
        set("application", json!(text(get(q, "application"))));
        set("scopes", scopes);
        set("grant", json!(text(get(q, "grantType"))));
        set("caStepUp", json!(is_true(get(q, "caStepUp"))));
        if is_false(get(q, "browser")) {
            set("browser", json!(false));
        }
        if is_person || risk.is_some() {
            set("risk", risk_of(risk));
        }
        set("authentication", self.authentication(q, event, session));
        set("mfa", mfa(q, event, session));
        set("network", network(q, is_person, event, session, risk));
        if let Some(federation) = federation(event, session) {
            set("federation", federation);
        }
        set("delegation", delegation(get(q, "actor")));
        set("session", self.session(q, session));
        let protocol = text(get(q, "protocol"));
        if !protocol.is_empty() {
            set("protocol", json!(protocol));
        }
        if let Some(device) = &known.device {
            set("device", device_of(device.as_ref()));
        }
        let id = session.map(|s| [get(s, "id"), get(s, "sid")]);
        let id = id.into_iter().flatten().flatten();
        let id = id.into_iter().find(|id| truthy(Some(id)));
        set("sessionId", json!(text(id)));
        Ok(Value::Object(out))
    }

    fn subject(&self, q: &Value) -> Asked<Value> {
        let given = object(q, "subject").unwrap_or(&NOTHING);
        let kind = js::text_or(get(given, "kind"), "user");
        let name = js::trim(&text(get(given, "name"))).to_string();
        let mut out = json!({ "kind": kind, "name": name, "uuid": "" });
        if name.is_empty() {
            return Ok(out);
        }
        let elsewhere = is_true(get(given, "crossRealm"));
        let mut groups = Vec::new();
        if kind == "user" {
            let uuid = self.people.uuid_of(self.realm, &name)?;
            if !elsewhere && uuid.is_some() {
                groups = self.people.groups_of(self.realm, &name)?;
            }
            out["uuid"] = json!(uuid.unwrap_or_default());
        }
        out["groups"] = json!(groups);
        let is_application = kind == "application";
        let asked = json!({
            "kind": if is_application { "application" } else { "user" },
            "name": name,
            "authenticated": !is_false(get(given, "authenticated")),
            "crossRealm": elsewhere,
            "sids": strings(get(given, "sids")),
            "application": text(get(q, "application")),
        });
        let asked = asked.as_object().cloned().unwrap_or_default();
        let roles = self.registers.roles_of(self.realm, &asked)?;
        out["roles"] = json!(roles);
        Ok(out)
    }

    fn authentication(
        &self,
        q: &Value,
        event: Option<&Value>,
        session: Option<&Value>,
    ) -> Value {
        let source = object(q, "authentication").or(event).or(session);
        let Some(source) = source else {
            return Value::Null;
        };
        let mut out = json!({ "amr": strings(get(source, "amr")),
                              "acr": text(get(source, "acr")) });
        let mut at = number(event.and_then(|event| get(event, "at")));
        if at == 0.0 {
            at = number(session.and_then(|s| get(s, "authTime")));
        }
        if is_starting(q) && session.is_none() {
            out["freshnessSeconds"] = json!(0);
        } else if at > 0.0 {
            out["freshnessSeconds"] = seconds_since(self.now, at);
        }
        out
    }

    fn session(&self, q: &Value, session: Option<&Value>) -> Value {
        let Some(session) = session else {
            return if is_starting(q) {
                json!({ "ageSeconds": 0 })
            } else {
                Value::Null
            };
        };
        let events = get(session, "events").and_then(Value::as_array);
        let first = events.and_then(|all| all.first());
        let mut at = number(first.and_then(|event| get(event, "at")));
        if at == 0.0 {
            at = number(get(session, "authTime"));
        }
        if at > 0.0 {
            json!({ "ageSeconds": seconds_since(self.now, at) })
        } else {
            Value::Null
        }
    }
}

fn is_starting(q: &Value) -> bool {
    get(q, "kind").is_some_and(|kind| kind == "start-session")
}

fn risk_of(facts: Option<&Value>) -> Value {
    let level = text(facts.and_then(|facts| get(facts, "level")));
    let Some(facts) = facts.filter(|_| !level.is_empty()) else {
        return Value::Null;
    };
    let mut out = json!({ "level": level.to_lowercase(),
                          "signals": strings(get(facts, "signals")) });
    if let Some(score @ Value::Number(_)) = get(facts, "score") {
        out["score"] = score.clone();
    }
    out
}

/// The authority of a sign-in, where it was a federated one.
fn partner(event: Option<&Value>) -> Option<&Value> {
    let authority = get(event?, "authority")?;
    let kind = get(authority, "kind")?;
    (kind == "federation").then_some(authority)
}

fn mfa(q: &Value, event: Option<&Value>, session: Option<&Value>) -> Value {
    let said = truthy(get(q, "authentication"));
    if !said && event.is_none() && session.is_none() {
        return Value::Null;
    }
    let upstream = partner(event).is_some();
    json!({ "origin": if upstream { "upstream" } else { "local" } })
}

/// `network()`: the browser's own address where there is one, and otherwise
/// the one the person signed in from. An application's is the request's.
fn network(
    q: &Value,
    is_person: bool,
    event: Option<&Value>,
    session: Option<&Value>,
    risk: Option<&Value>,
) -> Value {
    let request = text(get(q, "requestAddress"));
    let request = if request == "unknown" {
        String::new()
    } else {
        request
    };
    let context = event.and_then(|event| get(event, "context"));
    let held = |name: &str| text(context.and_then(|c| get(c, name)));
    let of_risk = text(risk.and_then(|risk| get(risk, "country")));
    let of_session = session.and_then(|session| get(session, "risk"));
    let of_session = text(of_session.and_then(|r| get(r, "country")));
    let or = |a: String, b: String| if a.is_empty() { b } else { a };
    let kind = text(get(q, "kind"));
    let (address, country) = if names::BROWSER_KINDS.contains(&kind.as_str()) {
        (or(request, held("address")), or(of_risk, of_session))
    } else if event.is_some() || session.is_some() {
        (held("address"), or(of_session, held("country")))
    } else if !is_person {
        (request, of_risk)
    } else {
        Default::default()
    };
    let address = address.strip_prefix("::ffff:").unwrap_or(&address);
    json!({ "address": address, "country": country })
}

/// `federation()`; `None` where the sign-in does not say.
fn federation(event: Option<&Value>, session: Option<&Value>) -> Option<Value> {
    if let Some(authority) = partner(event) {
        let idp = text(get(authority, "id"));
        return Some(json!({ "federated": true, "idp": idp }));
    }
    let named = event.is_some_and(|event| truthy(get(event, "authority")));
    let nobody = event.is_none() && session.is_none();
    (named || nobody).then(|| json!({ "federated": false }))
}

fn delegation(actor: Option<&Value>) -> Value {
    let name = match actor {
        None | Some(Value::Null) => None,
        Some(Value::String(name)) if name.is_empty() => None,
        Some(row) if row.is_object() || row.is_array() => {
            Some(js::text_or(get(row, "sub"), &text(get(row, "name"))))
        }
        some => Some(js::string(some)),
    };
    match name {
        None => json!({ "delegated": false }),
        Some(name) => json!({ "delegated": true, "actor": name }),
    }
}

fn device_of(fact: Option<&Value>) -> Value {
    let Some(fact) = fact.filter(|fact| truthy(Some(fact))) else {
        return Value::Null;
    };
    let mut out = json!({ "registered": true,
                          "platform": text(get(fact, "platform")) });
    match text(get(fact, "compliance")).as_str() {
        "compliant" => out["compliant"] = json!(true),
        "non-compliant" => out["compliant"] = json!(false),
        _ => {}
    }
    out
}
