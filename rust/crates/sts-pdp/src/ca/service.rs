// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_service.ts`: conditional access as the issuance
//! gate, the administration and the sweep call it.
//!
//! **WHAT CANNOT BE EVALUATED IS REFUSED** where the mode does not fail
//! open, which is product mode: documents that cannot be read, a person who
//! cannot be looked up, a decision that cannot be written down.
//!
//! **A CAP IS HELD TO THE DOCUMENTS THAT SET IT**, by their revisions, and
//! the revisions are those of the very documents the decision was made
//! from.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sts_cache::CacheRegistry;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

use super::context::{self, Context, State};
use super::evaluate::{Evaluator, Finding, Restrictions, Row, Truth};
use super::facts::{Facts, People};
use super::store::{CaStore, Rows, Signals, Swept};
use super::{document, names};
use crate::answer::Answer;
use crate::issuance::{kind, Condition, ConditionalAccess, Known};
use crate::js::{self, get, is_false, is_true, text, Object};
use crate::ports::{Asked, Environment, Fault, Registers};
use crate::say::{Sentence, Why};

/// What the administration may ask for.
pub const ACTIONS: [&str; 7] = [
    "save", "remove", "import", "export", "simulate", "history", "clear",
];

/// The refusals that say conditional access could not tell, which end
/// nobody's session.
const NOT_ON_FACTS: [ErrorCode; 5] = [
    codes::STS_CA_0002,
    codes::STS_CA_0007,
    codes::STS_CA_0011,
    codes::STS_CA_0014,
    codes::STS_CA_0015,
];

/// What conditional access asks of the rest of the service.
pub trait Surroundings: People {
    /// `risk_engine.factsForIssuance()` for a person nobody is signing in.
    fn standing_risk(&self, realm: &str, name: &str) -> Asked<Option<Value>>;
    /// `account_state.endEverything()`, by `conditional access`: whether
    /// there was anything to end.
    fn end_everything(&self, realm: &str, name: &str) -> Asked<bool>;
    /// `sendHome()`: hands a signal about somebody this cell does not hold
    /// to the cell that does, where there are several. It is not waited
    /// for, and one that fails is logged under STS-CA-0019.
    fn send_home(&self, realm: &str, name: &str, kind: &str);
    /// Whether this process has the realm.
    fn is_realm(&self, realm: &str) -> bool;
    fn audit(&self, realm: &str, row: Object);
    fn now(&self) -> DateTime<Utc>;
}

/// What an administrator's act came to.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Done(Value),
    Refused {
        code: ErrorCode,
        errors: Vec<String>,
    },
}

fn refused(code: ErrorCode, errors: Vec<String>) -> Outcome {
    Outcome::Refused { code, errors }
}

fn one(sentence: &str) -> Vec<String> {
    vec![sentence.to_string()]
}

/// A decision and the facts it was made from.
struct Assessed {
    finding: Finding,
    context: Context,
}

/// The refusal a person is shown, which says nothing about why.
fn sentence() -> Why {
    Why::Said(Sentence::say("refusals.authn.failed"))
}

fn object<'a>(of: &'a Value, name: &str) -> Option<&'a Value> {
    get(of, name).filter(|value| value.is_object() || value.is_array())
}

/// `subject()`: the name in a question or a context.
fn subject_name(asked: &Value) -> String {
    let named = object(asked, "subject").and_then(|s| get(s, "name"));
    let named = js::text_or(named, &text(get(asked, "username")));
    js::trim(&named).to_string()
}

fn kind_of(context: &Value) -> String {
    let subject = object(context, "subject");
    js::text_or(subject.and_then(|s| get(s, "kind")), "user")
}

fn uuid_in(context: &Value) -> String {
    text(object(context, "subject").and_then(|s| get(s, "uuid")))
}

/// `restrictionKeyOf()`: whose cap, and for which application or session.
fn restriction_key(context: &Value) -> Option<String> {
    let uuid = uuid_in(context);
    let application = match get(context, "application") {
        Some(Value::String(id)) => id.clone(),
        other => text(other.and_then(|row| get(row, "id"))),
    };
    let sid = text(get(context, "sessionId"));
    let scope = if !application.is_empty() {
        format!("app:{application}")
    } else if !sid.is_empty() {
        format!("sid:{sid}")
    } else {
        return None;
    };
    (!uuid.is_empty()).then(|| format!("{uuid}|{}|{scope}", kind_of(context)))
}

fn is_too_old(age: Option<f64>, cap: Option<f64>) -> bool {
    matches!((age, cap), (Some(age), Some(cap)) if cap > 0.0 && age > cap)
}

/// `restrictionValid()`: every document that set the cap is as it was and
/// still enforced.
fn restriction_valid(row: &Value, docs: &[Value]) -> bool {
    let set = get(row, "policies").and_then(Value::as_array);
    set.is_some_and(|set| {
        !set.is_empty()
            && set.iter().all(|one| {
                let id = js::string(get(one, "id"));
                let doc = docs.iter().find(|doc| text(get(doc, "id")) == id);
                doc.is_some_and(|doc| {
                    let mode = text(get(doc, "mode"));
                    get(doc, "revision") == get(one, "revision")
                        && !is_false(get(doc, "enabled"))
                        && !super::evaluate::only_reports(&mode)
                })
            })
    })
}

/// A finding as the gate has it.
fn condition(finding: &Finding) -> Condition {
    let denied = finding.enforced && !finding.allowed;
    let explanation = finding.explanation.clone();
    let mut detail = Object::new();
    let mut set = |name: &str, value: Value| {
        detail.insert(name.to_string(), value);
    };
    let rows: Vec<Value> = finding.matched_rows().map(Row::to_json).collect();
    let restrictions = finding.restrictions.as_ref();
    set("reportOnly", json!(finding.report_only));
    set("auditOnly", json!(finding.audit_only));
    set("action", json!(finding.action));
    set("factor", json!(finding.factor));
    set("acr", json!(finding.acr));
    set("code", Value::Null);
    set("policies", Value::Array(rows));
    set(
        "restrictions",
        json!(restrictions.map(Restrictions::to_json)),
    );
    set("explanation", json!(explanation));
    Condition {
        applied: true,
        allowed: finding.allowed,
        enforced: finding.enforced,
        why: Some(if denied {
            sentence()
        } else {
            Why::Text(explanation)
        }),
        code: finding.code,
        detail,
    }
}

/// `capLifetime()`: a lifetime in seconds, within the cap.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn cap_lifetime(base: f64, restrictions: Option<&Restrictions>) -> f64 {
    let cap = restrictions.and_then(|held| held.max_lifetime_seconds);
    match cap.filter(|cap| *cap > 0.0 && cap.is_finite()) {
        Some(cap) if base.is_finite() => base.min(cap),
        _ => base,
    }
}

/// `constrainScopes()`: the scopes the restrictions leave.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn constrain_scopes(
    scopes: &[String],
    restrictions: Option<&Restrictions>,
) -> Vec<String> {
    let allowed = restrictions.and_then(|held| held.scopes.as_ref());
    let kept = scopes
        .iter()
        .filter(|scope| allowed.is_none_or(|allowed| allowed.contains(scope)));
    kept.cloned().collect()
}

/// `tighter()`: both of two decisions' restrictions.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn tighter(
    a: Option<&Restrictions>,
    b: Option<&Restrictions>,
) -> Option<Restrictions> {
    let (Some(a), Some(b)) = (a, b) else {
        return a.or(b).cloned();
    };
    let least = |x: Option<f64>, y: Option<f64>| {
        let both = x.into_iter().chain(y);
        both.filter(|n| *n > 0.0).reduce(f64::min)
    };
    let scopes = match (&a.scopes, &b.scopes) {
        (Some(x), Some(y)) => {
            Some(x.iter().filter(|one| y.contains(one)).cloned().collect())
        }
        (x, y) => x.clone().or_else(|| y.clone()),
    };
    Some(Restrictions {
        max_lifetime_seconds: least(
            a.max_lifetime_seconds,
            b.max_lifetime_seconds,
        ),
        max_age_seconds: least(a.max_age_seconds, b.max_age_seconds),
        scopes,
    })
}

/// Conditional access.
pub struct CaService {
    environment: Arc<dyn Environment>,
    registers: Arc<dyn Registers>,
    around: Arc<dyn Surroundings>,
    store: CaStore,
    evaluator: Evaluator,
    /// Held over a check and the write it is for: two saves at once may not
    /// both be the last one the limit allows.
    writing: Mutex<()>,
}

impl CaService {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        environment: Arc<dyn Environment>,
        registers: Arc<dyn Registers>,
        around: Arc<dyn Surroundings>,
        rows: Arc<dyn Rows>,
        caches: Option<&CacheRegistry>,
    ) -> CaService {
        CaService {
            environment,
            registers,
            around,
            store: CaStore::new(rows),
            evaluator: Evaluator::new(caches),
            writing: Mutex::new(()),
        }
    }

    fn is_enabled(&self, realm: &str) -> bool {
        let on = self.environment.value(realm, "conditionalAccess.enabled");
        is_true(Some(&on))
    }

    fn setting(&self, realm: &str, key: &str) -> f64 {
        let value = self.environment.value(realm, key);
        js::number(Some(&value))
            .filter(|n| n.is_finite())
            .unwrap_or(0.0)
    }

    fn max_policies(&self, realm: &str) -> f64 {
        self.setting(realm, "conditionalAccess.maxPolicies")
            .max(0.0)
    }

    fn limit(&self, realm: &str) -> Outcome {
        let most = js::json_number(self.max_policies(realm));
        let sentence = format!(
            "This realm may hold at most {} conditional access policies \
             (conditionalAccess.maxPolicies).",
            js::string(Some(&most))
        );
        refused(codes::STS_CA_0018, vec![sentence])
    }

    fn signal_ttl(&self, realm: &str) -> f64 {
        let key = "conditionalAccess.signalTtlMinutes";
        self.setting(realm, key).max(0.0) * 60_000.0
    }

    fn now_ms(&self) -> i64 {
        self.around.now().timestamp_millis()
    }

    fn write_lock(&self) -> MutexGuard<'_, ()> {
        // The lock guards no data, so one that was poisoned guards as well.
        self.writing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // ---- Deciding ---------------------------------------------------------

    /// `decide()`: what the realm's documents say of an issuance, or `None`
    /// where they say nothing.
    #[tracing::instrument(level = "debug", skip(self, asked, prior, known))]
    pub fn decide(
        &self,
        realm: &str,
        asked: &Value,
        prior: bool,
        known: &Known,
    ) -> Option<Condition> {
        if !self.is_enabled(realm) || is_true(get(asked, "preview")) {
            return None;
        }
        let facts = Facts {
            people: &*self.around,
            registers: &*self.registers,
            realm,
            now: self.around.now(),
        };
        let context = facts.build(asked, known);
        let said = context.and_then(|c| self.enforce(realm, &c, prior));
        said.unwrap_or_else(|fault| self.fault(realm, asked, &fault))
    }

    /// `decideContext()`: the same over a context the caller made.
    #[tracing::instrument(level = "debug", skip(self, given, prior))]
    pub fn decide_context(
        &self,
        realm: &str,
        given: &Value,
        prior: bool,
    ) -> Option<Condition> {
        if !self.is_enabled(realm) || is_true(get(given, "preview")) {
            return None;
        }
        let said = self.with_uuid(realm, given);
        let said = said.and_then(|c| self.enforce(realm, &c, prior));
        said.unwrap_or_else(|fault| self.fault(realm, given, &fault))
    }

    fn with_uuid(&self, realm: &str, given: &Value) -> Asked<Value> {
        let mut context = given.clone();
        let is_object = object(given, "subject").is_some();
        if is_object && kind_of(given) == "user" && uuid_in(given).is_empty() {
            let name = text(get(&given["subject"], "name"));
            context["subject"]["uuid"] = json!(self.uuid_of(realm, &name)?);
        }
        Ok(context)
    }

    /// `uuidOf()`: '' for nobody this realm holds.
    fn uuid_of(&self, realm: &str, name: &str) -> Asked<String> {
        if name.is_empty() {
            return Ok(String::new());
        }
        Ok(self.around.uuid_of(realm, name)?.unwrap_or_default())
    }

    /// `assess()`, over documents already read.
    fn assess(
        &self,
        realm: &str,
        asked: &Value,
        docs: &[Value],
    ) -> Asked<Assessed> {
        let is_person = kind_of(asked) == "user";
        let mut uuid = uuid_in(asked);
        let supposed = is_true(get(asked, "hypothetical"));
        if uuid.is_empty() && is_person && !supposed {
            uuid = self.uuid_of(realm, &subject_name(asked))?;
        }
        let now = self.around.now();
        let signals = if is_person && !uuid.is_empty() {
            let ttl = self.signal_ttl(realm);
            self.store
                .signals(realm, &uuid, now.timestamp_millis(), ttl)?
        } else {
            Signals::default()
        };
        let context = context::prepare(asked, now, docs, Some(&signals));
        let finding = self.evaluator.assess(&context, docs);
        Ok(Assessed { finding, context })
    }

    /// `enforce()`.
    fn enforce(
        &self,
        realm: &str,
        asked: &Value,
        prior: bool,
    ) -> Asked<Option<Condition>> {
        let docs = self.store.policies(realm)?;
        let Assessed { finding, context } = self.assess(realm, asked, &docs)?;
        let name = subject_name(asked);
        let age = context.session_age();
        let key = restriction_key(asked);
        if prior && (!finding.matched || finding.allowed) {
            let permits = finding.matched && finding.enforced;
            let cap = if permits {
                let held = finding.restrictions.as_ref();
                held.and_then(|held| held.max_age_seconds)
            } else {
                self.stored_cap(realm, key.as_deref(), &docs)?
            };
            if is_too_old(age, cap) {
                let aged = aged(finding);
                self.remember(realm, &name, &aged)?;
                return Ok(Some(condition(&aged)));
            }
            if let (true, Some(key)) = (permits, key) {
                self.store_cap(realm, &key, cap, &finding)?;
            }
        }
        if !finding.matched {
            return Ok(None);
        }
        self.remember(realm, &name, &finding)?;
        Ok(Some(condition(&finding)))
    }

    /// `storedCap()`: the cap in force, by the documents as they are.
    fn stored_cap(
        &self,
        realm: &str,
        key: Option<&str>,
        docs: &[Value],
    ) -> Asked<Option<f64>> {
        let Some(key) = key else { return Ok(None) };
        let row = self.store.restriction(realm, key)?;
        let row = row.filter(|row| restriction_valid(row, docs));
        Ok(row.and_then(|row| js::finite(get(&row, "maxAgeSeconds"))))
    }

    /// `storeCap()`: the cap this permission sets, or none.
    fn store_cap(
        &self,
        realm: &str,
        key: &str,
        cap: Option<f64>,
        finding: &Finding,
    ) -> Asked<()> {
        let now = self.now_ms();
        let Some(cap) = cap.filter(|cap| *cap > 0.0) else {
            return self.store.lift_restriction(realm, key, now).map(|_| ());
        };
        let rows = finding.matched_rows();
        let rows = rows.filter(|r| r.decision == "permit" && !r.only_reports());
        let rows: Vec<Value> = rows
            .map(|row| json!({ "id": row.id, "revision": row.revision }))
            .collect();
        let mut row = Object::new();
        row.insert("maxAgeSeconds".to_string(), js::json_number(cap));
        row.insert("policies".to_string(), Value::Array(rows));
        self.store.set_restriction(realm, key, row, now)
    }

    /// `remember()`: the decision in the history, and in the audit log
    /// where it has a code.
    fn remember(
        &self,
        realm: &str,
        name: &str,
        finding: &Finding,
    ) -> Asked<()> {
        let ids: Vec<&str> =
            finding.matched_rows().map(|row| row.id.as_str()).collect();
        let now = self.around.now();
        let row = json!({
            "at": sts_core::time::iso(now), "subject": name,
            "decision": finding.action, "action": finding.action,
            "policies": ids,
        });
        let row = row.as_object().cloned().unwrap_or_default();
        self.store.remember(realm, row, now.timestamp_millis())?;
        if let Some(code) = finding.code {
            self.audit(realm, code, name, &finding.action, &ids);
        }
        Ok(())
    }

    /// `fault()`: refused, except where the mode fails open.
    fn fault(
        &self,
        realm: &str,
        asked: &Value,
        fault: &Fault,
    ) -> Option<Condition> {
        let code = codes::STS_CA_0002;
        let open = self.environment.fails_open_on_policy_fault(realm);
        tracing::error!(
            "{}conditional access failed and the issuance was {}: {fault}",
            tag(code),
            if open {
                "left as the role decision had it"
            } else {
                "refused"
            }
        );
        self.audit(realm, code, &subject_name(asked), "deny", &[]);
        if open {
            return None;
        }
        let explanation = "Conditional access could not be evaluated.";
        Some(condition(&Finding {
            matched: true,
            allowed: false,
            enforced: true,
            report_only: false,
            audit_only: false,
            action: "deny".to_string(),
            decision: "deny",
            code: Some(code),
            factor: None,
            acr: None,
            restrictions: None,
            policies: Vec::new(),
            explanation: explanation.to_string(),
        }))
    }

    fn audit(
        &self,
        realm: &str,
        code: ErrorCode,
        subject: &str,
        action: &str,
        ids: &[&str],
    ) {
        let row = json!({
            "action": "conditional-access.decide", "category": "protocol",
            "channel": "internal", "subject": subject,
            "errorCode": code.to_string(),
            "detail": { "decision": action, "policies": ids },
        });
        let row = row.as_object().cloned().unwrap_or_default();
        self.around.audit(realm, row);
    }

    fn audit_admin(&self, realm: &str, actor: &str, action: &str, on: &str) {
        let row = json!({
            "action": format!("conditional-access.{action}"),
            "category": "admin", "actor": actor, "channel": "http",
            "target": on,
            "summary": format!("Conditional access {action}: {on}"),
            "detail": { "target": on },
        });
        let row = row.as_object().cloned().unwrap_or_default();
        self.around.audit(realm, row);
    }

    // ---- Administration ---------------------------------------------------

    fn done(&self, realm: &str, extra: Value) -> Outcome {
        let mut out = json!({ "ok": true, "enabled": self.is_enabled(realm),
                              "realm": realm });
        if let Value::Object(extra) = extra {
            for (name, value) in extra {
                out[name] = value;
            }
        }
        Outcome::Done(out)
    }

    /// `save()`.
    #[tracing::instrument(level = "debug", skip(self, doc))]
    pub fn save(
        &self,
        realm: &str,
        doc: Option<&Value>,
        actor: &str,
    ) -> Asked<Outcome> {
        let doc = match document::check(doc) {
            Ok(doc) => doc,
            Err(errors) => return Ok(refused(codes::STS_CA_0001, errors)),
        };
        let id = text(get(&doc, "id"));
        let stored = {
            let _writing = self.write_lock();
            if self.store.policy(realm, &id)?.is_none() {
                let held = self.store.policies(realm)?.len();
                if held as f64 >= self.max_policies(realm) {
                    return Ok(self.limit(realm));
                }
            }
            self.store.save(realm, &doc)?
        };
        self.lift_naming(realm, &[&id])?;
        self.audit_admin(realm, actor, "save", &id);
        Ok(self.done(realm, json!({ "policy": stored })))
    }

    /// `remove()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, realm: &str, id: &str, actor: &str) -> Asked<Outcome> {
        let id = js::trim(id);
        let was = {
            let _writing = self.write_lock();
            !id.is_empty() && self.store.remove(realm, id)?
        };
        if !was {
            let errors = one("No policy has that id.");
            return Ok(refused(codes::STS_CA_0012, errors));
        }
        self.lift_naming(realm, &[id])?;
        self.audit_admin(realm, actor, "remove", id);
        Ok(self.done(realm, json!({ "id": id })))
    }

    /// `importSet()`: all of the documents or none.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn import_set(
        &self,
        realm: &str,
        body: &Value,
        actor: &str,
    ) -> Asked<Outcome> {
        let version = get(body, "version").filter(|v| !v.is_null());
        let known = version
            .is_none_or(|v| js::number(Some(v)) == Some(names::EXPORT_VERSION));
        if !known {
            let errors = one("This service imports export version 1.");
            return Ok(refused(codes::STS_CA_0009, errors));
        }
        let Some(given) = get(body, "policies").and_then(Value::as_array)
        else {
            let errors = one("import expects a list of policies.");
            return Ok(refused(codes::STS_CA_0009, errors));
        };
        let (mut docs, mut errors) = (Vec::new(), Vec::new());
        for (index, doc) in given.iter().enumerate() {
            match document::check(Some(doc)) {
                Ok(doc) => docs.push(doc),
                Err(found) => errors.extend(
                    found.iter().map(|e| format!("policies[{index}]: {e}")),
                ),
            }
        }
        if !errors.is_empty() {
            return Ok(refused(codes::STS_CA_0009, errors));
        }
        let replace = is_true(get(body, "replace"));
        let written = {
            let _writing = self.write_lock();
            let held = if replace {
                Vec::new()
            } else {
                self.store.policies(realm)?
            };
            let ids = held.iter().chain(&docs).map(|d| text(get(d, "id")));
            let ids: std::collections::HashSet<String> = ids.collect();
            if ids.len() as f64 > self.max_policies(realm) {
                return Ok(self.limit(realm));
            }
            self.store.import(realm, &docs, replace)?
        };
        let ids: Vec<&str> = written.iter().map(String::as_str).collect();
        self.lift_naming(realm, &ids)?;
        self.audit_admin(realm, actor, "import", &docs.len().to_string());
        let policies = self.store.policies(realm)?;
        Ok(self.done(realm, json!({ "policies": policies })))
    }

    /// `exportSet()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn export_set(&self, realm: &str) -> Asked<Outcome> {
        let mut policies = self.store.policies(realm)?;
        for doc in policies.iter_mut().filter_map(Value::as_object_mut) {
            doc.remove("revision");
        }
        let version = js::json_number(names::EXPORT_VERSION);
        let out = json!({ "version": version, "policies": policies });
        Ok(self.done(realm, out))
    }

    /// `simulate()`: what would be decided of a context somebody made up.
    /// Nothing is kept of it.
    #[tracing::instrument(level = "debug", skip(self, given))]
    pub fn simulate(
        &self,
        realm: &str,
        given: Option<&Value>,
        actor: &str,
    ) -> Outcome {
        let mut errors = given.map(document::scan).unwrap_or_default();
        let given = given.filter(|given| given.is_object());
        if given.is_none() {
            errors.push("A simulation context is an object.".to_string());
        }
        let Some(given) = given.filter(|_| errors.is_empty()) else {
            return refused(codes::STS_CA_0008, errors);
        };
        let mut asked = given.clone();
        asked["hypothetical"] = json!(true);
        let docs = self.store.policies(realm);
        let assessed = docs.and_then(|docs| self.assess(realm, &asked, &docs));
        let finding = match assessed {
            Ok(assessed) => assessed.finding,
            Err(fault) => {
                let code = codes::STS_CA_0002;
                tracing::error!(
                    "{}conditional access could not simulate: {fault}",
                    tag(code)
                );
                let errors =
                    one("Conditional access could not simulate that context.");
                return refused(code, errors);
            }
        };
        self.audit_admin(realm, actor, "simulate", "hypothetical");
        let matched: Vec<&str> =
            finding.matched_rows().map(|row| row.id.as_str()).collect();
        let policies: Vec<Value> =
            finding.policies.iter().map(Row::to_json).collect();
        let out = json!({
            "decision": finding.decision, "matched": matched,
            "conditions": finding.conditions_json(), "policies": policies,
            "explanation": finding.explanation, "hypothetical": true,
        });
        self.done(realm, out)
    }

    /// `history()`: fifty where no number of rows is asked for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn history(
        &self,
        realm: &str,
        limit: Option<&Value>,
    ) -> Asked<Outcome> {
        let limit = js::number(limit).filter(|n| n.is_finite() && *n > 0.0);
        let limit = limit.unwrap_or(50.0) as usize;
        let rows = self.store.history(realm, limit, self.now_ms())?;
        Ok(self.done(realm, json!({ "history": rows })))
    }

    /// `clearPerson()`: a person's caps lifted and signals forgotten.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn clear_person(
        &self,
        realm: &str,
        username: &str,
        actor: &str,
    ) -> Asked<Outcome> {
        let name = js::trim(username);
        let uuid = self.uuid_of(realm, name)?;
        if uuid.is_empty() {
            let errors = one("No person in this realm has that username.");
            return Ok(refused(codes::STS_CA_0017, errors));
        }
        let now = self.now_ms();
        let theirs = format!("{uuid}|");
        let lifted = self
            .store
            .lift_where(realm, now, &|key, _| key.starts_with(&theirs))?;
        let cleared = self.store.clear_signals(realm, &uuid, now)?;
        self.audit_admin(realm, actor, "clear", name);
        let out = json!({ "username": name, "restrictions": lifted,
                          "signals": cleared });
        Ok(self.done(realm, out))
    }

    /// `view()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn view(&self, realm: &str) -> Asked<Outcome> {
        let policies = self.store.policies(realm)?;
        let out = json!({ "policies": policies, "actions": ACTIONS });
        Ok(self.done(realm, out))
    }

    /// `act()`: an administrator's act by its name.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn act(
        &self,
        realm: &str,
        action: &str,
        body: &Value,
        actor: &str,
    ) -> Asked<Outcome> {
        let of = |name: &str| get(body, name);
        match action {
            "save" => self.save(realm, of("policy"), actor),
            "remove" => self.remove(realm, &text(of("id")), actor),
            "import" => self.import_set(realm, body, actor),
            "export" => self.export_set(realm),
            "simulate" => Ok(self.simulate(realm, of("context"), actor)),
            "history" => self.history(realm, of("limit")),
            "clear" => self.clear_person(realm, &text(of("username")), actor),
            other => {
                let named: String = other.chars().take(60).collect();
                let sentence = format!(
                    "Unknown action \"{named}\". The seven are: {}.",
                    ACTIONS.join(", ")
                );
                Ok(refused(codes::STS_CA_0013, vec![sentence]))
            }
        }
    }

    /// `liftNaming()`: the caps these documents set.
    fn lift_naming(&self, realm: &str, ids: &[&str]) -> Asked<()> {
        let names = |row: &Value| {
            let set = get(row, "policies").and_then(Value::as_array);
            set.into_iter().flatten().any(|one| {
                let id = get(one, "id").and_then(Value::as_str);
                id.is_some_and(|id| ids.contains(&id))
            })
        };
        let now = self.now_ms();
        self.store.lift_where(realm, now, &|_, row| names(row))?;
        Ok(())
    }

    // ---- Between issuances ------------------------------------------------

    /// `reevaluate()`: a person whose standing changed, asked about with
    /// nothing of a session; whether their sessions were ended. **One that
    /// cannot be decided ends nothing.** The error is that nobody can say
    /// who they are.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reevaluate(
        &self,
        realm: &str,
        username: &str,
        why: &str,
    ) -> Asked<bool> {
        let name = js::trim(username);
        if !self.is_enabled(realm)
            || name.is_empty()
            || self.uuid_of(realm, name)?.is_empty()
        {
            return Ok(false);
        }
        Ok(match self.reconsider(realm, name) {
            Ok(None) => false,
            Ok(Some(ended)) => {
                let why = if why.is_empty() {
                    "no reason given"
                } else {
                    why
                };
                tracing::info!(
                    "conditional access: reevaluated {name} ({why}); \
                     sessions {}",
                    if ended { "ended." } else { "not ended." }
                );
                ended
            }
            Err(fault) => {
                tracing::error!(
                    "{}conditional access could not reevaluate {name}: \
                     {fault}",
                    tag(codes::STS_CA_0002)
                );
                false
            }
        })
    }

    /// `None` where nothing called for their end.
    fn reconsider(&self, realm: &str, name: &str) -> Asked<Option<bool>> {
        let risk = self.around.standing_risk(realm, name);
        let risk = risk.unwrap_or_else(|fault| {
            // Not known, which a document says the meaning of.
            tracing::debug!("Caught in reconsider(): {fault}");
            None
        });
        let facts = Facts {
            people: &*self.around,
            registers: &*self.registers,
            realm,
            now: self.around.now(),
        };
        let asked = json!({
            "kind": kind::SESSION, "browser": false, "application": "",
            "subject": { "kind": "user", "name": name,
                         "authenticated": true },
        });
        let known = Known { risk, device: None };
        let mut context = facts.build(&asked, &known)?;
        for member in ["session", "authentication", "mfa"] {
            context[member] = Value::Null;
        }
        context["network"] = json!({});
        if let Some(context) = context.as_object_mut() {
            context.remove("federation");
            context.remove("delegation");
        }
        let docs = self.store.policies(realm)?;
        let decision = self.assess(realm, &context, &docs)?;
        if !ends_on_facts(&decision) {
            return Ok(None);
        }
        let ended = self.around.end_everything(realm, name);
        let ended = ended.unwrap_or_else(|fault| {
            tracing::debug!("Caught in reconsider(): {fault}");
            false
        });
        if ended {
            let ids = decision.finding.matched_rows();
            let ids: Vec<&str> = ids.map(|row| row.id.as_str()).collect();
            self.audit(realm, codes::STS_CA_0010, name, "revoke", &ids);
        }
        Ok(Some(ended))
    }

    /// `noteSignal()`: whether it was recorded here.
    #[tracing::instrument(level = "debug", skip(self, username))]
    pub fn note_signal(
        &self,
        realm: &str,
        username: &str,
        kind: &str,
    ) -> Asked<bool> {
        let name = js::trim(username);
        let uuid = self.uuid_of(realm, name)?;
        if uuid.is_empty() {
            self.around.send_home(realm, name, kind);
            return Ok(false);
        }
        self.store.note_signal(realm, &uuid, kind, self.now_ms())?;
        Ok(true)
    }

    /// `receiveSignal()`: one another cell sent here. It is sent no
    /// further.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn receive_signal(&self, body: &Value) -> Asked<Value> {
        let realm = text(get(body, "realm"));
        let mut recorded = false;
        if self.around.is_realm(&realm) {
            let name = text(get(body, "username"));
            let uuid = self.uuid_of(&realm, &name)?;
            if !uuid.is_empty() {
                let kind = text(get(body, "type"));
                let now = self.now_ms();
                self.store.note_signal(&realm, &uuid, &kind, now)?;
                recorded = true;
            }
        }
        Ok(json!({ "ok": true, "recorded": recorded }))
    }

    /// `sweep()`: a scheduler job's body, per realm, every
    /// [`names::SWEEP_EVERY_MS`].
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sweep(&self, realm: &str) -> Asked<Swept> {
        let docs = self.store.policies(realm)?;
        let ttl = self.signal_ttl(realm);
        self.store.sweep(realm, self.now_ms(), ttl, &|row| {
            restriction_valid(row, &docs)
        })
    }
}

/// `aged()`: refused, for a session older than its cap.
fn aged(finding: Finding) -> Finding {
    Finding {
        allowed: false,
        enforced: true,
        action: "deny".to_string(),
        code: Some(codes::STS_CA_0015),
        restrictions: None,
        explanation: "The session is older than the cap conditional access \
                      stored for it."
            .to_string(),
        ..finding
    }
}

/// `endsOnFacts()`: a refusal every part of which is KNOWN. A session is
/// not ended because something could not be told.
fn ends_on_facts(decision: &Assessed) -> bool {
    let Assessed { finding, context } = decision;
    let refuses = finding.matched
        && finding.enforced
        && !finding.allowed
        && (finding.action == "deny" || finding.action == "revoke")
        && !finding
            .code
            .is_some_and(|code| NOT_ON_FACTS.contains(&code));
    let mut denying = finding
        .matched_rows()
        .filter(|row| row.decision == "deny" && !row.only_reports())
        .peekable();
    refuses
        && denying.peek().is_some()
        && denying.flat_map(|row| &row.conditions).all(|one| {
            one.state != Truth::Unknown
                && (one.kind == "time.window"
                    || context.state_of(&one.kind) != State::Missing)
        })
}

impl ConditionalAccess for CaService {
    fn enabled(&self, realm: &str) -> Asked<bool> {
        Ok(self.is_enabled(realm))
    }

    fn decide(
        &self,
        realm: &str,
        asked: &Value,
        answer: &Answer,
        known: &Known,
    ) -> Asked<Option<Condition>> {
        Ok(CaService::decide(self, realm, asked, answer.allowed, known))
    }
}
