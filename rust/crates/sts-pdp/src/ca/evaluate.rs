// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_evaluate.ts`: a realm's documents asked about a
//! context.
//!
//! The documents that enforce are one policy set in which any refusal is
//! the answer; those that only report are another, whose answer changes
//! nothing. **An answer that is Indeterminate is a refusal.**

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sts_cache::{BoundedLru, CacheRegistry, LruOptions};
use sts_core::errors::{codes, ErrorCode};
use sts_xacml::model::{Decision, StatusCode};
use sts_xacml::pdp::{EvaluationOptions, Pdp};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, ResolvedObligation, Response};

use super::compile::{self, Atom, Prepared};
use super::context::Context;
use super::names;
use crate::js::{self, get, is_false, text};

/// How a condition came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Truth {
    True,
    False,
    NotApplicable,
    Unknown,
}

impl Truth {
    pub const fn as_str(self) -> &'static str {
        match self {
            Truth::True => "TRUE",
            Truth::False => "FALSE",
            Truth::NotApplicable => "NOT_APPLICABLE",
            Truth::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tested {
    pub kind: String,
    pub state: Truth,
    pub label: String,
    pub synthetic: bool,
}

/// One document's part in a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub name: String,
    pub mode: String,
    pub effect: String,
    pub revision: String,
    pub matched: bool,
    /// `permit`, `deny` or `not-applicable`.
    pub decision: &'static str,
    /// Whether the engine's answer and the conditions tell the same story;
    /// `None` where something is unknown.
    pub pdp_agrees: Option<bool>,
    pub conditions: Vec<Tested>,
}

impl Row {
    /// Whether it changes nothing.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn only_reports(&self) -> bool {
        only_reports(&self.mode)
    }

    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn to_json(&self) -> Value {
        let conditions = self.conditions.iter().map(|one| {
            json!({ "type": one.kind, "state": one.state.as_str(),
                    "label": one.label, "synthetic": one.synthetic })
        });
        json!({
            "id": self.id, "name": self.name, "mode": self.mode,
            "effect": self.effect, "matched": self.matched,
            "decision": self.decision, "pdpAgrees": self.pdp_agrees,
            "conditions": conditions.collect::<Vec<_>>(),
        })
    }
}

/// What a permitted issuance is held to.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Restrictions {
    pub max_lifetime_seconds: Option<f64>,
    pub scopes: Option<Vec<String>>,
    pub max_age_seconds: Option<f64>,
}

impl Restrictions {
    /// What [`Restrictions::to_json`] wrote, `None` for no restrictions.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn of_json(held: &Value) -> Option<Restrictions> {
        let held = held.as_object()?;
        let seconds = |name: &str| held.get(name).and_then(Value::as_f64);
        let scopes = held.get("scopes").and_then(Value::as_array);
        Some(Restrictions {
            max_lifetime_seconds: seconds("maxLifetimeSeconds"),
            max_age_seconds: seconds("maxAgeSeconds"),
            scopes: scopes.map(|all| {
                let names = all.iter().filter_map(Value::as_str);
                names.map(String::from).collect()
            }),
        })
    }

    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn to_json(&self) -> Value {
        json!({
            "maxLifetimeSeconds":
                self.max_lifetime_seconds.map(js::json_number),
            "scopes": self.scopes,
            "maxAgeSeconds": self.max_age_seconds.map(js::json_number),
        })
    }
}

/// What the documents say together.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub matched: bool,
    pub allowed: bool,
    pub enforced: bool,
    pub report_only: bool,
    pub audit_only: bool,
    /// `deny`, `revoke`, `step-up`, `unsupported-step-up`, `permit`,
    /// `report` or `not-applicable`.
    pub action: String,
    pub decision: &'static str,
    pub code: Option<ErrorCode>,
    pub factor: Option<String>,
    pub acr: Option<String>,
    pub restrictions: Option<Restrictions>,
    pub policies: Vec<Row>,
    pub explanation: String,
}

impl Finding {
    /// Every document's conditions in one list.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn conditions_json(&self) -> Value {
        let rows = self.policies.iter().flat_map(|row| {
            row.conditions.iter().map(|one| {
                json!({ "policy": row.id, "type": one.kind,
                        "state": one.state.as_str(), "label": one.label })
            })
        });
        Value::Array(rows.collect())
    }

    /// The documents that matched.
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn matched_rows(&self) -> impl Iterator<Item = &Row> {
        self.policies.iter().filter(|row| row.matched)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Value {
        let policies: Vec<Value> =
            self.policies.iter().map(Row::to_json).collect();
        json!({
            "matched": self.matched, "allowed": self.allowed,
            "enforced": self.enforced, "reportOnly": self.report_only,
            "auditOnly": self.audit_only, "action": self.action,
            "decision": self.decision,
            "code": self.code.map(|code| code.to_string()),
            "factor": self.factor, "acr": self.acr,
            "restrictions":
                self.restrictions.as_ref().map(Restrictions::to_json),
            "policies": policies, "conditions": self.conditions_json(),
            "explanation": self.explanation,
        })
    }
}

/// A hot path, so it carries no span (the logging rule's exemption).
pub fn only_reports(mode: &str) -> bool {
    mode == "report-only" || mode == "audit-only"
}

/// The code an obligation names. The compiler writes these and no others.
fn code_of(said: &str) -> Option<ErrorCode> {
    let written = [
        codes::STS_CA_0003,
        codes::STS_CA_0004,
        codes::STS_CA_0005,
        codes::STS_CA_0007,
        codes::STS_CA_0011,
        codes::STS_CA_0014,
    ];
    written.into_iter().find(|code| code.to_string() == said)
}

fn assigned(item: &ResolvedObligation, id: &str) -> Option<String> {
    let found = item
        .assignments
        .iter()
        .find(|one| one.attribute_id == id && !one.lexical.is_empty());
    found.map(|one| one.lexical.clone())
}

fn positive(item: &ResolvedObligation, id: &str) -> Option<f64> {
    let said = assigned(item, id)?;
    js::number_of_text(&said).filter(|n| n.is_finite() && *n > 0.0)
}

fn least(held: Option<f64>, one: Option<f64>) -> Option<f64> {
    held.into_iter().chain(one).reduce(f64::min)
}

/// `restrictionsFrom()`: the tightest of each.
fn restrictions_from(items: &[ResolvedObligation]) -> Option<Restrictions> {
    let mut out = Restrictions::default();
    for item in items {
        let life = positive(item, names::ATTR_MAX_LIFE);
        out.max_lifetime_seconds = least(out.max_lifetime_seconds, life);
        let age = positive(item, names::ATTR_MAX_AGE);
        out.max_age_seconds = least(out.max_age_seconds, age);
        let present = assigned(item, names::ATTR_SCOPES_PRESENT);
        if present.as_deref() == Some("true") {
            let named = item.assignments.iter().filter(|one| {
                one.attribute_id == names::ATTR_SCOPES
                    && !one.lexical.is_empty()
            });
            let named: Vec<String> =
                named.map(|one| one.lexical.clone()).collect();
            out.scopes = Some(match out.scopes.take() {
                None => named,
                Some(held) => {
                    let both = held.into_iter();
                    both.filter(|scope| named.contains(scope)).collect()
                }
            });
        }
    }
    (out != Restrictions::default()).then_some(out)
}

/// Asks the documents, keeping each one compiled by its revision.
pub struct Evaluator {
    pdp: Pdp,
    compiled: BoundedLru<String, Arc<Prepared>>,
}

impl Evaluator {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(caches: Option<&CacheRegistry>) -> Evaluator {
        let options = LruOptions::new("conditional-access.compiled", || {
            names::COMPILED_CAP
        });
        Evaluator {
            pdp: Pdp::new(),
            compiled: BoundedLru::new(options, caches),
        }
    }

    /// `compiledOf()`: a revision is a digest of the whole document, so one
    /// that changed is another key and is never answered from the old one.
    fn compiled_of(&self, doc: &Value) -> Arc<Prepared> {
        let revision = get(doc, "revision").and_then(Value::as_str);
        let Some(revision) = revision.filter(|r| !r.is_empty()) else {
            return Arc::new(compile::prepare(doc));
        };
        if let Some(held) = self.compiled.get(&revision.to_string()) {
            return held;
        }
        let made = Arc::new(compile::prepare(doc));
        self.compiled.insert(revision.to_string(), made.clone());
        made
    }

    fn ask(
        &self,
        policy: &PolicyNode,
        request: &Request,
        now: DateTime<Utc>,
    ) -> Response {
        let since = u64::try_from(now.timestamp_millis()).unwrap_or(0);
        let at = SystemTime::UNIX_EPOCH + Duration::from_millis(since);
        let options = EvaluationOptions {
            now: Some(at),
            ..Default::default()
        };
        let mut answer = self.pdp.evaluate(policy, request, &options);
        answer.decision = answer.decision.external();
        answer
    }

    fn test(&self, atom: &Atom, context: &Context) -> Tested {
        let answer = self.ask(&atom.policy, &context.request, context.now);
        let na = || {
            answer.advice.iter().any(|item| {
                item.assignments.iter().any(|one| {
                    one.attribute_id == names::ATTR_OUTCOME
                        && one.lexical == "na"
                })
            })
        };
        let state = match answer.decision {
            Decision::Permit if na() => Truth::NotApplicable,
            Decision::Permit => Truth::True,
            Decision::NotApplicable => Truth::False,
            _ => Truth::Unknown,
        };
        Tested {
            kind: atom.kind.clone(),
            state,
            label: atom.label.clone(),
            synthetic: atom.synthetic,
        }
    }

    /// `assess()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assess(&self, context: &Context, docs: &[Value]) -> Finding {
        let mut docs: Vec<&Value> = docs
            .iter()
            .filter(|doc| !is_false(get(doc, "enabled")))
            .collect();
        let priority =
            |doc: &Value| js::number(get(doc, "priority")).unwrap_or(0.0);
        docs.sort_by(|a, b| {
            let first = priority(a).total_cmp(&priority(b));
            first.then_with(|| text(get(a, "id")).cmp(&text(get(b, "id"))))
        });
        let (request, now) = (&context.request, context.now);
        let mut rows = Vec::new();
        let (mut enforcing, mut reporting) = (Vec::new(), Vec::new());
        for doc in docs {
            let held = self.compiled_of(doc);
            let answer = self.ask(&held.policy, request, now);
            let atoms = held.atoms.iter();
            let atoms = atoms.map(|atom| self.test(atom, context)).collect();
            let row = row_of(doc, answer.decision, atoms);
            if row.only_reports() {
                reporting.extend(held.report.clone());
            } else {
                enforcing.push(held.policy.clone());
            }
            rows.push(row);
        }
        let together = |id: &str, policies: Vec<PolicyNode>| {
            (!policies.is_empty()).then(|| {
                let set = compile::policy_set(id, policies);
                self.ask(&set, request, now)
            })
        };
        let enforced = together("enforce", enforcing);
        let reported = together("report", reporting);
        assemble(rows, enforced, reported)
    }
}

/// `row()`.
fn row_of(doc: &Value, decision: Decision, conditions: Vec<Tested>) -> Row {
    let of = |name: &str| text(get(doc, name));
    let (named, matched) = match decision {
        Decision::Permit => ("permit", true),
        Decision::NotApplicable => ("not-applicable", false),
        _ => ("deny", true),
    };
    let known = matches!(
        decision,
        Decision::Permit | Decision::Deny | Decision::NotApplicable
    );
    let any =
        |of: &[Truth]| conditions.iter().any(|one| of.contains(&one.state));
    let definite = conditions.is_empty() || any(&[Truth::True, Truth::False]);
    let agrees = known && !any(&[Truth::Unknown]) && definite;
    Row {
        id: of("id"),
        name: of("name"),
        mode: of("mode"),
        effect: of("effect"),
        revision: of("revision"),
        matched,
        decision: named,
        pdp_agrees: agrees.then_some(true),
        conditions,
    }
}

/// `assemble()`.
fn assemble(
    mut rows: Vec<Row>,
    enforced: Option<Response>,
    reported: Option<Response>,
) -> Finding {
    let advised = |mode: &str| {
        let advice = reported.iter().flat_map(|answer| &answer.advice);
        advice
            .filter_map(|item| assigned(item, names::ATTR_MODE))
            .any(|said| said == mode)
    };
    let (report_only, audit_only) =
        (advised("report-only"), advised("audit-only"));
    let mut out = Finding {
        matched: true,
        allowed: false,
        enforced: true,
        report_only,
        audit_only,
        action: "deny".to_string(),
        decision: "deny",
        code: None,
        factor: None,
        acr: None,
        restrictions: None,
        policies: Vec::new(),
        explanation: String::new(),
    };
    let decision = enforced.as_ref().map(|answer| answer.decision);
    match (decision, &enforced) {
        (None | Some(Decision::NotApplicable), _) => {
            out.allowed = true;
            out.enforced = false;
            if report_only || audit_only {
                out.action = "report".to_string();
                out.decision = "report";
                out.code = Some(if report_only {
                    codes::STS_CA_0006
                } else {
                    codes::STS_CA_0016
                });
            } else {
                out.matched = false;
                out.action = "not-applicable".to_string();
                out.decision = "not-applicable";
            }
        }
        (Some(Decision::Permit), Some(answer)) => {
            out.allowed = true;
            out.action = "permit".to_string();
            out.decision = "permit";
            out.restrictions = restrictions_from(&answer.obligations);
        }
        (Some(Decision::Deny), Some(answer)) => {
            verdict(&mut out, &answer.obligations);
        }
        // Indeterminate, of whichever kind.
        (_, answer) => {
            for row in rows.iter_mut().filter(|row| !row.only_reports()) {
                row.pdp_agrees = None;
            }
            let missing = answer.as_ref().is_some_and(|answer| {
                answer.status.code == StatusCode::MissingAttribute
            });
            out.code = Some(if missing {
                codes::STS_CA_0007
            } else {
                codes::STS_CA_0011
            });
        }
    }
    out.explanation = explain(&rows, &out.action);
    out.policies = rows;
    out
}

/// `verdict()`: the first obligation that names an outcome; a refusal that
/// names none is a refusal.
fn verdict(out: &mut Finding, obligations: &[ResolvedObligation]) {
    let mut named = obligations
        .iter()
        .filter_map(|o| assigned(o, names::ATTR_OUTCOME).map(|a| (a, o)));
    let first = named.next();
    let of = |id: &str| first.as_ref().and_then(|(_, o)| assigned(o, id));
    out.action = match &first {
        Some((action, _)) => action.clone(),
        None => "deny".to_string(),
    };
    let steps = out.action == "step-up" || out.action == "unsupported-step-up";
    let implied = match out.action.as_str() {
        "permit" => None,
        "step-up" => Some(codes::STS_CA_0004),
        "unsupported-step-up" => Some(codes::STS_CA_0005),
        _ => Some(codes::STS_CA_0003),
    };
    let said = of(names::ATTR_CODE).and_then(|said| code_of(&said));
    out.code = said.or(implied);
    if steps {
        let factor = of(names::ATTR_FACTOR);
        out.factor = Some(factor.unwrap_or_else(|| "mfa".to_string()));
        out.acr = of(names::ATTR_OUTCOME_ACR);
    }
}

/// `explain()`.
fn explain(rows: &[Row], action: &str) -> String {
    if rows.is_empty() {
        return "No conditional access policy matched.".to_string();
    }
    let each = rows.iter().map(|row| {
        let parts = row.conditions.iter();
        let parts: Vec<String> = parts
            .map(|one| format!("{} is {}", one.label, one.state.as_str()))
            .collect();
        let of = format!("{} ({}, {})", row.id, row.mode, row.decision);
        if parts.is_empty() {
            of
        } else {
            format!("{of}: {}", parts.join("; "))
        }
    });
    let each: Vec<String> = each.collect();
    format!("Conditional access {action}. {}", each.join(". "))
}
