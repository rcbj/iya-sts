// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_compile.ts`: a checked document as XACML.
//!
//! Each condition becomes an ATOM of three expressions: whether it is
//! dropped (it does not apply to this request), whether it holds, and
//! whether that is unknown. The document's own policy combines them; a small
//! policy per atom answers which of the three it was, which is what an
//! administrator is shown.
//!
//! Built once per revision of a document and kept
//! ([`super::evaluate::Evaluator`]), so nothing carries a span (the logging
//! rule's exemption: a hot path under a policy change).

use serde_json::Value;
use sts_core::errors::codes;
use sts_xacml::datatypes::DataTypes;
use sts_xacml::model::{category, types, Effect};
use sts_xacml::policy::{
    Apply, AssignmentExpression, AttributeValue, Designator, Expression,
    ExpressionHolder, Policy, PolicyNode, PolicySet, Rule,
};

use super::{names, network, time};
use crate::js::{self, get, is_true, strings, text, truthy};

const FUNCTION_1: &str = "urn:oasis:names:tc:xacml:1.0:function:";
const FUNCTION_3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
const FIRST_APPLICABLE: &str =
    "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable";
const DENY_OVERRIDES: &str =
    "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides";
const CURRENT_DATE: &str =
    "urn:oasis:names:tc:xacml:1.0:environment:current-date";
const SUBJECT_ID: &str = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";

/// Where a condition's fact is in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    pub category: &'static str,
    pub id: &'static str,
    pub data_type: &'static str,
    /// Whether it may have several values, or none.
    pub bag: bool,
}

/// `placement(type)`.
pub fn placement(name: &str) -> Option<Placement> {
    use names as n;
    let subject = category::ACCESS_SUBJECT;
    let resource = category::RESOURCE;
    let action = category::ACTION;
    let environment = category::ENVIRONMENT;
    let (string, boolean) = (types::STRING, types::BOOLEAN);
    let (integer, double) = (types::INTEGER, types::DOUBLE);
    let (category, id, data_type, bag) = match name {
        "identity.subject" => (subject, SUBJECT_ID, string, false),
        "identity.kind" => (subject, n::ATTR_KIND, string, false),
        "identity.group" => (subject, n::ATTR_GROUP, string, true),
        "identity.role" => (subject, n::ATTR_ROLE, string, true),
        "identity.attribute" => (subject, n::ATTR_ATTRIBUTE, string, true),
        "application.id" => (resource, n::ATTR_APPLICATION, string, false),
        "application.classification" => {
            (resource, n::ATTR_CLASSIFICATION, string, false)
        }
        "application.sensitivity" => {
            (resource, n::ATTR_SENSITIVITY, string, false)
        }
        "resource.id" => (resource, RESOURCE_ID, string, false),
        "audience" => (resource, n::ATTR_AUDIENCE, string, true),
        "scope" => (resource, n::ATTR_SCOPE, string, true),
        "protocol" => (action, n::ATTR_PROTOCOL, string, false),
        "flow" => (action, n::ATTR_FLOW, string, false),
        "operation" => (action, n::ATTR_OPERATION, string, false),
        "interactive" => (action, n::ATTR_INTERACTIVE, boolean, false),
        "risk.score" => (environment, n::ATTR_RISK_SCORE, double, false),
        "risk.level" => (environment, n::ATTR_RISK_LEVEL, string, false),
        "risk.user" => (environment, n::ATTR_RISK_USER, string, false),
        "risk.indicator" => (environment, n::ATTR_RISK_INDICATOR, string, true),
        "risk.indicator.critical" => {
            (environment, n::ATTR_RISK_CRITICAL, string, true)
        }
        "amr" => (subject, n::ATTR_AMR, string, true),
        "acr" => (subject, n::ATTR_ACR, string, false),
        "mfa.performed" => (subject, n::ATTR_MFA_PERFORMED, boolean, false),
        "mfa.origin" => (subject, n::ATTR_MFA_ORIGIN, string, false),
        "freshness" => (subject, n::ATTR_FRESHNESS, integer, false),
        "network.cidr" => (environment, n::ATTR_NETWORK_NAME, string, true),
        "network.country" => {
            (environment, n::ATTR_NETWORK_COUNTRY, string, false)
        }
        "device.registered" => {
            (environment, n::ATTR_DEVICE_REGISTERED, boolean, false)
        }
        "device.compliant" => {
            (environment, n::ATTR_DEVICE_COMPLIANT, boolean, false)
        }
        "device.platform" => {
            (environment, n::ATTR_DEVICE_PLATFORM, string, false)
        }
        "federation.federated" => {
            (environment, n::ATTR_FEDERATED, boolean, false)
        }
        "federation.idp" => (environment, n::ATTR_IDP, string, false),
        "delegation.delegated" => {
            (environment, n::ATTR_DELEGATED, boolean, false)
        }
        "delegation.actor" => (environment, n::ATTR_ACTOR, string, false),
        "session.age" => (environment, n::ATTR_SESSION_AGE, integer, false),
        "signal.type" => (environment, n::ATTR_SIGNAL, string, true),
        _ => return None,
    };
    Some(Placement {
        category,
        id,
        data_type,
        bag,
    })
}

/// A condition's policy and what it is shown as.
#[derive(Debug, Clone, PartialEq)]
pub struct Atom {
    pub kind: String,
    pub label: String,
    /// Whether it came of an assignment or an exclusion, not a condition.
    pub synthetic: bool,
    pub policy: PolicyNode,
}

/// A document, compiled.
#[derive(Debug, Clone, PartialEq)]
pub struct Prepared {
    pub policy: PolicyNode,
    /// What a report-only document says it would have done.
    pub report: Option<PolicyNode>,
    pub atoms: Vec<Atom>,
}

/// A condition of a document, or one an assignment stands for.
struct Condition {
    kind: String,
    op: String,
    values: Vec<String>,
    negate: bool,
    on_missing: String,
    window: Option<Value>,
    synthetic: bool,
}

/// A condition as its expressions.
struct Parts {
    dropped: Expression,
    held: Expression,
    unknown: Expression,
    missing: Expression,
}

struct Logic {
    matches: Expression,
    unknown: Expression,
    signal: Expression,
    missing: Expression,
}

fn value(data_type: &str, lexical: &str) -> Expression {
    Expression::Value(AttributeValue {
        type_uri: data_type.to_string(),
        lexical: lexical.to_string(),
        namespaces: None,
        xpath_category: None,
    })
}

fn designator(
    category: &str,
    id: &str,
    data_type: &str,
    must: bool,
) -> Expression {
    Expression::Designator(Designator {
        category: category.to_string(),
        attribute_id: id.to_string(),
        data_type: data_type.to_string(),
        issuer: None,
        must_be_present: must,
    })
}

fn apply(function: String, args: Vec<Expression>) -> Expression {
    Expression::Apply(Apply {
        function_id: function,
        description: String::new(),
        args,
    })
}

fn function(name: &str, args: Vec<Expression>) -> Expression {
    apply(format!("{FUNCTION_1}{name}"), args)
}

/// `constant()`.
fn constant(held: bool) -> Expression {
    let said = if held { "true" } else { "false" };
    let of = |lexical| value(types::BOOLEAN, lexical);
    function("boolean-equal", vec![of(said), of("true")])
}

fn join(name: &str, parts: Vec<Expression>, empty: bool) -> Expression {
    let mut parts = parts;
    match parts.len() {
        0 => constant(empty),
        1 => parts.remove(0),
        _ => function(name, parts),
    }
}

fn and(parts: Vec<Expression>) -> Expression {
    join("and", parts, true)
}

fn or(parts: Vec<Expression>) -> Expression {
    join("or", parts, false)
}

fn not(expression: Expression) -> Expression {
    function("not", vec![expression])
}

/// `SHORT`: a type's name in a function's.
fn short(data_type: &str) -> &'static str {
    match data_type {
        types::BOOLEAN => "boolean",
        types::INTEGER => "integer",
        types::DOUBLE => "double",
        _ => "string",
    }
}

fn the_one(data_type: &str, bag: Expression) -> Expression {
    function(&format!("{}-one-and-only", short(data_type)), vec![bag])
}

/// An environment attribute that must be there.
fn environment(id: &str, data_type: &str) -> Expression {
    designator(category::ENVIRONMENT, id, data_type, true)
}

fn string_eq(id: &str, lexical: &str) -> Expression {
    let string = types::STRING;
    let one = the_one(string, environment(id, string));
    function("string-equal", vec![one, value(string, lexical)])
}

fn compare(
    designator: Expression,
    data_type: &str,
    op: &str,
    lexical: &str,
) -> Expression {
    let name = match op {
        "gt" => "greater-than",
        "gte" => "greater-than-or-equal",
        "lt" => "less-than",
        "lte" => "less-than-or-equal",
        _ => "equal",
    };
    let one = the_one(data_type, designator);
    let name = format!("{}-{name}", short(data_type));
    function(&name, vec![one, value(data_type, lexical)])
}

fn bag(data_type: &str, values: &[String]) -> Expression {
    let values = values.iter().map(|one| value(data_type, one)).collect();
    function(&format!("{}-bag", short(data_type)), values)
}

fn scalar_in(
    designator: Expression,
    data_type: &str,
    values: &[String],
) -> Expression {
    let one = the_one(data_type, designator);
    let name = format!("{}-is-in", short(data_type));
    function(&name, vec![one, bag(data_type, values)])
}

/// `window()`: whether the zone's clock is inside the window.
fn window(spec: &Value) -> Expression {
    let suffix = time::zone_key(&text(get(spec, "zone")));
    let at = |prefix: &str, data_type: &str| {
        environment(&format!("{prefix}{suffix}"), data_type)
    };
    let minutes = || at(names::ATTR_TIME_MINUTES, types::INTEGER);
    let date = || at(names::ATTR_TIME_DATE, types::STRING);
    let number = |name: &str| js::number(get(spec, name)).unwrap_or(0.0);
    let (from, to) = (number("start"), number("end"));
    let lexical = |n: f64| js::string(Some(&js::json_number(n)));
    let start = compare(minutes(), types::INTEGER, "gte", &lexical(from));
    let end = compare(minutes(), types::INTEGER, "lt", &lexical(to));
    // A window that ends before it starts goes over midnight.
    let span = if to > from {
        and(vec![start, end])
    } else {
        or(vec![start, end])
    };
    let mut parts = vec![span];
    let days = strings(get(spec, "days"));
    if !days.is_empty() {
        let dow = at(names::ATTR_TIME_DOW, types::INTEGER);
        parts.push(scalar_in(dow, types::INTEGER, &days));
    }
    for (name, op) in [("notBefore", "gte"), ("notAfter", "lte")] {
        let day = text(get(spec, name));
        if !day.is_empty() {
            parts.push(compare(date(), types::STRING, op, &day));
        }
    }
    let mut inside = and(parts);
    let holidays = strings(get(spec, "holidays"));
    if !holidays.is_empty() {
        let holiday = scalar_in(date(), types::STRING, &holidays);
        inside = if text(get(spec, "onHoliday")) == "skip" {
            and(vec![inside, not(holiday)])
        } else {
            or(vec![inside, holiday])
        };
    }
    if text(get(spec, "polarity")) == "allow" {
        not(inside)
    } else {
        inside
    }
}

impl Condition {
    fn read(raw: &Value) -> Condition {
        let window = get(raw, "window").filter(|w| truthy(Some(w)));
        Condition {
            kind: text(get(raw, "type")),
            op: text(get(raw, "op")),
            values: strings(get(raw, "values")),
            negate: is_true(get(raw, "negate")),
            on_missing: js::text_or(get(raw, "onMissing"), "unknown"),
            window: window.cloned(),
            synthetic: false,
        }
    }

    fn zone(&self) -> String {
        let window = self.window.as_ref();
        text(window.and_then(|window| get(window, "zone")))
    }

    fn is_window(&self) -> bool {
        self.kind == "time.window"
    }

    /// Whether any critical indicator will do.
    fn is_any_critical(&self) -> bool {
        self.kind == "risk.indicator.critical" && self.values.is_empty()
    }

    fn first(&self) -> &str {
        self.values.first().map_or("", String::as_str)
    }

    /// `literalOk()`: whether every value reads as the fact's type.
    fn literals_read(&self, place: Placement) -> bool {
        if place.data_type == types::STRING {
            return true;
        }
        let reads = |lexical: &str| {
            let read = DataTypes::standard().parse(place.data_type, lexical);
            if let Err(e) = &read {
                tracing::debug!("Caught in literals_read(): {}", e.message);
            }
            read.is_ok()
        };
        if self.op == "in" {
            self.values.iter().all(|one| reads(one))
        } else {
            reads(self.first())
        }
    }

    /// `label()`.
    fn label(&self) -> String {
        let op = if self.op.is_empty() {
            " ".to_string()
        } else {
            format!(" {} ", self.op)
        };
        let shown = match &self.window {
            Some(window) if self.is_window() => format!(
                "{} {}-{}",
                js::string(get(window, "zone")),
                js::string(get(window, "start")),
                js::string(get(window, "end"))
            ),
            _ => self.values.join(", "),
        };
        format!("{}{op}{shown}", self.kind)
    }

    /// `expression()`: the comparison itself.
    fn expression(&self) -> Expression {
        if let (true, Some(spec)) = (self.is_window(), &self.window) {
            return window(spec);
        }
        let Some(place) = placement(&self.kind) else {
            return constant(false);
        };
        let designator =
            designator(place.category, place.id, place.data_type, !place.bag);
        if self.is_any_critical() {
            let size = function("integer-bag-size", vec![designator]);
            let none = value(types::INTEGER, "0");
            return function("integer-greater-than", vec![size, none]);
        }
        if place.bag {
            let values = if self.kind == "network.cidr" {
                self.network_names()
            } else {
                self.values.clone()
            };
            let equal = format!("{FUNCTION_1}string-equal");
            return apply(
                format!("{FUNCTION_3}any-of-any"),
                vec![
                    Expression::Function(equal),
                    designator,
                    bag(types::STRING, &values),
                ],
            );
        }
        if self.op == "in" {
            return scalar_in(designator, place.data_type, &self.values);
        }
        compare(designator, place.data_type, &self.op, self.first())
    }

    fn network_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for one in &self.values {
            let named = network::named(Some(&Value::String(one.clone())));
            if let Some(named) = named {
                if !names.contains(&named.name) {
                    names.push(named.name);
                }
            }
        }
        names
    }

    /// `atom()`.
    fn parts(&self) -> Parts {
        let always_unknown = |missing: bool| Parts {
            dropped: constant(false),
            held: constant(false),
            unknown: constant(true),
            missing: constant(missing),
        };
        if self.is_window() {
            if !time::zone_ok(&self.zone()) {
                return always_unknown(true);
            }
        } else {
            let place = placement(&self.kind);
            if !place.is_some_and(|place| self.literals_read(place)) {
                return always_unknown(false);
            }
        }
        let id = if self.is_window() {
            let zone = time::zone_key(&self.zone());
            format!("{}{zone}", names::ATTR_TIME_AVAILABLE)
        } else {
            format!("{}{}", names::ATTR_AVAILABILITY, self.kind)
        };
        let is = |state: &str| string_eq(&id, state);
        let known = or(vec![is("present"), is("empty")]);
        let compared = and(vec![known.clone(), self.expression()]);
        let flipped = |held: Expression| {
            if self.negate {
                not(held)
            } else {
                held
            }
        };
        // Negated, an unknown value is still not one that holds.
        let strict = if self.negate {
            and(vec![known, not(self.expression())])
        } else {
            compared.clone()
        };
        let mut parts = Parts {
            dropped: is("na"),
            held: strict,
            unknown: constant(false),
            missing: constant(false),
        };
        match self.on_missing.as_str() {
            "match" | "permit" => {
                parts.held = flipped(or(vec![is("missing"), compared]));
            }
            "no-match" => {
                let found = and(vec![not(is("missing")), compared]);
                parts.held = flipped(found);
            }
            "not-applicable" => {
                parts.dropped = or(vec![is("na"), is("missing")]);
            }
            _ => {
                parts.unknown = and(vec![not(is("na")), is("missing")]);
                parts.missing = parts.unknown.clone();
            }
        }
        parts
    }
}

/// `side()`: assignments, or exclusions negated, as conditions.
fn side(block: Option<&Value>, negate: bool) -> Vec<Condition> {
    let kinds = [
        ("identity.subject", "subjects"),
        ("identity.group", "groups"),
        ("identity.role", "roles"),
        ("application.id", "applications"),
        ("resource.id", "resources"),
    ];
    let each = kinds.into_iter().map(|(kind, member)| Condition {
        kind: kind.to_string(),
        op: "in".to_string(),
        values: strings(block.and_then(|block| get(block, member))),
        negate,
        on_missing: "unknown".to_string(),
        window: None,
        synthetic: true,
    });
    each.filter(|one| !one.values.is_empty()).collect()
}

fn all_of(
    parts: &[Parts],
    of: impl Fn(&Parts) -> Expression,
) -> Vec<Expression> {
    parts.iter().map(of).collect()
}

/// `group()`: whether a group of conditions holds, and whether that is
/// unknown.
fn group(parts: &[Parts], any: bool) -> (Expression, Expression) {
    if parts.is_empty() {
        return (constant(!any), constant(false));
    }
    let an_unknown = or(all_of(parts, |p| p.unknown.clone()));
    if any {
        let matches = or(all_of(parts, |p| {
            and(vec![not(p.dropped.clone()), p.held.clone()])
        }));
        let unknown = and(vec![not(matches.clone()), an_unknown]);
        return (matches, unknown);
    }
    let matches = and(all_of(parts, |p| {
        or(vec![p.dropped.clone(), p.held.clone()])
    }));
    let settled = and(all_of(parts, |p| {
        or(vec![p.dropped.clone(), p.held.clone(), p.unknown.clone()])
    }));
    (matches, and(vec![settled, an_unknown]))
}

/// `documentLogic()`.
fn document_logic(
    any: bool,
    conditions: &[Parts],
    assignments: &[Parts],
    exclusions: &[Parts],
    signals: Vec<Expression>,
) -> Logic {
    let none = conditions.is_empty();
    let (matched, cond_unknown) = if none {
        (constant(true), constant(false))
    } else {
        group(conditions, any)
    };
    let (assigned, assign_unknown) = group(assignments, false);
    let (excluded, excl_unknown) = group(exclusions, false);
    let all_dropped = if none {
        constant(false)
    } else {
        and(all_of(conditions, |p| p.dropped.clone()))
    };
    let matches = if assignments.is_empty() && exclusions.is_empty() {
        and(vec![not(all_dropped.clone()), matched.clone()])
    } else {
        and(vec![
            or(vec![all_dropped.clone(), matched.clone()]),
            assigned.clone(),
            excluded.clone(),
        ])
    };
    let of_conditions =
        and(vec![not(all_dropped.clone()), cond_unknown.clone()]);
    let unknown = and(vec![
        or(vec![all_dropped, matched, cond_unknown]),
        or(vec![assigned, assign_unknown.clone()]),
        or(vec![excluded, excl_unknown.clone()]),
        or(vec![of_conditions, assign_unknown, excl_unknown]),
    ]);
    let all = [conditions, assignments, exclusions];
    let missing = all
        .into_iter()
        .flatten()
        .map(|p| and(vec![p.unknown.clone(), p.missing.clone()]));
    Logic {
        matches,
        unknown,
        // `or()` of none is false.
        signal: or(signals),
        missing: or(missing.collect()),
    }
}

/// `dates()`: the days a document is in force, in UTC.
fn dates(doc: &Value) -> Expression {
    let bound = |name: &str, order: &str| {
        let day = text(get(doc, name));
        if day.is_empty() {
            return None;
        }
        let day = if day.ends_with('Z') {
            day
        } else {
            format!("{day}Z")
        };
        let today = environment(CURRENT_DATE, types::DATE);
        let today = function("date-one-and-only", vec![today]);
        let day = value(types::DATE, &day);
        Some(function(&format!("date-{order}"), vec![today, day]))
    };
    let from = bound("notBefore", "greater-than-or-equal");
    let to = bound("notAfter", "less-than-or-equal");
    and(from.into_iter().chain(to).collect())
}

fn assignment(id: &str, expression: Expression) -> AssignmentExpression {
    AssignmentExpression {
        attribute_id: id.to_string(),
        category: None,
        issuer: None,
        expression,
    }
}

fn says(id: &str, lexical: &str) -> AssignmentExpression {
    assignment(id, value(types::STRING, lexical))
}

fn duty(
    id: &str,
    on: Effect,
    assignments: Vec<AssignmentExpression>,
) -> ExpressionHolder {
    ExpressionHolder {
        id: id.to_string(),
        on: match on {
            Effect::Permit => "Permit",
            Effect::Deny => "Deny",
        }
        .to_string(),
        assignments,
    }
}

fn rule(
    id: &str,
    effect: Effect,
    condition: Expression,
    obligations: Vec<ExpressionHolder>,
    advice: Vec<ExpressionHolder>,
) -> Rule {
    Rule {
        id: id.to_string(),
        effect,
        description: String::new(),
        target: None,
        condition: Some(condition),
        obligations,
        advice,
    }
}

fn policy_of(id: &str, rules: Vec<Rule>) -> PolicyNode {
    PolicyNode::Policy(Policy {
        id: format!("ca-{id}"),
        description: "conditional access".to_string(),
        version: "1.0".to_string(),
        combining_alg_id: FIRST_APPLICABLE.to_string(),
        xpath_version: None,
        target: None,
        variables: Default::default(),
        rules,
        combiner_parameters: Vec::new(),
        rule_combiner_parameters: Vec::new(),
        obligations: Vec::new(),
        advice: Vec::new(),
        max_delegation_depth: None,
    })
}

/// `policySet()`: a Deny of any of them is the set's.
pub fn policy_set(id: &str, children: Vec<PolicyNode>) -> PolicyNode {
    PolicyNode::PolicySet(PolicySet {
        id: format!("ca-set-{id}"),
        description: "conditional access".to_string(),
        version: "1.0".to_string(),
        combining_alg_id: DENY_OVERRIDES.to_string(),
        xpath_version: None,
        target: None,
        children,
        combiner_parameters: Vec::new(),
        policy_combiner_parameters: Vec::new(),
        policy_set_combiner_parameters: Vec::new(),
        obligations: Vec::new(),
        advice: Vec::new(),
        max_delegation_depth: None,
    })
}

fn is_type(action: &Value, name: &str) -> bool {
    get(action, "type").is_some_and(|said| said == name)
}

/// A Deny with its outcome and code.
fn deny_duty(
    outcome: &str,
    code: sts_core::errors::ErrorCode,
) -> ExpressionHolder {
    duty(
        names::OBLIGATION,
        Effect::Deny,
        vec![
            says(names::ATTR_OUTCOME, outcome),
            says(names::ATTR_CODE, code.as_ref()),
        ],
    )
}

/// `stepRules()`: a step-up where one can be asked for, and a refusal where
/// it cannot.
fn step_rules(matches: &Expression, step: &Value) -> Vec<Rule> {
    let boolean = types::BOOLEAN;
    let can = environment(names::ATTR_CAN_STEP_UP, boolean);
    let can = function(
        "boolean-equal",
        vec![the_one(boolean, can), value(boolean, "true")],
    );
    let acr = text(get(step, "acr"));
    let factor = js::text_or(get(step, "factor"), "mfa");
    let step_duty = |outcome: &str, code| {
        let mut duty = deny_duty(outcome, code);
        duty.assignments.push(says(names::ATTR_FACTOR, &factor));
        if !acr.is_empty() {
            duty.assignments.push(says(names::ATTR_OUTCOME_ACR, &acr));
        }
        vec![duty]
    };
    vec![
        rule(
            "step-up",
            Effect::Deny,
            and(vec![matches.clone(), can.clone()]),
            step_duty("step-up", codes::STS_CA_0004),
            Vec::new(),
        ),
        rule(
            "step-up-unsupported",
            Effect::Deny,
            and(vec![matches.clone(), not(can)]),
            step_duty("unsupported-step-up", codes::STS_CA_0005),
            Vec::new(),
        ),
    ]
}

/// `permitRule()`: let through, within the least of each restriction.
fn permit_rule(matches: Expression, actions: &[Value]) -> Rule {
    let least = |kind: &str, member: &str| {
        let of_kind = actions.iter().filter(|one| is_type(one, kind));
        let given = of_kind.filter_map(|one| js::number(get(one, member)));
        given.filter(|n| *n != 0.0).reduce(f64::min)
    };
    let mut scopes: Option<Vec<String>> = None;
    for one in actions.iter().filter(|one| is_type(one, "restrict-token")) {
        if let Some(Value::Array(_)) = get(one, "scopes") {
            let listed = strings(get(one, "scopes"));
            scopes = Some(match scopes {
                None => listed,
                Some(held) => {
                    let both = held.into_iter();
                    both.filter(|scope| listed.contains(scope)).collect()
                }
            });
        }
    }
    let mut assignments = vec![says(names::ATTR_OUTCOME, "permit")];
    for (id, cap) in [
        (
            names::ATTR_MAX_LIFE,
            least("restrict-token", "maxLifetimeSeconds"),
        ),
        (
            names::ATTR_MAX_AGE,
            least("restrict-session", "maxAgeSeconds"),
        ),
    ] {
        if let Some(cap) = cap {
            let lexical = js::string(Some(&js::json_number(cap)));
            let cap = value(types::INTEGER, &lexical);
            assignments.push(assignment(id, cap));
        }
    }
    if let Some(scopes) = scopes {
        let present = value(types::BOOLEAN, "true");
        assignments.push(assignment(names::ATTR_SCOPES_PRESENT, present));
        if !scopes.is_empty() {
            let bag = bag(types::STRING, &scopes);
            assignments.push(assignment(names::ATTR_SCOPES, bag));
        }
    }
    let duty = duty(names::OBLIGATION, Effect::Permit, assignments);
    rule("match", Effect::Permit, matches, vec![duty], Vec::new())
}

/// `unknownRules()`: what a document that cannot tell does.
fn unknown_rules(
    doc: &Value,
    unknown: &Expression,
    logic: &Logic,
) -> Vec<Rule> {
    match text(get(doc, "onIndeterminate")).as_str() {
        "continue" => Vec::new(),
        "permit" => {
            let permit = vec![says(names::ATTR_OUTCOME, "permit")];
            let duty = duty(names::OBLIGATION, Effect::Permit, permit);
            vec![rule(
                "unknown-permit",
                Effect::Permit,
                unknown.clone(),
                vec![duty],
                Vec::new(),
            )]
        }
        _ => {
            let no_store = string_eq(names::ATTR_SIGNAL_STORE, "unavailable");
            let of = |id: &str, condition: Expression, code| {
                let duties = vec![deny_duty("deny", code)];
                rule(id, Effect::Deny, condition, duties, Vec::new())
            };
            vec![
                of(
                    "unknown-0014",
                    and(vec![unknown.clone(), logic.signal.clone(), no_store]),
                    codes::STS_CA_0014,
                ),
                of(
                    "unknown-0007",
                    and(vec![unknown.clone(), logic.missing.clone()]),
                    codes::STS_CA_0007,
                ),
                of("unknown-0011", unknown.clone(), codes::STS_CA_0011),
            ]
        }
    }
}

/// `statePolicy()`: Deny is unknown, Permit is held, and Permit with the
/// advice is dropped.
fn state_policy(id: &str, index: usize, parts: &Parts) -> PolicyNode {
    let na = vec![says(names::ATTR_OUTCOME, "na")];
    let na = vec![duty(names::ADVICE, Effect::Permit, na)];
    let held = and(vec![not(parts.dropped.clone()), parts.held.clone()]);
    let (unknown, dropped) = (parts.unknown.clone(), parts.dropped.clone());
    let none = Vec::new;
    let rules = vec![
        rule("unknown", Effect::Deny, unknown, none(), none()),
        rule("held", Effect::Permit, held, none(), none()),
        rule("dropped", Effect::Permit, dropped, none(), na),
    ];
    policy_of(&format!("{id}-atom-{index}"), rules)
}

/// `reportFor()`: what a report-only document would have refused.
fn report_for(
    doc: &Value,
    matches: &Expression,
    unknown: &Expression,
    refuses: bool,
) -> Option<PolicyNode> {
    let mode = text(get(doc, "mode"));
    if mode != "report-only" && mode != "audit-only" {
        return None;
    }
    let on_unknown = text(get(doc, "onIndeterminate"));
    let would_unknown = on_unknown != "continue" && on_unknown != "permit";
    let advice = || {
        let mode = vec![says(names::ATTR_MODE, &mode)];
        vec![duty(names::ADVICE, Effect::Permit, mode)]
    };
    let mut rules = Vec::new();
    for (would, id, condition) in [
        (refuses, "would-deny", matches),
        (would_unknown, "would-unknown", unknown),
    ] {
        if would {
            let condition = condition.clone();
            let permit = Effect::Permit;
            rules.push(rule(id, permit, condition, Vec::new(), advice()));
        }
    }
    let id = format!("{}-report", js::string(get(doc, "id")));
    (!rules.is_empty()).then(|| policy_of(&id, rules))
}

/// `prepare(doc)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn prepare(doc: &Value) -> Prepared {
    let listed = |name: &str| {
        let list = get(doc, name).and_then(Value::as_array);
        list.cloned().unwrap_or_default()
    };
    let conditions: Vec<Condition> =
        listed("conditions").iter().map(Condition::read).collect();
    let assignments = side(get(doc, "assignments"), false);
    let exclusions = side(get(doc, "exclusions"), true);
    let parts_of = |of: &[Condition]| -> Vec<Parts> {
        of.iter().map(Condition::parts).collect()
    };
    let (cond, assign, excl) = (
        parts_of(&conditions),
        parts_of(&assignments),
        parts_of(&exclusions),
    );
    let signals = conditions.iter().zip(&cond);
    let signals = signals.filter(|(one, _)| one.kind == "signal.type");
    let signals = signals.map(|(_, parts)| parts.unknown.clone()).collect();
    let any = text(get(doc, "combine")) == "any";
    let logic = document_logic(any, &cond, &assign, &excl, signals);
    let in_force = dates(doc);
    let matches = and(vec![in_force.clone(), logic.matches.clone()]);
    let unknown = and(vec![in_force, logic.unknown.clone()]);

    let id = js::string(get(doc, "id"));
    let all = conditions.iter().chain(&assignments).chain(&exclusions);
    let atoms = all.zip(cond.iter().chain(&assign).chain(&excl));
    let atoms = atoms.enumerate().map(|(index, (one, parts))| Atom {
        kind: one.kind.clone(),
        label: one.label(),
        synthetic: one.synthetic,
        policy: state_policy(&id, index, parts),
    });

    let actions = listed("actions");
    let step = actions.iter().find(|one| is_type(one, "step-up"));
    let revokes = actions.iter().any(|one| is_type(one, "revoke-session"));
    // A document that names no action denies.
    let hard = actions.is_empty()
        || revokes
        || actions.iter().any(|one| is_type(one, "deny"));
    let permits = text(get(doc, "effect")) == "permit";
    let mut rules = match step {
        _ if !permits && hard => {
            let outcome = if revokes { "revoke" } else { "deny" };
            let duties = vec![deny_duty(outcome, codes::STS_CA_0003)];
            let matches = matches.clone();
            let deny = Effect::Deny;
            vec![rule("match", deny, matches, duties, Vec::new())]
        }
        Some(step) => step_rules(&matches, step),
        None => vec![permit_rule(matches.clone(), &actions)],
    };
    rules.extend(unknown_rules(doc, &unknown, &logic));
    let refuses = step.is_some() || (!permits && hard);
    Prepared {
        report: report_for(doc, &matches, &unknown, refuses),
        policy: policy_of(&id, rules),
        atoms: atoms.collect(),
    }
}
