// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A policy rendered as ALFA.

use std::collections::{HashMap, HashSet};

use sts_pdp::js;
use sts_xacml::datatypes::DataTypes;
use sts_xacml::model::{canonical_type, types};
use sts_xacml::policy::{
    Apply, AttributeValue, Designator, Expression, ExpressionHolder,
    PolicyNode, Rule, Target,
};

use super::{
    algorithm_name_of, function_named, mirror, operator_for,
    short_function_name, short_name_for_attribute, tail_name, CATEGORIES,
};
use crate::tree::js_keys;

type Key<'p> = (&'p str, &'p str, &'p str);

/// The attributes a policy reads, each with the name it is written by.
#[derive(Default)]
struct Attributes<'p> {
    names: HashMap<Key<'p>, String>,
    taken: HashSet<String>,
    order: Vec<(String, &'p Designator)>,
}

fn key_of(d: &Designator) -> Key<'_> {
    (&d.category, &d.attribute_id, &d.data_type)
}

impl<'p> Attributes<'p> {
    fn note(&mut self, designator: &'p Designator) {
        let key = key_of(designator);
        if self.names.contains_key(&key) {
            return;
        }
        let base = short_name_for_attribute(&designator.attribute_id);
        let mut name = base.clone();
        let mut n = 2;
        while self.taken.contains(&name) || function_named(&name).is_some() {
            name = format!("{base}{n}");
            n += 1;
        }
        self.names.insert(key, name.clone());
        self.taken.insert(name.clone());
        self.order.push((name, designator));
    }

    fn expression(&mut self, one: &'p Expression) {
        match one {
            Expression::Designator(d) => self.note(d),
            Expression::Apply(a) => {
                a.args.iter().for_each(|arg| self.expression(arg));
            }
            _ => {}
        }
    }

    fn target(&mut self, target: Option<&'p Target>) {
        target
            .into_iter()
            .flat_map(|t| &t.any_of)
            .flat_map(|any| &any.all_of)
            .flat_map(|all| &all.matches)
            .for_each(|m| self.expression(&m.reference));
    }

    fn holders(&mut self, holders: &'p [ExpressionHolder]) {
        holders
            .iter()
            .flat_map(|one| &one.assignments)
            .for_each(|a| self.expression(&a.expression));
    }

    // `walkDesignators()`, in its order: the names depend on it.
    fn policy(&mut self, node: &'p PolicyNode) {
        match node {
            PolicyNode::Policy(p) => {
                self.target(p.target.as_ref());
                self.holders(&p.obligations);
                self.holders(&p.advice);
                for id in js_keys(p.variables.keys()) {
                    self.expression(&p.variables[id]);
                }
                for rule in &p.rules {
                    self.target(rule.target.as_ref());
                    if let Some(condition) = &rule.condition {
                        self.expression(condition);
                    }
                    self.holders(&rule.obligations);
                    self.holders(&rule.advice);
                }
            }
            PolicyNode::PolicySet(s) => {
                self.target(s.target.as_ref());
                self.holders(&s.obligations);
                self.holders(&s.advice);
                s.children.iter().for_each(|child| self.policy(child));
            }
            _ => {}
        }
    }
}

fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

// `/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/`.
fn is_number(text: &str) -> bool {
    let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
    let unsigned =
        |t: &str| -> usize { usize::from(t.starts_with(['+', '-'])) };
    let text = &text[unsigned(text)..];
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(at) => (&text[..at], Some(&text[at + 1..])),
        None => (text, None),
    };
    let whole = match mantissa.split_once('.') {
        Some((before, after)) => {
            digits(before)
                && digits(after)
                && !(before.is_empty() && after.is_empty())
        }
        None => !mantissa.is_empty() && digits(mantissa),
    };
    whole
        && exponent.is_none_or(|e| {
            let e = &e[unsigned(e)..];
            !e.is_empty() && digits(e)
        })
}

fn literal(value: &AttributeValue) -> String {
    let type_uri = canonical_type(&value.type_uri);
    let lexical = &value.lexical;
    match type_uri {
        types::STRING => return quote(lexical),
        types::BOOLEAN => {
            let on = matches!(lexical.as_str(), "true" | "1");
            return on.to_string();
        }
        types::INTEGER | types::DOUBLE if is_number(lexical) => {
            return lexical.clone();
        }
        _ => {}
    }
    let name = DataTypes::standard()
        .get(type_uri)
        .map_or("string", |row| row.name());
    format!("{name}({})", quote(lexical))
}

fn qualifiers(designator: &Designator) -> String {
    let mut parts = Vec::new();
    if designator.must_be_present {
        parts.push("mustbepresent".to_string());
    }
    if let Some(issuer) = &designator.issuer {
        parts.push(format!("issuer={}", quote(issuer)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("[{}]", parts.join(" "))
    }
}

// `text.replace(/\s+/g, ' ')`.
fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_space = false;
    for c in text.chars() {
        let space = js::is_space(c);
        if !space {
            out.push(c);
        } else if !in_space {
            out.push(' ');
        }
        in_space = space;
    }
    out
}

fn identifier(uri: &str) -> String {
    let name = tail_name(uri);
    match name.chars().next() {
        None => "p".to_string(),
        Some(first) if first.is_ascii_digit() => format!("p{name}"),
        Some(_) => name,
    }
}

// `/^[A-Za-z_][A-Za-z0-9_]*$/`.
fn is_word(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

struct Writer<'p> {
    attributes: Attributes<'p>,
}

impl Writer<'_> {
    fn expression(&self, expression: &Expression) -> String {
        match expression {
            Expression::Value(v) => literal(v),
            Expression::Designator(d) => {
                let name = self
                    .attributes
                    .names
                    .get(&key_of(d))
                    .cloned()
                    .unwrap_or_else(|| {
                        short_name_for_attribute(&d.attribute_id)
                    });
                name + &qualifiers(d)
            }
            Expression::VariableRef(id) => format!("${id}"),
            Expression::Function(id) => short_function_name(id),
            Expression::Selector(s) => format!(
                "attributeSelector({}, {}, {})",
                quote(&s.category),
                quote(&s.path),
                quote(&s.data_type)
            ),
            Expression::Apply(a) => self.call(a),
        }
    }

    fn call(&self, apply: &Apply) -> String {
        let args: Vec<String> =
            apply.args.iter().map(|one| self.expression(one)).collect();
        let short = short_function_name(&apply.function_id);
        match (short.as_str(), args.as_slice()) {
            ("and", []) => return "true".to_string(),
            ("or", []) => return "false".to_string(),
            ("and", _) => return format!("({})", args.join(" && ")),
            ("or", _) => return format!("({})", args.join(" || ")),
            ("not", [one]) => return format!("!{one}"),
            _ => {}
        }
        match (operator_for(&apply.function_id), args.as_slice()) {
            (Some(operator), [left, right]) => {
                format!("({left} {operator} {right})")
            }
            _ => format!("{short}({})", args.join(", ")),
        }
    }

    // A Match compares the literal with the attribute; ALFA is read the
    // other way round, so the operator is mirrored.
    fn target(&self, target: Option<&Target>, indent: &str) -> Vec<String> {
        target
            .into_iter()
            .flat_map(|t| &t.any_of)
            .map(|any| {
                let alternatives: Vec<String> = any
                    .all_of
                    .iter()
                    .map(|all| {
                        let terms: Vec<String> = all
                            .matches
                            .iter()
                            .map(|m| {
                                let left = self.expression(&m.reference);
                                let right = self.expression(&m.value);
                                match operator_for(&m.match_id) {
                                    Some(symbol) => format!(
                                        "{left} {} {right}",
                                        mirror(symbol)
                                    ),
                                    None => format!(
                                        "{}({right}, {left})",
                                        short_function_name(&m.match_id)
                                    ),
                                }
                            })
                            .collect();
                        terms.join(" and ")
                    })
                    .collect();
                format!("{indent}target clause {}", alternatives.join(" or "))
            })
            .collect()
    }

    fn holders(
        &self,
        holders: &[ExpressionHolder],
        indent: &str,
        keyword: &str,
    ) -> Vec<String> {
        ["Permit", "Deny"]
            .into_iter()
            .filter_map(|effect| {
                let body: Vec<String> = holders
                    .iter()
                    .filter(|one| (one.on == "Deny") == (effect == "Deny"))
                    .map(|one| self.holder(one, indent, keyword))
                    .collect();
                (!body.is_empty()).then(|| {
                    format!(
                        "{indent}on {} {{\n{}\n{indent}}}",
                        effect.to_lowercase(),
                        body.join("\n")
                    )
                })
            })
            .collect()
    }

    fn holder(
        &self,
        holder: &ExpressionHolder,
        indent: &str,
        keyword: &str,
    ) -> String {
        let assignments: Vec<String> = holder
            .assignments
            .iter()
            .map(|one| {
                let name = if is_word(&one.attribute_id) {
                    one.attribute_id.clone()
                } else {
                    quote(&one.attribute_id)
                };
                format!(
                    "{indent}        {name} = {}",
                    self.expression(&one.expression)
                )
            })
            .collect();
        let head = format!("{indent}    {keyword} {}", quote(&holder.id));
        if assignments.is_empty() {
            format!("{head} {{ }}")
        } else {
            format!("{head} {{\n{}\n{indent}    }}", assignments.join("\n"))
        }
    }

    fn rule(&self, rule: &Rule, indent: &str) -> String {
        let inner = format!("{indent}    ");
        let mut lines =
            vec![format!("{indent}rule {} {{", identifier(&rule.id))];
        if !rule.description.is_empty() {
            let said = quote(&one_line(&rule.description));
            lines.push(format!("{inner}description = {said}"));
        }
        let effect = rule.effect.as_str().to_lowercase();
        lines.push(format!("{inner}{effect}"));
        lines.extend(self.target(rule.target.as_ref(), &inner));
        if let Some(condition) = &rule.condition {
            let said = self.expression(condition);
            lines.push(format!("{inner}condition {said}"));
        }
        lines.extend(self.holders(&rule.obligations, &inner, "obligation"));
        lines.extend(self.holders(&rule.advice, &inner, "advice"));
        lines.push(format!("{indent}}}"));
        lines.join("\n")
    }

    fn policy(&self, node: &PolicyNode, indent: &str) -> String {
        let inner = format!("{indent}    ");
        let (keyword, id, version, description, algorithm, target) = match node
        {
            PolicyNode::Policy(p) => (
                "policy",
                &p.id,
                &p.version,
                &p.description,
                &p.combining_alg_id,
                &p.target,
            ),
            PolicyNode::PolicySet(s) => (
                "policyset",
                &s.id,
                &s.version,
                &s.description,
                &s.combining_alg_id,
                &s.target,
            ),
            PolicyNode::PolicyIdReference { reference, .. } => {
                return reference_line("PolicyIdReference", reference, indent);
            }
            PolicyNode::PolicySetIdReference { reference, .. } => {
                return reference_line(
                    "PolicySetIdReference",
                    reference,
                    indent,
                );
            }
        };
        let version = if version.is_empty() { "1.0" } else { version };
        let mut lines = vec![
            format!("{indent}{keyword} {} {{", identifier(id)),
            format!("{inner}id = {}", quote(id)),
            format!("{inner}version = {}", quote(version)),
        ];
        if !description.is_empty() {
            let said = quote(&one_line(description));
            lines.push(format!("{inner}description = {said}"));
        }
        let named = algorithm_name_of(algorithm);
        lines.push(format!(
            "{inner}apply {}",
            named.unwrap_or("denyUnlessPermit")
        ));
        if named.is_none() {
            lines.push(format!(
                "{inner}// The original combining algorithm was {algorithm}, \
                 which has no ALFA name."
            ));
        }
        lines.extend(self.target(target.as_ref(), &inner));
        let (obligations, advice) = match node {
            PolicyNode::PolicySet(s) => {
                lines.extend(s.children.iter().map(|c| self.policy(c, &inner)));
                (&s.obligations, &s.advice)
            }
            PolicyNode::Policy(p) => {
                for id in js_keys(p.variables.keys()) {
                    let said = self.expression(&p.variables[id]);
                    lines.push(format!("{inner}${id} = {said}"));
                }
                lines.extend(p.rules.iter().map(|r| self.rule(r, &inner)));
                (&p.obligations, &p.advice)
            }
            _ => return lines.join("\n"),
        };
        lines.extend(self.holders(obligations, &inner, "obligation"));
        lines.extend(self.holders(advice, &inner, "advice"));
        lines.push(format!("{indent}}}"));
        lines.join("\n")
    }
}

fn reference_line(kind: &str, reference: &str, indent: &str) -> String {
    format!(
        "{indent}// {kind} {reference} — a reference, which ALFA resolves by \
         name at compile time and this dialect does not follow."
    )
}

/// `write()`: the policy as one ALFA document, its attributes declared
/// before it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn write(policy: &PolicyNode) -> String {
    let mut attributes = Attributes::default();
    attributes.policy(policy);
    let declarations: Vec<String> = attributes
        .order
        .iter()
        .map(|(name, one)| {
            let category = CATEGORIES
                .iter()
                .find(|(_, uri)| *uri == one.category)
                .map_or_else(|| quote(&one.category), |(n, _)| n.to_string());
            let type_name = DataTypes::standard()
                .get(&one.data_type)
                .map_or("string", |row| row.name());
            format!(
                "    attribute {name} {{\n        category = {category}\n        \
                 id = {}\n        type = {type_name}\n    }}",
                quote(&one.attribute_id)
            )
        })
        .collect();
    let writer = Writer { attributes };
    let body = writer.policy(policy, "    ");
    let head = if declarations.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", declarations.join("\n"))
    };
    format!("namespace stsMock {{\n{head}{body}\n}}\n")
}
