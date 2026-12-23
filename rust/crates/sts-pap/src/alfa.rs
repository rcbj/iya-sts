// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ALFA, the textual form of a XACML policy (`xacml/xacml_alfa.ts`): the
//! names both halves use. [`write()`] renders a policy and [`parse()`] reads
//! one; what is read is validated by the repository when it is written, as
//! a document from anywhere else is.

mod parse;
mod write;

use std::collections::HashMap;
use std::sync::LazyLock;

use sts_xacml::datatypes::DataTypes;
use sts_xacml::functions::FunctionLibrary;
use sts_xacml::model::{category, policy_alg, rule_alg, types};

pub use parse::parse;
pub use write::write;

const F1: &str = "urn:oasis:names:tc:xacml:1.0:function:";
const F3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

/// `CATEGORY_NAMES`.
const CATEGORIES: [(&str, &str); 8] = [
    ("subjectCat", category::ACCESS_SUBJECT),
    ("resourceCat", category::RESOURCE),
    ("actionCat", category::ACTION),
    ("environmentCat", category::ENVIRONMENT),
    ("recipientSubjectCat", category::RECIPIENT_SUBJECT),
    ("intermediarySubjectCat", category::INTERMEDIARY_SUBJECT),
    ("codebaseCat", category::CODEBASE),
    ("requestingMachineCat", category::REQUESTING_MACHINE),
];

/// `ALGORITHM_NAMES`: the name, the rule-combining algorithm and the
/// policy-combining one. Only-one-applicable combines policies alone.
const ALGORITHMS: [(&str, Option<&str>, &str); 8] = [
    (
        "denyOverrides",
        Some(rule_alg::DENY_OVERRIDES),
        policy_alg::DENY_OVERRIDES,
    ),
    (
        "permitOverrides",
        Some(rule_alg::PERMIT_OVERRIDES),
        policy_alg::PERMIT_OVERRIDES,
    ),
    (
        "orderedDenyOverrides",
        Some(rule_alg::ORDERED_DENY_OVERRIDES),
        policy_alg::ORDERED_DENY_OVERRIDES,
    ),
    (
        "orderedPermitOverrides",
        Some(rule_alg::ORDERED_PERMIT_OVERRIDES),
        policy_alg::ORDERED_PERMIT_OVERRIDES,
    ),
    (
        "denyUnlessPermit",
        Some(rule_alg::DENY_UNLESS_PERMIT),
        policy_alg::DENY_UNLESS_PERMIT,
    ),
    (
        "permitUnlessDeny",
        Some(rule_alg::PERMIT_UNLESS_DENY),
        policy_alg::PERMIT_UNLESS_DENY,
    ),
    (
        "firstApplicable",
        Some(rule_alg::FIRST_APPLICABLE),
        policy_alg::FIRST_APPLICABLE,
    ),
    ("onlyOneApplicable", None, policy_alg::ONLY_ONE_APPLICABLE),
];

const OPERATORS: [(&str, &str); 5] = [
    ("==", "-equal"),
    (">=", "-greater-than-or-equal"),
    ("<=", "-less-than-or-equal"),
    (">", "-greater-than"),
    ("<", "-less-than"),
];

/// `functionByShortName`: a 3.0 function takes a name two share.
static FUNCTIONS: LazyLock<HashMap<String, &'static str>> =
    LazyLock::new(|| {
        let mut out = HashMap::new();
        for uri in FunctionLibrary::standard().names() {
            let name = short_function_name(uri);
            if uri.contains(":3.0:") || !out.contains_key(&name) {
                out.insert(name, uri);
            }
        }
        out
    });

fn function_named(name: &str) -> Option<&'static str> {
    FUNCTIONS.get(name).copied()
}

// `text.replace(/[<marks>]([<letter>])/g, upper)`.
fn camel(
    text: &str,
    is_mark: impl Fn(char) -> bool,
    takes: impl Fn(char) -> bool,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match chars.peek().copied() {
            Some(after) if is_mark(c) && takes(after) => {
                out.push(after.to_ascii_uppercase());
                chars.next();
            }
            _ => out.push(c),
        }
    }
    out
}

// What follows the last `:function:` of a function's identifier.
fn function_tail(uri: &str) -> &str {
    let mark = ":function:";
    uri.rfind(mark).map_or(uri, |at| &uri[at + mark.len()..])
}

/// `shortFunctionName()`. A hot path (once a node), so it carries no span
/// (the logging rule's exemption).
pub fn short_function_name(uri: &str) -> String {
    camel(
        function_tail(uri),
        |c| c == '-',
        |c| c.is_ascii_lowercase() || c.is_ascii_digit(),
    )
}

// The last part of a URI as a name: `role-name` is `roleName`.
fn tail_name(uri: &str) -> String {
    let tail = uri.rsplit(':').next().unwrap_or("");
    let tail = tail.rsplit('/').next().unwrap_or("");
    camel(
        tail,
        |c| matches!(c, '-' | '_' | '.'),
        |c| c.is_ascii_alphanumeric(),
    )
    .chars()
    .filter(char::is_ascii_alphanumeric)
    .collect()
}

/// `shortNameForAttribute()`. A hot path, as [`short_function_name`].
pub fn short_name_for_attribute(attribute_id: &str) -> String {
    let name = tail_name(attribute_id);
    match name.chars().next() {
        None => "attr".to_string(),
        Some(first) if first.is_ascii_digit() => format!("a{name}"),
        Some(first) => {
            format!("{}{}", first.to_ascii_lowercase(), &name[1..])
        }
    }
}

/// `algorithmNameOf()`: an older identifier is named by what it ends with.
#[tracing::instrument(level = "debug")]
pub fn algorithm_name_of(uri: &str) -> Option<&'static str> {
    let exact = ALGORITHMS
        .iter()
        .find(|(_, rule, policy)| *rule == Some(uri) || *policy == uri);
    let suffix = uri.rsplit(':').next().unwrap_or("");
    let named = camel(suffix, |c| c == '-', |c| c.is_ascii_lowercase());
    exact
        .or_else(|| ALGORITHMS.iter().find(|(name, _, _)| *name == named))
        .map(|(name, _, _)| *name)
}

/// `algorithmUriOf()`.
#[tracing::instrument(level = "debug")]
pub fn algorithm_uri_of(name: &str, for_set: bool) -> Option<&'static str> {
    let (_, rule, policy) =
        ALGORITHMS.iter().find(|(known, _, _)| *known == name)?;
    if for_set {
        Some(policy)
    } else {
        *rule
    }
}

// `operatorFor()`: the operator a function is written as.
fn operator_for(function_id: &str) -> Option<&'static str> {
    let short = function_tail(function_id);
    OPERATORS
        .iter()
        .filter(|(_, suffix)| short.ends_with(suffix))
        .max_by_key(|(_, suffix)| suffix.len())
        .map(|(symbol, _)| *symbol)
}

// `functionForOperator()`: the function an operator is at a datatype.
fn function_for_operator(symbol: &str, type_uri: &str) -> Option<String> {
    let (_, suffix) = OPERATORS.iter().find(|(known, _)| *known == symbol)?;
    let row = DataTypes::standard().get(type_uri)?;
    let duration = matches!(
        type_uri,
        types::DAYTIME_DURATION | types::YEARMONTH_DURATION
    );
    let base = if duration && *suffix == "-equal" {
        F3
    } else {
        F1
    };
    let uri = format!("{base}{}{suffix}", row.name());
    FunctionLibrary::standard().get(&uri).map(|_| uri)
}

// `mirrorOperator()`: a Match takes the value first.
fn mirror(symbol: &str) -> &str {
    match symbol {
        ">" => "<",
        "<" => ">",
        ">=" => "<=",
        "<=" => ">=",
        other => other,
    }
}
