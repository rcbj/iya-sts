// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE POLICY EDITOR (`xacml/xacml_editor.ts`): a policy as rows, what may
//! be added at each of them, and the one function that changes a tree.
//!
//! **An edit is made to a copy and never saved here**: the caller writes
//! the result through the repository, which parses and validates it, so an
//! edit that leaves a policy invalid changes nothing.
//!
//! **A path that is not an expression cannot be replaced by one**: the
//! kind of a node is told from where it is, and each action says what it
//! edits.

use serde_json::{json, Map, Value as Json};
use sts_pdp::js;
use sts_xacml::datatypes::DataTypes;
use sts_xacml::functions::{FunctionDef, FunctionLibrary, ParamKind};
use sts_xacml::model::{
    attribute, canonical_type, category, policy_alg, rule_alg, types,
};

use crate::surface;
use crate::tree::js_keys;

type Object = Map<String, Json>;

const F1: &str = "urn:oasis:names:tc:xacml:1.0:function:";

const COMMON_TYPES: [&str; 8] = [
    types::STRING,
    types::BOOLEAN,
    types::INTEGER,
    types::DOUBLE,
    types::ANYURI,
    types::DATE,
    types::DATETIME,
    types::TIME,
];

/// The members whose items are one kind of node.
const PARAMETER_GROUPS: [(&str, &str); 3] = [
    ("ruleCombinerParameters", "RuleCombinerParameters"),
    ("policyCombinerParameters", "PolicyCombinerParameters"),
    ("policySetCombinerParameters", "PolicySetCombinerParameters"),
];

fn items<'j>(node: &'j Json, key: &str) -> &'j [Json] {
    node.get(key)
        .and_then(Json::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn say(node: &Json, key: &str) -> String {
    js::string(node.get(key))
}

fn kind_of(node: &Json) -> &str {
    node.get("kind").and_then(Json::as_str).unwrap_or("")
}

fn segments_of(path: &str) -> Vec<&str> {
    path.split('.').filter(|one| !one.is_empty()).collect()
}

fn index_of(segment: &str) -> Option<usize> {
    segment
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| segment.parse().ok())
        .flatten()
}

// One step down the tree: an array's index or an object's own member.
fn step<'j>(node: &'j Json, segment: &str) -> Option<&'j Json> {
    match node {
        Json::Array(list) => list.get(index_of(segment)?),
        Json::Object(held) => held.get(segment),
        _ => None,
    }
}

fn step_mut<'j>(node: &'j mut Json, segment: &str) -> Option<&'j mut Json> {
    match node {
        Json::Array(list) => list.get_mut(index_of(segment)?),
        Json::Object(held) => held.get_mut(segment),
        _ => None,
    }
}

fn descend<'j>(
    policy: &'j mut Json,
    segments: &[&str],
) -> Option<&'j mut Json> {
    segments
        .iter()
        .try_fold(policy, |node, segment| step_mut(node, segment))
}

/// `nodeAt()`: the node a path names, or nothing.
#[tracing::instrument(level = "debug", skip(policy))]
pub fn node_at<'j>(policy: &'j Json, path: &str) -> Option<&'j Json> {
    segments_of(path)
        .iter()
        .try_fold(policy, |node, segment| step(node, segment))
        .filter(|node| !node.is_null())
}

/// `kindAt()`: what a node is, from where it is.
#[tracing::instrument(level = "debug", skip(node))]
pub fn kind_at(path: &str, node: Option<&Json>) -> &'static str {
    match node.map(kind_of) {
        Some("PolicySet") => return "policySet",
        Some("PolicyIdReference" | "PolicySetIdReference") => {
            return "reference"
        }
        _ => {}
    }
    let segments = segments_of(path);
    let Some(last) = segments.last() else {
        return "policy";
    };
    match *last {
        "target" => return "target",
        "condition" | "expression" => return "expression",
        _ => {}
    }
    let previous = segments
        .len()
        .checked_sub(2)
        .and_then(|at| segments.get(at))
        .copied()
        .unwrap_or("");
    match previous {
        "rules" => "rule",
        "anyOf" => "anyOf",
        "allOf" => "allOf",
        "matches" => "match",
        "args" => "expression",
        "obligations" | "advice" => "obligation",
        "assignments" => "assignment",
        "variables" => "variable",
        "children" => "policy",
        "combinerParameters" | "parameters" => "combinerParameter",
        "ruleCombinerParameters"
        | "policyCombinerParameters"
        | "policySetCombinerParameters" => "combinerParameterGroup",
        _ => "unknown",
    }
}

fn is_document(node: &Json) -> bool {
    matches!(kind_of(node), "Policy" | "PolicySet")
}

fn is_policy_set(node: &Json) -> bool {
    kind_of(node) == "PolicySet"
}

// How many of a path's segments lead to the policy that encloses it.
fn enclosing_length(policy: &Json, segments: &[&str]) -> usize {
    let mut node = policy;
    let mut found = 0;
    for (at, segment) in segments.iter().enumerate() {
        let Some(next) = step(node, segment) else {
            break;
        };
        node = next;
        if is_document(node) {
            found = at + 1;
        }
    }
    found
}

/// `enclosingPolicy()`: the policy or policy set a path is inside.
#[tracing::instrument(level = "debug", skip(policy))]
pub fn enclosing_policy<'j>(policy: &'j Json, path: &str) -> &'j Json {
    let segments = segments_of(path);
    let length = enclosing_length(policy, &segments);
    segments[..length]
        .iter()
        .try_fold(policy, |node, segment| step(node, segment))
        .unwrap_or(policy)
}

// ---------------------------------------------------------------------------
// The menus.
// ---------------------------------------------------------------------------

/// `shortName()`: a function's name without its namespace. A hot path (once
/// a node), so it carries no span (the logging rule's exemption).
pub fn short_name(uri: &str) -> &str {
    let Some(rest) = uri.strip_prefix("urn:oasis:names:tc:xacml:") else {
        return uri;
    };
    match rest.split_once(':') {
        Some((version, name))
            if !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_digit() || b == b'.') =>
        {
            name.strip_prefix("function:").unwrap_or(uri)
        }
        _ => uri,
    }
}

/// `shortType()`: a datatype's name. A hot path, as [`short_name`].
pub fn short_type(uri: Option<&str>) -> String {
    let Some(uri) = uri.filter(|u| !u.is_empty()) else {
        return "any".to_string();
    };
    match DataTypes::standard().get(uri) {
        Some(row) => row.name().to_string(),
        None => uri.to_string(),
    }
}

/// `categoryLabel()`. A hot path, as [`short_name`].
pub fn category_label(uri: &str) -> String {
    surface::rows("categories")
        .iter()
        .find(|one| one["uri"] == uri)
        .map(|one| say(one, "label"))
        .unwrap_or_else(|| uri.to_string())
}

/// `shortAlgorithm()`. A hot path, as [`short_name`].
pub fn short_algorithm(uri: &str) -> &str {
    let mark = "combining-algorithm:";
    let short = uri.rfind(mark).map_or(uri, |at| &uri[at + mark.len()..]);
    if short.is_empty() {
        "?"
    } else {
        short
    }
}

/// `matchFunctions()`: the functions a Match may name, `[{ uri, label }]`.
#[tracing::instrument(level = "debug")]
pub fn match_functions() -> Vec<Json> {
    let library = FunctionLibrary::standard();
    library
        .names()
        .into_iter()
        .filter(|uri| library.get(uri).is_some_and(compares_two_values))
        .map(|uri| json!({ "uri": uri, "label": short_name(uri) }))
        .collect()
}

fn compares_two_values(definition: &FunctionDef) -> bool {
    let signature = &definition.signature;
    let returned = signature.returns.type_uri.as_deref().unwrap_or("");
    signature.variadic.is_none()
        && canonical_type(returned) == types::BOOLEAN
        && signature.args.len() == 2
        && signature
            .args
            .iter()
            .all(|a| matches!(a.kind, ParamKind::Primitive))
}

/// `applyFunctions()`: every function, with how many arguments it takes and
/// what it returns.
#[tracing::instrument(level = "debug")]
pub fn apply_functions() -> Vec<Json> {
    let library = FunctionLibrary::standard();
    library
        .names()
        .into_iter()
        .filter_map(|uri| {
            let signature = &library.get(uri)?.signature;
            let arity = if signature.variadic.is_some() {
                json!("any")
            } else {
                json!(signature.args.len())
            };
            Some(json!({
                "uri": uri, "label": short_name(uri), "arity": arity,
                "returns": short_type(signature.returns.type_uri.as_deref()),
            }))
        })
        .collect()
}

/// `typeMenu()`: the common datatypes, then the rest by URI.
#[tracing::instrument(level = "debug")]
pub fn type_menu() -> Vec<Json> {
    let mut rest: Vec<&str> = DataTypes::standard()
        .all()
        .map(|row| row.uri())
        .filter(|uri| !COMMON_TYPES.contains(uri))
        .collect();
    rest.sort_unstable();
    COMMON_TYPES
        .into_iter()
        .chain(rest)
        .map(|uri| json!({ "uri": uri, "label": short_type(Some(uri)) }))
        .collect()
}

/// `algorithmMenuFor()`: the combining algorithms a policy, or a set, may
/// name.
#[tracing::instrument(level = "debug", skip_all)]
pub fn algorithm_menu_for(node: &Json) -> &'static [Json] {
    surface::rows(if is_policy_set(node) {
        "policyAlgorithms"
    } else {
        "ruleAlgorithms"
    })
}

/// `describeExpression()`: an expression in a few words.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe_expression(expression: &Json) -> String {
    if !js::truthy(Some(expression)) {
        return "nothing".to_string();
    }
    let place = || category_label(&say(expression, "category"));
    match kind_of(expression) {
        "value" => format!(
            "\"{}\" ({})",
            say(expression, "lexical"),
            short_type(expression["type"].as_str())
        ),
        "designator" => {
            format!("{} from {}", say(expression, "attributeId"), place())
        }
        "selector" => format!("{} in {}", say(expression, "path"), place()),
        "variableRef" => format!("${}", say(expression, "variableId")),
        "function" => format!(
            "{} (as a value)",
            short_name(&say(expression, "functionId"))
        ),
        "apply" => format!(
            "{}({})",
            short_name(&say(expression, "functionId")),
            items(expression, "args").len()
        ),
        _ => say(expression, "kind"),
    }
}

/// `variablesInScope()`: the variables an expression at a path may name,
/// `[{ id, detail }]`.
#[tracing::instrument(level = "debug", skip(policy))]
pub fn variables_in_scope(policy: &Json, path: &str) -> Vec<Json> {
    let Some(held) = enclosing_policy(policy, path)["variables"].as_object()
    else {
        return Vec::new();
    };
    let mut ids: Vec<&String> = held.keys().collect();
    ids.sort_by(|a, b| sts_xacml::datatypes::utf16_order(a, b));
    ids.into_iter()
        .map(|id| json!({ "id": id, "detail": describe_expression(&held[id]) }))
        .collect()
}

/// `optionsAt()`: what may be added at a path, and whether the node there
/// may be removed.
#[tracing::instrument(level = "debug", skip(policy))]
pub fn options_at(policy: &Json, path: &str) -> Json {
    let Some(node) = node_at(policy, path) else {
        return json!({ "kind": "unknown", "additions": [],
                       "removable": false });
    };
    let kind = kind_at(path, Some(node));
    let mut additions: Vec<Json> = surface::table("additions")[kind]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut without = |action: &str| {
        additions.retain(|one| one["action"] != action);
    };
    if kind == "rule" && js::truthy(node.get("condition")) {
        without("add-condition");
    }
    if matches!(kind, "expression" | "variable") {
        if variables_in_scope(policy, path).is_empty() {
            without("set-expression-variable");
        }
        if kind_of(node) == "apply" {
            additions.push(json!({
                "action": "add-argument", "label": "Argument",
                "help": "Another argument to this function.",
            }));
        }
    }
    json!({ "kind": kind, "additions": additions,
            "removable": !path.is_empty() && kind != "target" })
}

// ---------------------------------------------------------------------------
// The edit.
// ---------------------------------------------------------------------------

/// What an edit did, or why it was not made. Both are Node's sentences.
pub type Edited = Result<String, String>;

fn done(what: impl Into<String>) -> Edited {
    Ok(what.into())
}

fn no(why: impl Into<String>) -> Edited {
    Err(why.into())
}

/// What the form sent: every member of the body, as JavaScript reads it.
struct Given<'b>(&'b Json);

impl Given<'_> {
    fn raw(&self, key: &str) -> Option<&Json> {
        self.0.get(key)
    }
    // `given.key` where it is truthy, as text.
    fn truthy(&self, key: &str) -> Option<String> {
        let value = self.raw(key);
        js::truthy(value).then(|| js::string(value))
    }
    // `given.key` where it is not undefined, as text.
    fn stated(&self, key: &str) -> Option<String> {
        self.raw(key).map(|v| js::string(Some(v)))
    }
    // `String(given.key || '').trim()`.
    fn trimmed(&self, key: &str) -> String {
        js::trim(&js::text(self.raw(key))).to_string()
    }
    fn or(&self, key: &str, fallback: &str) -> String {
        self.truthy(key).unwrap_or_else(|| fallback.to_string())
    }
    // `flagOf(given.key, current)`.
    fn flag(&self, key: &str, current: Option<&Json>) -> bool {
        match self.raw(key) {
            None | Some(Json::Null) => js::truthy(current),
            Some(Json::String(s)) if s.is_empty() => js::truthy(current),
            Some(Json::String(s)) => matches!(s.as_str(), "true" | "on" | "1"),
            other => js::is_true(other),
        }
    }
    // The Effect a new rule or obligation takes.
    fn effect(&self, key: &str) -> &'static str {
        if self.raw(key) == Some(&json!("Deny")) {
            "Deny"
        } else {
            "Permit"
        }
    }
}

// `String(text) || null`.
fn or_null(text: String) -> Json {
    if text.is_empty() {
        Json::Null
    } else {
        Json::String(text)
    }
}

fn definition_of(uri: &str) -> Option<&'static FunctionDef> {
    FunctionLibrary::standard().get(uri)
}

fn no_function(uri: &str) -> String {
    format!("There is no function \"{uri}\".")
}

// `lexicalRefusal()`: why a value is not one of its type. An XPath is
// carried as it is written.
fn lexical_refusal(type_uri: &str, lexical: &str) -> Result<(), String> {
    if canonical_type(type_uri) == types::XPATH_EXPRESSION {
        return Ok(());
    }
    DataTypes::standard()
        .parse(type_uri, lexical)
        .map(|_| ())
        .map_err(|e| e.message)
}

// `checkVariableId()`: a dot would make a path nothing can name.
fn check_variable_id(id: &str) -> Result<(), String> {
    if !id.contains('.') {
        return Ok(());
    }
    Err(format!(
        "A variable name may not contain a dot in this editor. XACML allows \
         one; this page addresses a node by a dotted path, so \"{id}\" would \
         produce a row that cannot be edited or removed. The document itself \
         would be valid — which is why this is refused here rather than by \
         the validator."
    ))
}

// Adds to a member that is a list, made one where it is not; the item is
// made from how many are there.
fn push(node: &mut Object, key: &str, item: impl FnOnce(usize) -> Json) {
    let slot = node.entry(key.to_string()).or_insert(Json::Null);
    if !slot.is_array() {
        *slot = json!([]);
    }
    if let Json::Array(list) = slot {
        let made = item(list.len());
        list.push(made);
    }
}

fn set(node: &mut Object, key: &str, value: Json) {
    node.insert(key.to_string(), value);
}

fn new_match(given: &Given<'_>) -> Json {
    let match_id = given.or("matchId", &format!("{F1}string-equal"));
    let type_uri = definition_of(&match_id)
        .filter(|d| d.signature.args.len() == 2)
        .map_or(Some(types::STRING.to_string()), |d| {
            d.signature.args[0].type_uri.clone()
        })
        .unwrap_or_default();
    json!({
        "matchId": match_id,
        "value": { "kind": "value", "type": type_uri,
                   "lexical": given.stated("value").unwrap_or_default() },
        "reference": {
            "kind": "designator",
            "category": given.or("category", category::ACCESS_SUBJECT),
            "attributeId": given.or("attributeId", attribute::SUBJECT_ID),
            "dataType": type_uri, "issuer": null, "mustBePresent": false,
        },
    })
}

fn employee_type(data_type: &str) -> Json {
    json!({ "kind": "designator", "category": category::ACCESS_SUBJECT,
            "attributeId": "employeeType", "dataType": data_type,
            "issuer": null, "mustBePresent": false })
}

fn empty_text() -> Json {
    json!({ "kind": "value", "type": types::STRING, "lexical": "" })
}

// `newExpression()`: what one of the `set-expression-*` actions puts there.
fn new_expression(
    action: &str,
    given: &Given<'_>,
    in_scope: &[Json],
) -> Result<Json, String> {
    match action {
        "set-expression-value" => Ok(json!({
            "kind": "value", "type": given.or("type", types::STRING),
            "lexical": given.or("lexical", ""),
        })),
        "set-expression-designator" => Ok(json!({
            "kind": "designator",
            "category": given.or("category", category::ACCESS_SUBJECT),
            "attributeId": given.or("attributeId", "employeeType"),
            "dataType": given.or("dataType", types::STRING),
            "issuer": null, "mustBePresent": false,
        })),
        "set-expression-selector" => Ok(json!({
            "kind": "selector",
            "category": given.or("category", category::RESOURCE),
            "path": given.or("path", "//*"),
            "dataType": given.or("dataType", types::STRING),
            "contextSelectorId": null, "namespaces": null,
            "mustBePresent": false,
        })),
        "set-expression-function" => {
            let named = given.or("functionId", &format!("{F1}string-equal"));
            if definition_of(&named).is_none() {
                return Err(no_function(&named));
            }
            Ok(json!({ "kind": "function", "functionId": named }))
        }
        "set-expression-variable" => {
            let first = in_scope.first().map(|one| say(one, "id"));
            let chosen = given.or("variableId", first.as_deref().unwrap_or(""));
            if chosen.is_empty() {
                return Err("This policy defines no variables, so there is \
                            nothing for a VariableReference to name. Add a \
                            variable definition to the policy first."
                    .to_string());
            }
            if !in_scope.iter().any(|one| one["id"] == chosen.as_str()) {
                return Err(format!(
                    "This policy defines no ${chosen}. A VariableReference \
                     may only name a VariableDefinition on the SAME policy — \
                     section 5.24 — and the document would not load."
                ));
            }
            Ok(json!({ "kind": "variableRef", "variableId": chosen }))
        }
        _ => {
            let id = given.or("functionId", &format!("{F1}string-equal"));
            let Some(definition) = definition_of(&id) else {
                return Err(no_function(&id));
            };
            let args: Vec<Json> = definition
                .signature
                .args
                .iter()
                .map(|parameter| {
                    let type_uri = parameter
                        .type_uri
                        .as_deref()
                        .filter(|t| !t.is_empty())
                        .unwrap_or(types::STRING);
                    match parameter.kind {
                        ParamKind::Bag => employee_type(type_uri),
                        ParamKind::Function => {
                            let name = if id.ends_with(":map") {
                                "string-normalize-to-lower-case"
                            } else {
                                "string-equal"
                            };
                            json!({ "kind": "function",
                                    "functionId": format!("{F1}{name}") })
                        }
                        _ => json!({ "kind": "value", "type": type_uri,
                                     "lexical": "" }),
                    }
                })
                .collect();
            Ok(json!({ "kind": "apply", "functionId": id, "args": args }))
        }
    }
}

// `renameVariableReferences()`: every reference in the policy, counted.
fn rename_references(holder: &mut Json, from: &str, to: &str) -> usize {
    fn walk(node: Option<&mut Json>, from: &str, to: &str) -> usize {
        let Some(node) = node else {
            return 0;
        };
        match kind_of(node) {
            "variableRef" if node["variableId"] == from => {
                node["variableId"] = json!(to);
                1
            }
            "apply" => each(node, "args", |arg| walk(Some(arg), from, to)),
            _ => 0,
        }
    }
    fn each(
        node: &mut Json,
        key: &str,
        mut f: impl FnMut(&mut Json) -> usize,
    ) -> usize {
        node.get_mut(key)
            .and_then(Json::as_array_mut)
            .map(|list| list.iter_mut().map(&mut f).sum())
            .unwrap_or(0)
    }
    fn holders(node: &mut Json, from: &str, to: &str) -> usize {
        ["obligations", "advice"]
            .into_iter()
            .map(|key| {
                each(node, key, |one| {
                    each(one, "assignments", |assignment| {
                        walk(assignment.get_mut("expression"), from, to)
                    })
                })
            })
            .sum()
    }
    let defined: usize = holder
        .get_mut("variables")
        .and_then(Json::as_object_mut)
        .map(|held| {
            held.values_mut().map(|one| walk(Some(one), from, to)).sum()
        })
        .unwrap_or(0);
    let ruled = each(holder, "rules", |rule| {
        walk(rule.get_mut("condition"), from, to) + holders(rule, from, to)
    });
    defined + ruled + holders(holder, from, to)
}

/// `applyEdit()`: one edit, made to `policy` in place. The caller holds a
/// copy: an edit that is refused may leave this one half changed.
#[tracing::instrument(level = "debug", skip(policy, body))]
pub fn apply_edit(
    policy: &mut Json,
    path: &str,
    action: &str,
    body: &Json,
) -> Edited {
    let given = Given(body);
    let Some(node) = node_at(policy, path) else {
        return no("That part of the policy is not there any more. The \
                   document changed since the page was drawn — reload and \
                   try again.");
    };
    let kind = kind_at(path, Some(node));
    for field in ["effect", "on"] {
        let asked = given.raw(field);
        let absent = matches!(asked, None | Some(Json::Null))
            || asked == Some(&json!(""));
        let known =
            asked == Some(&json!("Permit")) || asked == Some(&json!("Deny"));
        if !absent && !known {
            return no(format!(
                "\"{field}\" is \"{}\", which is not an XACML Effect. It is \
                 Permit or Deny, spelt exactly so.",
                js::string(asked)
            ));
        }
    }
    let segments = segments_of(path);
    match action {
        "remove" => return remove(policy, &segments),
        "edit-variable" => return rename_variable(policy, &segments, &given),
        "set-expression-apply"
        | "set-expression-value"
        | "set-expression-designator"
        | "set-expression-selector"
        | "set-expression-function"
        | "set-expression-variable" => {
            if segments.is_empty() {
                return no("That path is the policy itself, which is not an \
                           expression — point the edit at an expression \
                           inside the document.");
            }
            if !matches!(kind, "expression" | "variable") {
                return no("That path is not an expression. These actions \
                           replace an expression, and a Match, a rule or a \
                           target is edited by its own action.");
            }
            let scope = variables_in_scope(policy, path);
            let replacement = new_expression(action, &given, &scope)?;
            if let Some(slot) = descend(policy, &segments) {
                *slot = replacement;
            }
            return done("Expression replaced.");
        }
        _ => {}
    }
    // Node sets a member of whatever the path names. A list keeps one that
    // no document is written from; a text or a number throws.
    let Some(place) = descend(policy, &segments) else {
        return no("That part of the policy is not there any more. The \
                   document changed since the page was drawn — reload and \
                   try again.");
    };
    let is_list = place.is_array();
    match place {
        Json::Object(node) => edit_node(node, kind, action, &given),
        _ => {
            let mut scratch = Object::new();
            let edited = edit_node(&mut scratch, kind, action, &given)?;
            if is_list || scratch.is_empty() {
                return done(edited);
            }
            no(
                "That path is a single value of the policy and not a part of \
                it that can be edited.",
            )
        }
    }
}

fn remove(policy: &mut Json, segments: &[&str]) -> Edited {
    let Some((last, above)) = segments.split_last() else {
        return no("The policy itself cannot be removed.");
    };
    match descend(policy, above) {
        Some(Json::Array(list)) => {
            if let Some(at) = index_of(last).filter(|at| *at < list.len()) {
                list.remove(at);
            }
        }
        Some(Json::Object(held)) => {
            held.insert(last.to_string(), Json::Null);
        }
        _ => {}
    }
    done("Removed.")
}

fn rename_variable(
    policy: &mut Json,
    segments: &[&str],
    given: &Given<'_>,
) -> Edited {
    let was = segments.last().copied().unwrap_or("").to_string();
    let renamed = given.trimmed("variableId");
    check_variable_id(&renamed)?;
    if renamed.is_empty() || renamed == was {
        return done("Unchanged.");
    }
    let length = enclosing_length(policy, segments);
    let Some(holder) = descend(policy, &segments[..length]) else {
        return no(format!("There is no variable ${was} to rename."));
    };
    if js::truthy(holder["variables"].get(&renamed)) {
        return no(format!("This policy already defines ${renamed}."));
    }
    let defined = holder
        .get_mut("variables")
        .and_then(Json::as_object_mut)
        .filter(|held| held.get(&was).is_some_and(|d| !kind_of(d).is_empty()))
        .and_then(|held| {
            let taken = held.shift_remove(&was)?;
            held.insert(renamed.clone(), taken);
            Some(())
        });
    if defined.is_none() {
        return no(format!("There is no variable ${was} to rename."));
    }
    let rewritten = rename_references(holder, &was, &renamed);
    done(format!(
        "Renamed to ${renamed}, and {rewritten} reference(s) with it."
    ))
}

// The actions that change members of the node the path names.
fn edit_node(
    node: &mut Object,
    kind: &str,
    action: &str,
    given: &Given<'_>,
) -> Edited {
    let held_kind = node
        .get("kind")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let is_set = held_kind == "PolicySet";
    match action {
        "add-rule" => {
            if is_set {
                return no("A PolicySet holds policies, not rules. Add a \
                           Policy to it and add the rule to that — the set \
                           combines the policies and each policy combines \
                           its own rules.");
            }
            let id = js::text_or(node.get("id"), "urn:policy");
            push(node, "rules", |held| {
                json!({
                    "id": format!("{id}:rule:{}", held + 1),
                    "effect": given.effect("effect"), "description": "",
                    "target": null, "condition": null, "obligations": [],
                    "advice": [],
                })
            });
            done("Rule added.")
        }
        "add-policy" | "add-policyset" => {
            if !is_set {
                return no("Only a PolicySet holds policies. This is a \
                           Policy — it holds rules.");
            }
            let set_wanted = action == "add-policyset";
            let id = js::text_or(node.get("id"), "urn:policyset");
            push(node, "children", |held| {
                let n = held + 1;
                if set_wanted {
                    json!({ "kind": "PolicySet", "id": format!("{id}:set:{n}"),
                            "description": "", "version": "1.0",
                            "combiningAlgId": policy_alg::DENY_UNLESS_PERMIT,
                            "target": null, "obligations": [], "advice": [],
                            "children": [] })
                } else {
                    json!({ "kind": "Policy", "id": format!("{id}:policy:{n}"),
                            "description": "", "version": "1.0",
                            "combiningAlgId": rule_alg::DENY_UNLESS_PERMIT,
                            "target": null, "obligations": [], "advice": [],
                            "variables": {}, "rules": [] })
                }
            });
            done(if set_wanted {
                "Policy set added."
            } else {
                "Policy added."
            })
        }
        "add-policy-reference" | "add-policyset-reference" => {
            if !is_set {
                return no("Only a PolicySet may reference another policy.");
            }
            let named = if action == "add-policyset-reference" {
                "PolicySetIdReference"
            } else {
                "PolicyIdReference"
            };
            push(node, "children", |_| {
                json!({
                    "kind": named,
                    "ref": given.or("ref", "urn:example:policy:referenced"),
                    "version": given.truthy("version"),
                })
            });
            done("Reference added.")
        }
        "edit-reference" => {
            if !matches!(
                held_kind.as_str(),
                "PolicyIdReference" | "PolicySetIdReference"
            ) {
                return no("That node is not a policy reference.");
            }
            if let Some(reference) = given.truthy("ref") {
                set(node, "ref", json!(reference));
            }
            if let Some(version) = given.stated("version") {
                set(node, "version", or_null(version));
            }
            done("Reference updated.")
        }
        "add-variable" => {
            if is_set {
                return no("A VariableDefinition belongs to a Policy. A \
                           PolicySet has no variable scope of its own — \
                           section 5.24.");
            }
            let mut id = given.trimmed("variableId");
            check_variable_id(&id)?;
            if !node.get("variables").is_some_and(Json::is_object) {
                set(node, "variables", json!({}));
            }
            let Some(held) =
                node.get_mut("variables").and_then(Json::as_object_mut)
            else {
                return no("This policy holds no variables.");
            };
            if id.is_empty() {
                let mut n = held.len() + 1;
                while held.contains_key(&format!("v{n}")) {
                    n += 1;
                }
                id = format!("v{n}");
            }
            if js::truthy(held.get(&id)) {
                return no(format!(
                    "This policy already defines ${id}, and a VariableId \
                     must be unique within a policy."
                ));
            }
            held.insert(id.clone(), employee_type(types::STRING));
            done(format!("Variable ${id} added."))
        }
        "edit-assignment" => {
            if let Some(id) = given.truthy("attributeId") {
                set(node, "attributeId", json!(id));
            }
            for key in ["category", "issuer"] {
                if let Some(value) = given.stated(key) {
                    set(node, key, or_null(value));
                }
            }
            done("Assignment updated.")
        }
        "add-target-anyof" => {
            if !js::truthy(node.get("target")) {
                set(node, "target", json!({ "anyOf": [] }));
            }
            let clause =
                json!({ "allOf": [{ "matches": [new_match(given)] }] });
            match node.get_mut("target").and_then(Json::as_object_mut) {
                Some(target) => push(target, "anyOf", |_| clause),
                None => return no("That node has no target to add to."),
            }
            done("Target clause added.")
        }
        "add-allof" => {
            let alternative = json!({ "matches": [new_match(given)] });
            push(node, "allOf", |_| alternative);
            done("Alternative added.")
        }
        "add-match" => {
            push(node, "matches", |_| new_match(given));
            done("Match added.")
        }
        "edit-match" => edit_match(node, kind, given),
        "edit-rule" => {
            if let Some(id) = given.truthy("id") {
                set(node, "id", json!(id));
            }
            if let Some(effect) = given.truthy("effect") {
                set(node, "effect", json!(effect));
            }
            if let Some(description) = given.stated("description") {
                set(node, "description", json!(description));
            }
            done("Rule updated.")
        }
        "edit-policy" => edit_policy(node, is_set, given),
        "add-condition" => {
            if js::truthy(node.get("condition")) {
                return no("A rule may have only one Condition.");
            }
            set(
                node,
                "condition",
                json!({ "kind": "apply",
                        "functionId": format!("{F1}string-is-in"),
                        "args": [empty_text(),
                                 employee_type(types::STRING)] }),
            );
            done("Condition added.")
        }
        "add-argument" => {
            if held_kind != "apply" {
                return no("Only a function call takes arguments.");
            }
            push(node, "args", |_| empty_text());
            done("Argument added.")
        }
        "edit-apply" => {
            let id = js::string(given.raw("functionId"));
            if definition_of(&id).is_none() {
                return no(no_function(&id));
            }
            set(node, "functionId", json!(id));
            if let Some(description) = given.stated("description") {
                set(node, "description", json!(description));
            }
            done("Function changed.")
        }
        "edit-value" => {
            let type_uri = given
                .truthy("type")
                .unwrap_or_else(|| js::string(node.get("type")));
            let lexical = given
                .stated("lexical")
                .unwrap_or_else(|| js::string(node.get("lexical")));
            lexical_refusal(&type_uri, &lexical)?;
            set(node, "type", json!(type_uri));
            set(node, "lexical", json!(lexical));
            if let Some(over) = given.stated("xpathCategory") {
                set(node, "xpathCategory", or_null(over));
            }
            if canonical_type(&type_uri) != types::XPATH_EXPRESSION {
                set(node, "xpathCategory", Json::Null);
            } else if !js::truthy(node.get("xpathCategory")) {
                set(node, "xpathCategory", json!(category::RESOURCE));
            }
            done("Value updated.")
        }
        "edit-designator" => {
            for key in ["category", "attributeId", "dataType"] {
                if let Some(value) = given.truthy(key) {
                    set(node, key, json!(value));
                }
            }
            if let Some(issuer) = given.stated("issuer") {
                set(node, "issuer", or_null(issuer));
            }
            let flag = given.flag("mustBePresent", node.get("mustBePresent"));
            set(node, "mustBePresent", json!(flag));
            done("Attribute updated.")
        }
        "edit-selector" => {
            if held_kind != "selector" {
                return no("That node is not an AttributeSelector.");
            }
            for key in ["category", "dataType", "path"] {
                if let Some(value) = given.truthy(key) {
                    set(node, key, json!(value));
                }
            }
            if let Some(id) = given.stated("contextSelectorId") {
                set(node, "contextSelectorId", or_null(id));
            }
            let prefix = given.trimmed("namespacePrefix");
            if !prefix.is_empty() {
                let uri = given.trimmed("namespaceUri");
                if !node.get("namespaces").is_some_and(Json::is_object) {
                    set(node, "namespaces", json!({}));
                }
                if let Some(held) =
                    node.get_mut("namespaces").and_then(Json::as_object_mut)
                {
                    if uri.is_empty() {
                        held.shift_remove(&prefix);
                    } else {
                        held.insert(prefix, json!(uri));
                    }
                }
            }
            let flag = given.flag("mustBePresent", node.get("mustBePresent"));
            set(node, "mustBePresent", json!(flag));
            done("Selector updated.")
        }
        "edit-function" => {
            if held_kind != "function" {
                return no("That node is not a function reference.");
            }
            let id = js::string(given.raw("functionId"));
            if definition_of(&id).is_none() {
                return no(no_function(&id));
            }
            set(node, "functionId", json!(id));
            done("Function reference changed.")
        }
        "add-rule-obligation"
        | "add-policy-obligation"
        | "add-rule-advice"
        | "add-policy-advice" => {
            let advice = action.contains("advice");
            let (key, urn, what) = if advice {
                ("advice", "advice", "Advice added.")
            } else {
                ("obligations", "obligation", "Obligation added.")
            };
            push(node, key, |held| {
                json!({
                    "id": format!("urn:sts:xacml:{urn}:{}", held + 1),
                    "on": given.effect("on"), "assignments": [],
                })
            });
            done(what)
        }
        "edit-obligation" => {
            for key in ["id", "on"] {
                if let Some(value) = given.truthy(key) {
                    set(node, key, json!(value));
                }
            }
            done("Updated.")
        }
        "add-assignment" => {
            push(node, "assignments", |held| {
                json!({
                    "attributeId":
                        format!("urn:sts:xacml:assignment:{}", held + 1),
                    "category": null, "issuer": null,
                    "expression": empty_text(),
                })
            });
            done("Assignment added.")
        }
        _ => no(format!(
            "The editor does not know how to \"{action}\". This is a gap \
             between the menu and the code that acts on it, not something \
             you did."
        )),
    }
}

fn edit_match(node: &mut Object, kind: &str, given: &Given<'_>) -> Edited {
    if kind != "match" {
        return no("That path is not a Match. This action edits a Match, and \
                   an AllOf, a rule or a target is edited by its own action.");
    }
    let match_id = given
        .truthy("matchId")
        .unwrap_or_else(|| js::string(node.get("matchId")));
    let Some(definition) = definition_of(&match_id) else {
        return no(no_function(&match_id));
    };
    let Some(type_uri) = definition
        .signature
        .args
        .first()
        .and_then(|first| first.type_uri.clone())
        .filter(|t| !t.is_empty())
    else {
        return no("That function cannot be a Match. A Match compares a \
                   value, and this function takes none.");
    };
    let was = node.get("reference").cloned().unwrap_or(Json::Null);
    let wants_selector = match given.truthy("referenceKind") {
        Some(kind) => kind == "selector",
        None => kind_of(&was) == "selector",
    };
    let lexical = match given.stated("value") {
        Some(value) => value,
        None => match node.get("value").and_then(|v| v.get("lexical")) {
            Some(held) => js::string(Some(held)),
            None => return no("A Match needs a value, and this one has none."),
        },
    };
    lexical_refusal(&type_uri, &lexical)?;
    let kept = |key: &str, fallback: &str| {
        given
            .truthy(key)
            .unwrap_or_else(|| js::text_or(was.get(key), fallback))
    };
    let optional = |key: &str| match given.stated(key) {
        Some(value) => or_null(value),
        None => or_null(js::text(was.get(key))),
    };
    let present = given.flag("mustBePresent", was.get("mustBePresent"));
    let reference = if wants_selector {
        json!({
            "kind": "selector",
            "category": kept("category", category::ACCESS_SUBJECT),
            "path": kept("path", "//*"), "dataType": type_uri,
            "contextSelectorId": optional("contextSelectorId"),
            "issuer": null,
            "namespaces": was.get("namespaces").cloned(),
            "mustBePresent": present,
        })
    } else {
        json!({
            "kind": "designator",
            "category": kept("category", category::ACCESS_SUBJECT),
            "attributeId": kept("attributeId", attribute::SUBJECT_ID),
            "dataType": type_uri, "issuer": optional("issuer"),
            "mustBePresent": present,
        })
    };
    node.insert("matchId".into(), json!(match_id));
    node.insert(
        "value".into(),
        json!({ "kind": "value", "type": type_uri, "lexical": lexical }),
    );
    node.insert("reference".into(), reference);
    done("Match updated.")
}

// `/^\d+(\.\d+)*$/`.
fn is_version(text: &str) -> bool {
    text.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
    })
}

fn edit_policy(node: &mut Object, is_set: bool, given: &Given<'_>) -> Edited {
    if let Some(id) = given.truthy("id") {
        node.insert("id".into(), json!(id));
    }
    if let Some(description) = given.stated("description") {
        node.insert("description".into(), json!(description));
    }
    if let Some(version) = given.stated("version").filter(|v| !v.is_empty()) {
        if !is_version(&version) {
            return no(format!(
                "A Version is dot-separated numbers — \"1\", \"1.0\", \
                 \"2.13.7\". \"{version}\" is not, and a schema validator \
                 elsewhere would refuse the document."
            ));
        }
        node.insert("version".into(), json!(version));
    }
    if let Some(depth) = given.stated("maxDelegationDepth") {
        let depth = js::trim(&depth);
        if !depth.bytes().all(|b| b.is_ascii_digit()) {
            return no("MaxDelegationDepth is a non-negative integer, or \
                       empty for none.");
        }
        node.insert("maxDelegationDepth".into(), or_null(depth.to_string()));
    }
    if let Some(version) = given.stated("xpathVersion") {
        let version = js::trim(&version).to_string();
        node.insert("xpathVersion".into(), or_null(version));
    }
    if let Some(algorithm) = given.truthy("combiningAlgId") {
        let (menu, what) = if is_set {
            ("policyAlgorithms", "policy")
        } else {
            ("ruleAlgorithms", "rule")
        };
        if !surface::rows(menu)
            .iter()
            .any(|one| one["uri"] == algorithm.as_str())
        {
            return no(format!(
                "That is not one of the {what}-combining algorithms this \
                 editor offers."
            ));
        }
        node.insert("combiningAlgId".into(), json!(algorithm));
    }
    done(if is_set {
        "Policy set updated."
    } else {
        "Policy updated."
    })
}

// ---------------------------------------------------------------------------
// The tree.
// ---------------------------------------------------------------------------

/// One row of the editor's page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRow {
    pub path: String,
    pub depth: usize,
    pub kind: &'static str,
    pub label: String,
    pub detail: String,
}

/// `tree()`: a policy as rows, parents before their children.
#[tracing::instrument(level = "debug", skip_all)]
pub fn tree(policy: &Json) -> Vec<TreeRow> {
    let mut rows = Rows(Vec::new());
    rows.policy(policy, "", 0);
    rows.0
}

struct Rows(Vec<TreeRow>);

// `condition ? text : ''` for a member that may be absent.
fn when(node: &Json, key: &str, f: impl Fn(String) -> String) -> String {
    if js::truthy(node.get(key)) {
        f(say(node, key))
    } else {
        String::new()
    }
}

fn required(node: &Json) -> String {
    when(node, "mustBePresent", |_| ", must be present".to_string())
}

impl Rows {
    fn push(
        &mut self,
        path: &str,
        depth: usize,
        kind: &'static str,
        label: String,
        detail: String,
    ) {
        self.0.push(TreeRow {
            path: path.to_string(),
            depth,
            kind,
            label,
            detail,
        });
    }

    fn expression(&mut self, node: &Json, path: &str, depth: usize, of: &str) {
        if !js::truthy(Some(node)) {
            return;
        }
        let place = || category_label(&say(node, "category"));
        let of_type = || short_type(node["dataType"].as_str());
        let (label, detail) = match kind_of(node) {
            "apply" => {
                let args = items(node, "args");
                self.push(
                    path,
                    depth,
                    "expression",
                    format!("{of}{}", short_name(&say(node, "functionId"))),
                    format!(
                        "{} argument(s){}",
                        args.len(),
                        when(node, "description", |d| format!(" — {d}"))
                    ),
                );
                for (at, arg) in args.iter().enumerate() {
                    let path = format!("{path}.args.{at}");
                    self.expression(arg, &path, depth + 1, "");
                }
                return;
            }
            "value" => (
                format!("\"{}\"", say(node, "lexical")),
                short_type(node["type"].as_str())
                    + &when(node, "xpathCategory", |c| {
                        format!(", over {}", category_label(&c))
                    }),
            ),
            "designator" => (
                say(node, "attributeId"),
                format!(
                    "{} from {}{}{}",
                    of_type(),
                    place(),
                    when(node, "issuer", |i| format!(", issued by {i}")),
                    required(node)
                ),
            ),
            "selector" => {
                let bindings = node["namespaces"]
                    .as_object()
                    .map_or(0, |n| n.keys().filter(|k| !k.is_empty()).count());
                (
                    say(node, "path"),
                    format!(
                        "{} selected from {}{}{}{}",
                        of_type(),
                        place(),
                        when(node, "contextSelectorId", |c| format!(
                            ", rooted at {c}"
                        )),
                        required(node),
                        if bindings > 0 {
                            format!(", {bindings} namespace binding(s)")
                        } else {
                            String::new()
                        }
                    ),
                )
            }
            "variableRef" => {
                (format!("${}", say(node, "variableId")), String::new())
            }
            "function" => (
                short_name(&say(node, "functionId")).to_string(),
                "a function used as a VALUE — not applied here".to_string(),
            ),
            _ => (say(node, "kind"), String::new()),
        };
        self.push(path, depth, "expression", format!("{of}{label}"), detail);
    }

    fn target(&mut self, target: &Json, base: &str, depth: usize) {
        let clauses = items(target, "anyOf");
        if clauses.is_empty() {
            return;
        }
        let base = format!("{base}.target");
        self.push(
            &base,
            depth,
            "target",
            "Target".to_string(),
            format!("{} clause(s), all must match", clauses.len()),
        );
        for (i, clause) in clauses.iter().enumerate() {
            let any_path = format!("{base}.anyOf.{i}");
            let alternatives = items(clause, "allOf");
            self.push(
                &any_path,
                depth + 1,
                "anyOf",
                format!("Clause {}", i + 1),
                format!("{} alternative(s), any may match", alternatives.len()),
            );
            for (j, all) in alternatives.iter().enumerate() {
                let all_path = format!("{any_path}.allOf.{j}");
                let matches = items(all, "matches");
                self.push(
                    &all_path,
                    depth + 2,
                    "allOf",
                    format!("Alternative {}", j + 1),
                    format!("{} match(es), all must hold", matches.len()),
                );
                for (k, one) in matches.iter().enumerate() {
                    let reference = &one["reference"];
                    let against = if kind_of(reference) == "selector" {
                        format!("the path {}", say(reference, "path"))
                    } else {
                        say(reference, "attributeId")
                    };
                    self.push(
                        &format!("{all_path}.matches.{k}"),
                        depth + 3,
                        "match",
                        short_name(&say(one, "matchId")).to_string(),
                        format!(
                            "\"{}\" against {against} in {}{}",
                            say(&one["value"], "lexical"),
                            category_label(&say(reference, "category")),
                            required(reference)
                        ),
                    );
                }
            }
        }
    }

    fn holders(&mut self, node: &Json, base: &str, depth: usize) {
        for (key, what) in [("obligations", "Obligation"), ("advice", "Advice")]
        {
            for (i, one) in items(node, key).iter().enumerate() {
                let path = format!("{base}.{key}.{i}");
                let assignments = items(one, "assignments");
                self.push(
                    &path,
                    depth,
                    "obligation",
                    format!("{what} {}", say(one, "id")),
                    format!(
                        "on {}, {} assignment(s)",
                        say(one, "on"),
                        assignments.len()
                    ),
                );
                for (j, assignment) in assignments.iter().enumerate() {
                    let path = format!("{path}.assignments.{j}");
                    let expression = &assignment["expression"];
                    self.push(
                        &path,
                        depth + 1,
                        "assignment",
                        say(assignment, "attributeId"),
                        format!(
                            "{}{}value: {}",
                            when(assignment, "category", |c| format!(
                                "in {}, ",
                                category_label(&c)
                            )),
                            when(assignment, "issuer", |i| format!(
                                "issued by {i}, "
                            )),
                            describe_expression(expression)
                        ),
                    );
                    let path = format!("{path}.expression");
                    self.expression(expression, &path, depth + 2, "");
                }
            }
        }
    }

    fn combiner_parameters(&mut self, node: &Json, base: &str, depth: usize) {
        for (i, one) in items(node, "combinerParameters").iter().enumerate() {
            self.push(
                &format!("{base}.combinerParameters.{i}"),
                depth,
                "combinerParameter",
                format!("CombinerParameter {}", say(one, "name")),
                format!(
                    "{} — carried, and read by no standard algorithm",
                    describe_expression(&one["value"])
                ),
            );
        }
        for (key, what) in PARAMETER_GROUPS {
            for (i, group) in items(node, key).iter().enumerate() {
                let path = format!("{base}.{key}.{i}");
                let parameters = items(group, "parameters");
                self.push(
                    &path,
                    depth,
                    "combinerParameterGroup",
                    format!("{what} for {}", say(group, "ref")),
                    format!(
                        "{} parameter(s) — carried, and read by no standard \
                         algorithm",
                        parameters.len()
                    ),
                );
                for (j, one) in parameters.iter().enumerate() {
                    self.push(
                        &format!("{path}.parameters.{j}"),
                        depth + 1,
                        "combinerParameter",
                        say(one, "name"),
                        describe_expression(&one["value"]),
                    );
                }
            }
        }
    }

    fn policy(&mut self, node: &Json, base: &str, depth: usize) {
        let set = is_policy_set(node);
        let children = items(node, "children");
        let rules = items(node, "rules");
        self.push(
            base,
            depth,
            if set { "policySet" } else { "policy" },
            say(node, "id"),
            format!(
                "{}, {}, version {}{}{}",
                short_algorithm(&js::text(node.get("combiningAlgId"))),
                if set {
                    format!("{} child(ren)", children.len())
                } else {
                    format!("{} rule(s)", rules.len())
                },
                js::text_or(node.get("version"), "1.0"),
                when(node, "maxDelegationDepth", |d| format!(
                    ", delegation depth {d}"
                )),
                when(node, "xpathVersion", |v| format!(", XPath {v}"))
            ),
        );
        self.target(&node["target"], base, depth + 1);
        if set {
            for (at, child) in children.iter().enumerate() {
                let path = format!("{base}.children.{at}");
                if is_document(child) {
                    self.policy(child, &path, depth + 1);
                    continue;
                }
                let version = js::text(child.get("version"));
                self.push(
                    &path,
                    depth + 1,
                    "reference",
                    format!("{} {}", kind_of(child), say(child, "ref")),
                    format!(
                        "{} — resolved from the repository when a decision \
                         is made, not when the document is loaded",
                        if version.is_empty() {
                            "any version".to_string()
                        } else {
                            format!("version {version}")
                        }
                    ),
                );
            }
        } else {
            self.variables(node, base, depth);
            for (at, rule) in rules.iter().enumerate() {
                let path = format!("{base}.rules.{at}");
                self.push(
                    &path,
                    depth + 1,
                    "rule",
                    format!("{} — {}", say(rule, "effect"), say(rule, "id")),
                    js::text(rule.get("description")),
                );
                self.target(&rule["target"], &path, depth + 2);
                let condition = format!("{path}.condition");
                self.expression(
                    &rule["condition"],
                    &condition,
                    depth + 2,
                    "Condition: ",
                );
                self.holders(rule, &path, depth + 2);
            }
        }
        self.combiner_parameters(node, base, depth + 1);
        self.holders(node, base, depth + 1);
    }

    fn variables(&mut self, node: &Json, base: &str, depth: usize) {
        let Some(held) = node["variables"].as_object() else {
            return;
        };
        for id in js_keys(held.keys()) {
            let path = format!("{base}.variables.{id}");
            let definition = &held[id];
            self.push(
                &path,
                depth + 1,
                "variable",
                format!("${id}"),
                format!(
                    "{} — visible to this policy only",
                    describe_expression(definition)
                ),
            );
            if kind_of(definition) == "apply" {
                for (at, arg) in items(definition, "args").iter().enumerate() {
                    let path = format!("{path}.args.{at}");
                    self.expression(arg, &path, depth + 2, "");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The XPath version a policy that uses XPath does not state.
// ---------------------------------------------------------------------------

/// `xpathVersionGaps()`: the ids of the policies that use an XPath and
/// declare no version for it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn xpath_version_gaps(policy: &Json) -> Vec<String> {
    let mut gaps = Vec::new();
    visit(policy, &mut gaps);
    gaps
}

fn visit(node: &Json, gaps: &mut Vec<String>) {
    if uses_xpath(node) && !js::truthy(node.get("xpathVersion")) {
        gaps.push(say(node, "id"));
    }
    if is_policy_set(node) {
        items(node, "children")
            .iter()
            .filter(|child| is_document(child))
            .for_each(|child| visit(child, gaps));
    }
}

fn uses_xpath(node: &Json) -> bool {
    fn expression(node: &Json) -> bool {
        match kind_of(node) {
            "selector" => true,
            "value" => {
                canonical_type(node["type"].as_str().unwrap_or(""))
                    == types::XPATH_EXPRESSION
            }
            "apply" => items(node, "args").iter().any(expression),
            _ => false,
        }
    }
    fn target(node: &Json) -> bool {
        items(&node["target"], "anyOf")
            .iter()
            .flat_map(|any| items(any, "allOf"))
            .flat_map(|all| items(all, "matches"))
            .any(|m| expression(&m["value"]) || expression(&m["reference"]))
    }
    fn holders(node: &Json) -> bool {
        ["obligations", "advice"]
            .into_iter()
            .flat_map(|key| items(node, key))
            .flat_map(|one| items(one, "assignments"))
            .any(|assignment| expression(&assignment["expression"]))
    }
    target(node)
        || node["variables"]
            .as_object()
            .is_some_and(|held| held.values().any(expression))
        || items(node, "rules").iter().any(|rule| {
            target(rule) || expression(&rule["condition"]) || holders(rule)
        })
        || holders(node)
}
