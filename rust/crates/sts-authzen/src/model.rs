// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REQUEST SHAPES ARE THE MODEL'S (`authzen/authzen_model.ts`, #1579):
//! `models/generated/authzen.json`, the very file the Node service reads,
//! copied here by `tests/tools/regenerate-model-docs.sh`. No shape is
//! written in this crate a second time.
//!
//! * [`read`] checks a request, each member in the model's order, and
//!   answers the first refusal with the model's code and sentence;
//! * [`item`] checks one item of a batch;
//! * [`held`] holds an answer to its member set: a gap is logged and the
//!   answer sent unchanged, because the model describes the wire and does
//!   not reshape it.
//!
//! A MODEL THAT CANNOT BE READ REFUSES EVERY REQUEST: an unknown request id
//! has no fields to allow anything by. `tests` hold that the file parses.

use std::sync::LazyLock;

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, known, ErrorCode};
use sts_core::log::tag;
use sts_xacml::js::{js_keys, js_length, js_slice};

/// The longest part of a caller's member name a sentence quotes.
const MAX_QUOTED: usize = 64;

static MODEL: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/authzen.json"))
        .unwrap_or(Json::Null)
});

/// A request that cannot be answered: the status, the code recorded for an
/// operator, and the sentence the caller reads.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub code: ErrorCode,
    pub message: String,
}

impl Refusal {
    /// A 400.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bad(code: ErrorCode, message: impl Into<String>) -> Refusal {
        Refusal {
            status: 400,
            code,
            message: message.into(),
        }
    }
}

fn list(value: &'static Json) -> &'static [Json] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// A code the model names, which a test holds to the table.
fn coded(code: &str) -> ErrorCode {
    known(code).unwrap_or(codes::STS_AUTHZEN_0001)
}

fn text(value: &'static Json) -> &'static str {
    value.as_str().unwrap_or("")
}

fn by<'a>(all: &'a [Json], member: &str, wanted: &str) -> Option<&'a Json> {
    all.iter().find(|one| one[member].as_str() == Some(wanted))
}

/// `fill()`: a sentence with its `{name}` places filled. A name nobody
/// gives stays as it is written.
fn fill(sentence: &str, values: &[(&str, String)]) -> String {
    let mut out = String::new();
    let mut rest = sentence;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let close = rest.find('}');
        let given = close.and_then(|end| {
            let name = &rest[1..end];
            values.iter().find(|(key, _)| *key == name)
        });
        match (close, given) {
            (Some(end), Some((_, value))) => {
                out.push_str(value);
                rest = &rest[end + 1..];
            }
            _ => {
                out.push('{');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The code and the sentence a field hands to what is inside it.
#[derive(Debug, Clone, Default)]
struct Inherited {
    code: Option<&'static str>,
    refusal: Option<&'static str>,
    path: String,
}

/// One request of the model.
struct Request(&'static Json);

impl Request {
    fn named(id: &str) -> Option<Request> {
        by(list(&MODEL["requests"]), "id", id).map(Request)
    }

    fn code(&self, kind: &str) -> &'static str {
        text(&self.0["codes"][kind])
    }

    fn fields(&self) -> &'static [Json] {
        list(&self.0["fields"])
    }

    fn refuse(
        &self,
        field: &'static Json,
        kind: &str,
        sentence: &str,
        mut values: Vec<(&str, String)>,
        inherited: &Inherited,
    ) -> Refusal {
        let own = field["refusal"].as_str();
        let code = field["code"].as_str().or(inherited.code).unwrap_or(
            if inherited.refusal.is_some() {
                self.code("type")
            } else {
                self.code(kind)
            },
        );
        let absent = field["absent"].as_str().filter(|_| kind == "absent");
        let said = own
            .or(inherited.refusal)
            .or(absent)
            .unwrap_or_else(|| text(&self.0["sentences"][sentence]));
        if own.is_none() && inherited.refusal.is_some() {
            values.retain(|(key, _)| *key != "path");
            values.push(("path", inherited.path.clone()));
        }
        Refusal::bad(coded(code), fill(said, &values))
    }

    /// `check()`: one field's value, `None` being a member not sent.
    fn check(
        &self,
        field: &'static Json,
        value: Option<&Json>,
        path: &str,
        inherited: &Inherited,
    ) -> Result<(), Refusal> {
        let kind = text(&field["kind"]);
        let joined: Vec<&str> =
            list(&field["values"]).iter().map(text).collect();
        let mut values =
            vec![("path", path.to_string()), ("values", joined.join(", "))];
        if let Some(most) = field["maxLength"].as_u64() {
            values.push(("maxLength", most.to_string()));
        }
        let required = field["required"] == Json::Bool(true);
        if kind == "any" {
            return Ok(());
        }
        if kind == "never" {
            return match value {
                None => Ok(()),
                Some(_) => Err(self.refuse(
                    field,
                    "stray",
                    "strayMember",
                    values,
                    inherited,
                )),
            };
        }
        let empty = kind == "string"
            && field["nonEmpty"] == Json::Bool(true)
            && required
            && value.is_some_and(|v| v.is_null() || v.as_str() == Some(""));
        let Some(value) = value.filter(|_| !empty) else {
            if !required {
                return Ok(());
            }
            let names: Vec<String> = list(&field["fields"])
                .iter()
                .filter(|one| {
                    one["required"] == Json::Bool(true)
                        && one["kind"].as_str() == Some("string")
                })
                .map(|one| format!("{path}.{}", text(&one["name"])))
                .collect();
            values.push(("required", names.join(" and ")));
            let sentence = if kind == "object" {
                "absentObject"
            } else {
                "absentString"
            };
            return Err(
                self.refuse(field, "absent", sentence, values, inherited)
            );
        };
        if let Some(problem) = kind_problem(field, kind, value) {
            return Err(self.refuse(field, "type", problem, values, inherited));
        }
        let Some(given) = value.as_object().filter(|_| kind == "object") else {
            return Ok(());
        };
        let one_of = list(&field["requireOne"]);
        if !one_of.is_empty()
            && !one_of
                .iter()
                .any(|n| given.get(text(n)).is_some_and(truthy))
        {
            return Err(self.refuse(
                field,
                "type",
                "notObject",
                values,
                inherited,
            ));
        }
        let code = field["code"].as_str();
        let handed = match field["refusal"].as_str() {
            Some(refusal) => Inherited {
                code: code.or(inherited.code),
                refusal: Some(refusal),
                path: path.to_string(),
            },
            None => Inherited {
                code: code.or(inherited.code),
                ..inherited.clone()
            },
        };
        self.members(list(&field["fields"]), given, path, &handed)
    }

    /// `readMembers()`. Every request of this model ignores a member it does
    /// not know (AuthZEN 1.0 section 10.1.1, #936), so there is no stray
    /// member to refuse; `every_request_ignores_unknown_members` fails the
    /// day one does not.
    fn members(
        &self,
        fields: &'static [Json],
        given: &Map<String, Json>,
        path: &str,
        inherited: &Inherited,
    ) -> Result<(), Refusal> {
        for field in fields {
            if field["deferred"] == Json::Bool(true) {
                continue;
            }
            let name = text(&field["name"]);
            let at = if path.is_empty() {
                name.to_string()
            } else {
                format!("{path}.{name}")
            };
            self.check(field, given.get(name), &at, inherited)?;
        }
        Ok(())
    }
}

/// JavaScript's truth of a JSON value.
fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Json::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `Number.isSafeInteger()`, a number being JavaScript's double.
fn safe_integer(value: &Json) -> Option<f64> {
    value
        .as_f64()
        .filter(|n| n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)
}

/// `String(value)`, as `coerce: string` compares by.
fn js_string(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        Json::Array(all) => {
            let parts: Vec<String> = all
                .iter()
                .map(|one| match one {
                    Json::Null => String::new(),
                    other => js_string(other),
                })
                .collect();
            parts.join(",")
        }
        Json::Object(_) => "[object Object]".to_string(),
        Json::Number(n) => n
            .as_f64()
            .map(sts_xacml::value::js_number_string)
            .unwrap_or_default(),
        other => other.to_string(),
    }
}

/// `kindProblem()`: the sentence a value of the wrong kind is refused with.
fn kind_problem(
    field: &'static Json,
    kind: &str,
    value: &Json,
) -> Option<&'static str> {
    let most = |key: &str| field[key].as_u64().map(|n| n as usize);
    let (ok, sentence) = match kind {
        "object" => (value.is_object(), "notObject"),
        "string" => (
            value.as_str().is_some_and(|s| {
                most("maxLength").is_none_or(|n| js_length(s) <= n)
                    && !(field["nonEmpty"] == Json::Bool(true) && s.is_empty())
            }),
            "notString",
        ),
        "integer" => (
            safe_integer(value).is_some_and(|n| {
                field["minimum"].as_f64().is_none_or(|least| n >= least)
            }),
            "notString",
        ),
        "boolean" => (value.is_boolean(), "notString"),
        "array" => (
            value.as_array().is_some_and(|all| {
                most("maxItems").is_none_or(|n| all.len() <= n)
                    && (field["items"].as_str() != Some("string")
                        || all.iter().all(|one| {
                            one.as_str().is_some_and(|s| {
                                most("itemMaxLength")
                                    .is_none_or(|n| js_length(s) <= n)
                            })
                        }))
            }),
            "notArray",
        ),
        "values" => {
            let coerced = field["coerce"].as_str() == Some("string");
            let compared = if coerced {
                Json::String(js_string(value))
            } else {
                value.clone()
            };
            (list(&field["values"]).contains(&compared), "notOneOf")
        }
        // A kind this reader does not know allows nothing.
        _ => (false, "notObject"),
    };
    (!ok).then_some(sentence)
}

/// `read(id, body)`: the first thing wrong with a request, or nothing.
#[tracing::instrument(level = "debug", skip(body))]
pub fn read(id: &str, body: &Json) -> Result<(), Refusal> {
    let Some(request) = Request::named(id) else {
        return Err(Refusal::bad(
            codes::STS_AUTHZEN_0001,
            "This request cannot be read.",
        ));
    };
    let Some(given) = body.as_object() else {
        return Err(Refusal::bad(
            coded(request.code("notObject")),
            text(&request.0["notObject"]),
        ));
    };
    request.members(request.fields(), given, "", &Inherited::default())
}

fn field_of(id: &str, path: &str) -> Option<&'static Json> {
    let mut fields = Request::named(id)?.fields();
    let mut found = None;
    for name in path.split('.') {
        let field = by(fields, "name", name)?;
        fields = list(&field["fields"]);
        found = Some(field);
    }
    found
}

/// `item(id, path, value)`: whether one item of a list field is an object.
#[tracing::instrument(level = "debug", skip(value))]
pub fn item(id: &str, path: &str, value: &Json) -> Result<(), Refusal> {
    if value.is_object() {
        return Ok(());
    }
    let field = field_of(id, path);
    let own = field.and_then(|one| one["code"].as_str());
    let code = own
        .or_else(|| Request::named(id).map(|one| one.code("notObject")))
        .unwrap_or(codes::STS_AUTHZEN_0001.as_str());
    let said = field.map_or("", |one| text(&one["itemRefusal"]));
    Err(Refusal::bad(coded(code), said))
}

/// `field(id, path, value)`: what is wrong with one field [`read`] leaves
/// to its reader, `None` being a member not sent.
#[tracing::instrument(level = "debug", skip(value))]
pub fn field(id: &str, path: &str, value: Option<&Json>) -> Option<Refusal> {
    let unread = || {
        Refusal::bad(codes::STS_AUTHZEN_0001, "This request cannot be read.")
    };
    let (Some(request), Some(field)) = (Request::named(id), field_of(id, path))
    else {
        return Some(unread());
    };
    let parent = path.rsplit_once('.').and_then(|(up, _)| field_of(id, up));
    let inherited = Inherited {
        code: parent.and_then(|one| one["code"].as_str()),
        ..Inherited::default()
    };
    request.check(field, value, path, &inherited).err()
}

/// `problemType(type)`: the URI and the title of one of the profile's
/// problem types.
#[tracing::instrument(level = "debug")]
pub fn problem_type(named: &str) -> Option<(String, &'static str)> {
    let problems = &MODEL["problems"];
    let found = by(list(&problems["types"]), "type", named)?;
    let uri = format!("{}{named}", text(&problems["prefix"]));
    Some((uri, text(&found["title"])))
}

/// `valuesOf(set, member)`: the values a member of an answer may have.
#[tracing::instrument(level = "debug")]
pub fn values_of(set: &str, member: &str) -> Vec<&'static str> {
    let set = by(list(&MODEL["members"]), "id", set);
    let member = set.and_then(|set| by(list(&set["list"]), "name", member));
    member.map_or_else(Vec::new, |one| {
        list(&one["values"]).iter().map(text).collect()
    })
}

/// The names of the fields under a path of a request, in the model's order.
/// An empty path is the request itself.
#[tracing::instrument(level = "debug")]
pub fn field_names(id: &str, path: &str) -> Vec<&'static str> {
    let fields = if path.is_empty() {
        Request::named(id).map(|one| one.fields())
    } else {
        field_of(id, path).map(|one| list(&one["fields"]))
    };
    fields
        .unwrap_or(&[])
        .iter()
        .map(|one| text(&one["name"]))
        .collect()
}

/// Whether a field carries a flag, such as `open`.
#[tracing::instrument(level = "debug")]
pub fn flagged(id: &str, path: &str, flag: &str) -> bool {
    field_of(id, path).is_some_and(|one| one[flag] == Json::Bool(true))
}

/// `options.evaluations_semantic`'s default.
#[tracing::instrument(level = "debug")]
pub fn default_of(id: &str, path: &str) -> &'static str {
    field_of(id, path).map_or("", |one| text(&one["default"]))
}

/// `reservedContext()`: the context members the adapter reads itself.
#[tracing::instrument(level = "debug")]
pub fn reserved_context() -> Vec<&'static str> {
    field_names("evaluation", "context")
}

fn fits(value: &Json, types: &'static [Json]) -> bool {
    types.iter().map(text).any(|one| match one {
        "any" => true,
        "array" => value.is_array(),
        "object" => value.is_object(),
        "integer" => value.as_f64().is_some_and(|n| n.fract() == 0.0),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        _ => false,
    })
}

/// `undeclared(id, value, where)`: what an answer carries that its member
/// set does not allow, one sentence each.
#[tracing::instrument(level = "debug", skip(value))]
pub fn undeclared(id: &str, value: &Json, at: Option<&str>) -> Vec<String> {
    let at = at.unwrap_or(id);
    let Some(set) = by(list(&MODEL["members"]), "id", id) else {
        return vec![format!("the AuthZEN model has no member set {id}")];
    };
    let Some(given) = value.as_object() else {
        return vec![format!("{at} is not a JSON object")];
    };
    let declared = list(&set["list"]);
    let mut problems = Vec::new();
    for key in js_keys(given) {
        let Some(member) = by(declared, "name", key) else {
            if set["members"].as_str() == Some("closed") {
                problems.push(format!("{at}.{key} is not a member of {id}"));
            }
            continue;
        };
        let one = &given[key];
        let types = list(&member["types"]);
        if !fits(one, types) {
            let named: Vec<&str> = types.iter().map(text).collect();
            problems.push(format!("{at}.{key} is not {}", named.join(" or ")));
            continue;
        }
        if let Some(values) = member["values"].as_array() {
            if !values.contains(one) {
                let named: Vec<&str> =
                    values.iter().filter_map(Json::as_str).collect();
                problems.push(format!(
                    "{at}.{key} is not one of {}",
                    named.join(", ")
                ));
            }
        }
        let Some(nested) = member["set"].as_str() else {
            continue;
        };
        match one {
            Json::Array(all) => {
                for (i, inner) in all.iter().enumerate() {
                    let path = format!("{at}.{key}[{i}]");
                    problems.extend(undeclared(nested, inner, Some(&path)));
                }
            }
            other => {
                let path = format!("{at}.{key}");
                problems.extend(undeclared(nested, other, Some(&path)));
            }
        }
    }
    for member in declared {
        let name = text(&member["name"]);
        if member["required"] == Json::Bool(true) && !given.contains_key(name) {
            problems.push(format!("{at}.{name} is required in {id}"));
        }
    }
    problems
}

/// `held(id, value, where)`: the answer, with a gap against its member set
/// logged.
#[tracing::instrument(level = "debug", skip(value))]
pub fn held(id: &str, value: Json, endpoint: &str) -> Json {
    let problems = undeclared(id, &value, None);
    if !problems.is_empty() {
        let first: Vec<String> = problems.into_iter().take(5).collect();
        tracing::error!(
            "{}authzen: the {id} answer of {endpoint} is not its model's: {}",
            tag(codes::STS_AUTHZEN_0116),
            js_slice(&first.join("; "), 64 * MAX_QUOTED)
        );
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_request_ignores_unknown_members() {
        let all = list(&MODEL["requests"]);
        assert!(all.len() >= 5);
        for one in all {
            assert_eq!(one["unknownMembers"], "ignored", "{}", one["id"]);
            assert!(one["stray"].is_null(), "{}", one["id"]);
        }
    }

    // A code of the model that this service's table does not have would be
    // recorded and mean nothing.
    #[test]
    fn every_code_of_the_model_is_in_the_table() {
        fn codes_in(value: &Json, out: &mut Vec<String>) {
            match value {
                Json::String(s) if s.starts_with("STS-") => out.push(s.clone()),
                Json::Array(all) => all.iter().for_each(|v| codes_in(v, out)),
                Json::Object(all) => {
                    all.values().for_each(|v| codes_in(v, out))
                }
                _ => {}
            }
        }
        let mut found = Vec::new();
        codes_in(&MODEL, &mut found);
        assert!(found.len() > 10);
        for code in found {
            assert!(sts_core::errors::is_known(&code), "{code}");
        }
    }

    #[test]
    fn the_registered_obligations_are_the_generated_rules() {
        use sts_model_pep::authzen_obligations::OBLIGATION_RULES;
        let names: Vec<&str> = list(&MODEL["members"])
            .iter()
            .filter(|set| set["obligation"] == json!(true))
            .map(|set| text(&set["id"]))
            .collect();
        let generated: Vec<&str> =
            OBLIGATION_RULES.iter().map(|rule| rule.name).collect();
        assert_eq!(names, generated);
    }

    #[test]
    fn a_missing_entity_is_named_with_its_members() {
        let refusal = read("evaluation", &json!({})).unwrap_err();
        assert_eq!(refusal.code, codes::STS_AUTHZEN_0002);
        assert_eq!(
            refusal.message,
            "The request has no subject, which AuthZEN requires \
             (subject.type and subject.id)."
        );
    }

    #[test]
    fn a_semantic_is_read_as_its_text() {
        let asked = |v: Json| {
            read(
                "evaluations",
                &json!({ "options": { "evaluations_semantic": v } }),
            )
        };
        assert!(asked(json!("execute_all")).is_ok());
        assert!(asked(json!(["execute_all"])).is_ok());
        assert_eq!(
            asked(json!("all")).unwrap_err().code,
            codes::STS_AUTHZEN_0036
        );
        assert_eq!(
            asked(json!(null)).unwrap_err().code,
            codes::STS_AUTHZEN_0036
        );
    }

    #[test]
    fn a_page_limit_is_a_whole_number_from_zero() {
        for (limit, ok) in [
            (json!(0), true),
            (json!(5.0), true),
            (json!(-1), false),
            (json!(1.5), false),
            (json!("5"), false),
        ] {
            let body = json!({ "subject": { "type": "user" },
                "page": { "limit": limit } });
            assert_eq!(read("search-subject", &body).is_ok(), ok, "{limit}");
        }
    }
}
