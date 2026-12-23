// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE GRAMMAR OF A ROW THAT PUTS ONE JSON MEMBER INTO AN XACML REQUEST
//! (`xacml/xacml_attribute_rows.ts`), shared by its two readers: AuthZEN's
//! attribute catalogue (#563) and an authorization detail type's mapping
//! (#564, `xacml/fga_map.ts`).
//!
//! **THE RESERVED IDENTIFIERS, AND WHY.** A request-supplied attribute
//! suppresses the PIP (the engine asks the resolver only for a designator
//! the request carried no VALUE for), so a row onto `urn:sts:xacml:role`
//! would let a caller name the roles of the subject it asks about. Refused:
//! all of `urn:sts:xacml:` whatever its case, subject-id, resource-id,
//! action-id and the three current-time attributes, and a bare LDAP-shaped
//! name in any subject category.
//!
//! **AN UNDECLARED MEMBER IS A REFUSAL, NEVER SKIPPED** ([`walk`]): a member
//! dropped without a word would leave a policy deciding about a question
//! nobody asked.
//!
//! WHAT IS NOT NODE'S, WORD FOR WORD: where a string will not parse at the
//! row's datatype, the sentence quotes this engine's error. The kind of the
//! problem is the contract.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::builder::AuthzenAttribute;
use crate::datatypes::DataTypes;
use crate::js::{js_keys, js_length, js_slice, js_space};
use crate::model::{attribute, category, types};
use crate::value::js_number_string;

/// This service's own namespace: everything in it is reserved.
pub const RESERVED_PREFIX: &str = "urn:sts:xacml:";

/// `MULTIPLICITIES`.
pub const MULTIPLICITIES: [&str; 2] = ["single", "bag"];

/// The most names in a dotted path.
pub const MAX_DEPTH: usize = 6;

/// The longest attribute identifier.
pub const MAX_ID_LENGTH: usize = 512;

/// The deepest a member may be nested (`XacmlProperties.MAX_NESTING`).
const MAX_NESTING: usize = 8;

/// The longest a string value may be (`XacmlProperties.MAX_VALUE`).
const MAX_VALUE: usize = 8192;

/// The most values a bag may carry (`XacmlProperties.MAX_BAG`).
pub const MAX_BAG: usize = 256;

/// The categories a row may name, by short name.
pub const CATEGORY_NAMES: [(&str, &str); 8] = [
    ("access-subject", category::ACCESS_SUBJECT),
    ("recipient-subject", category::RECIPIENT_SUBJECT),
    ("intermediary-subject", category::INTERMEDIARY_SUBJECT),
    ("codebase", category::CODEBASE),
    ("requesting-machine", category::REQUESTING_MACHINE),
    ("resource", category::RESOURCE),
    ("action", category::ACTION),
    ("environment", category::ENVIRONMENT),
];

/// The datatypes a row may name, by short name: every one the engine has
/// but `xpathExpression`, which a JSON value cannot carry.
pub const TYPE_NAMES: [(&str, &str); 16] = [
    ("string", types::STRING),
    ("boolean", types::BOOLEAN),
    ("integer", types::INTEGER),
    ("double", types::DOUBLE),
    ("time", types::TIME),
    ("date", types::DATE),
    ("dateTime", types::DATETIME),
    ("dayTimeDuration", types::DAYTIME_DURATION),
    ("yearMonthDuration", types::YEARMONTH_DURATION),
    ("anyURI", types::ANYURI),
    ("hexBinary", types::HEXBINARY),
    ("base64Binary", types::BASE64BINARY),
    ("rfc822Name", types::RFC822NAME),
    ("x500Name", types::X500NAME),
    ("dnsName", types::DNSNAME),
    ("ipAddress", types::IPADDRESS),
];

/// The subject categories, where a bare name is a directory attribute.
const SUBJECT_CATEGORIES: [&str; 5] = [
    category::ACCESS_SUBJECT,
    category::RECIPIENT_SUBJECT,
    category::INTERMEDIARY_SUBJECT,
    category::CODEBASE,
    category::REQUESTING_MACHINE,
];

/// XACML's own identifiers the adapter fills, or the PDP supplies.
const RESERVED_IDS: [&str; 6] = [
    attribute::SUBJECT_ID,
    attribute::RESOURCE_ID,
    attribute::ACTION_ID,
    attribute::CURRENT_TIME,
    attribute::CURRENT_DATE,
    attribute::CURRENT_DATETIME,
];

// Two constant patterns; one that did not compile would match nothing, which
// refuses a path and calls no name a directory's.
static SEGMENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_$@:-]{1,64}$").ok());
static BARE_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9;-]*$").ok());

fn matches(pattern: &Option<Regex>, text: &str) -> bool {
    // `$` in Rust's syntax is the end of the text, as in JavaScript.
    pattern.as_ref().is_some_and(|re| re.is_match(text))
}

/// `names(...).join(', ')` over a table of short names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn short_names(table: &[(&str, &str)]) -> String {
    let names: Vec<&str> = table.iter().map(|(name, _)| *name).collect();
    names.join(", ")
}

/// Why an attribute identifier is reserved in a category, or `None`
/// (`reservedProblem()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn reserved_problem(id: &str, category_uri: &str) -> Option<String> {
    if id.to_lowercase().starts_with(RESERVED_PREFIX) {
        return Some(format!(
            "\"{id}\" is in this service's own namespace \
             ({RESERVED_PREFIX}), where every trusted fact lives — the \
             roles, the realm, the protocol, the caller and its application. \
             A request-supplied attribute suppresses the PIP, so a row \
             mapping onto one would let a caller forge it"
        ));
    }
    if RESERVED_IDS.contains(&id) {
        return Some(format!(
            "\"{id}\" is filled by the adapter from the request's own \
             identifiers (AuthZEN's subject.id, action.name or resource.id; \
             an authorization detail's trusted facts), or supplied by the \
             PDP, and from nothing else"
        ));
    }
    if is_directory_name(id, category_uri) {
        return Some(format!(
            "\"{id}\" in a subject category is read as the subject's \
             directory attribute, and for a subject this realm resolves the \
             directory is authoritative. Send the member under an identifier \
             of your own, such as urn:example:{id}"
        ));
    }
    None
}

/// `isDirectoryName()`: a bare name in a subject category.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_directory_name(id: &str, category_uri: &str) -> bool {
    SUBJECT_CATEGORIES.contains(&category_uri) && matches(&BARE_NAME, id)
}

fn named_in(
    table: &'static [(&'static str, &'static str)],
    text: &str,
) -> Option<&'static str> {
    table
        .iter()
        .find(|(name, uri)| *name == text || *uri == text)
        .map(|(_, uri)| *uri)
}

/// `categoryOf()`: the category a short name or a URI names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn category_of(text: &str) -> Option<&'static str> {
    named_in(&CATEGORY_NAMES, text)
}

/// `dataTypeOf()`: the datatype a short name or a URI names; a string when
/// nothing is said.
#[tracing::instrument(level = "debug", skip_all)]
pub fn data_type_of(text: &str) -> Option<&'static str> {
    named_in(&TYPE_NAMES, if text.is_empty() { "string" } else { text })
}

/// `segmentsOf()`: a dotted path's names, or `None` when it is not one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn segments_of(text: &str) -> Option<Vec<&str>> {
    let segments: Vec<&str> = text.split('.').collect();
    (segments.len() <= MAX_DEPTH
        && segments.iter().all(|one| matches(&SEGMENT, one)))
    .then_some(segments)
}

/// `idShaped()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn id_shaped(id: &str) -> bool {
    !id.is_empty()
        && js_length(id) <= MAX_ID_LENGTH
        && !id.chars().any(js_space)
}

/// What [`walk`] needs of a row, whoever's it is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WalkRow<'a> {
    pub path: &'a str,
    pub attribute_id: &'a str,
    pub category: &'a str,
    pub data_type: &'a str,
    pub multiplicity: &'a str,
}

/// What is wrong with one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Undeclared,
    Null,
    Type,
    Array,
    Object,
    Depth,
}

/// One member that cannot reach the policy: its kind, its name cut to 200,
/// and the sentence (empty for an undeclared one, whose sentence is the
/// reader's own).
#[derive(Debug, Clone, PartialEq)]
pub struct Problem {
    pub kind: Kind,
    pub named: String,
    pub message: String,
}

fn problem(kind: Kind, named: &str, message: String) -> Problem {
    Problem {
        kind,
        named: js_slice(named, 200),
        message,
    }
}

/// What a walk has gathered: the attributes, and every path supplied.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Walked {
    pub attributes: Vec<AuthzenAttribute>,
    pub supplied: Vec<String>,
}

/// One walk of a JSON object against the rows that declare its members
/// (`walk()`).
pub struct Walk<'a> {
    /// Put before every name shown and supplied, such as
    /// `subject.properties.`.
    pub shown: &'a str,
    pub rows: &'a [WalkRow<'a>],
    /// The paths left out on purpose. Only an authorization detail has any.
    pub skip: Option<&'a dyn Fn(&str) -> bool>,
}

impl Walk<'_> {
    /// Maps each declared member and stops at the first that is not. Bounded
    /// by the rows: it goes no deeper than a row's path does.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn run(
        &self,
        value: &Map<String, Value>,
        out: &mut Walked,
    ) -> Result<(), Problem> {
        self.level(value, "", 0, out)
    }

    fn level(
        &self,
        value: &Map<String, Value>,
        prefix: &str,
        depth: usize,
        out: &mut Walked,
    ) -> Result<(), Problem> {
        for key in js_keys(value) {
            let path = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            if self.skip.is_some_and(|skip| skip(&path)) {
                continue;
            }
            let named = format!("{}{path}", self.shown);
            let member = value.get(key).unwrap_or(&Value::Null);
            let row = self.rows.iter().find(|one| one.path == path);
            let Some(row) = row else {
                let below = format!("{path}.");
                let branch =
                    self.rows.iter().any(|one| one.path.starts_with(&below));
                let Some(deeper) = member.as_object().filter(|_| branch) else {
                    return Err(problem(
                        Kind::Undeclared,
                        &named,
                        String::new(),
                    ));
                };
                out.supplied.push(named.clone());
                if depth + 1 > MAX_NESTING {
                    let shown = js_slice(&named, 200);
                    return Err(problem(
                        Kind::Depth,
                        &named,
                        format!("{shown} is nested too deeply."),
                    ));
                }
                self.level(deeper, &path, depth + 1, out)?;
                continue;
            };
            if member.is_null() {
                return Err(problem(
                    Kind::Null,
                    &named,
                    format!(
                        "{} is null, which is neither an empty value nor an \
                         absent one. Leave the member out, or send a value.",
                        js_slice(&named, 200)
                    ),
                ));
            }
            out.supplied.push(named.clone());
            let values =
                values_of(row.data_type, row.multiplicity, member, &named)?;
            out.attributes.push(AuthzenAttribute {
                category: row.category.to_string(),
                attribute_id: row.attribute_id.to_string(),
                data_type: row.data_type.to_string(),
                values,
            });
        }
        Ok(())
    }
}

/// A JSON value's `typeof`, for a message.
fn type_of(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "boolean",
        _ => "object",
    }
}

/// `valuesOf()`: one member's JSON value as the lexical values its row
/// sends.
#[tracing::instrument(level = "debug", skip_all)]
pub fn values_of(
    data_type: &str,
    multiplicity: &str,
    member: &Value,
    named: &str,
) -> Result<Vec<String>, Problem> {
    let shown = js_slice(named, 200);
    let bag = multiplicity == "bag";
    if member.is_object() {
        let what = if bag { "bag of values" } else { "value" };
        return Err(problem(
            Kind::Object,
            named,
            format!(
                "{shown} is an object, and its row sends one {what}. A \
                 nested object reaches a request only through rows for its \
                 own members ({shown}.<member>)."
            ),
        ));
    }
    let list = match member {
        Value::Array(_) if !bag => {
            return Err(problem(
                Kind::Array,
                named,
                format!(
                    "{shown} is an array, and its row sends a single value. \
                     A row whose multiplicity is bag takes an array."
                ),
            ))
        }
        Value::Array(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    if list.len() > MAX_BAG {
        return Err(problem(
            Kind::Array,
            named,
            format!("{shown} carries more than {MAX_BAG} values."),
        ));
    }
    let mut lexical = Vec::with_capacity(list.len());
    for one in list {
        if one.is_null() {
            return Err(problem(
                Kind::Null,
                named,
                format!("{shown} holds a null, which is not a value."),
            ));
        }
        if one.is_object() || one.is_array() {
            return Err(problem(
                Kind::Object,
                named,
                format!(
                    "{shown} holds an object or an array; a bag is of scalars."
                ),
            ));
        }
        let Some(text) = lexical_of(data_type, one) else {
            return Err(problem(
                Kind::Type,
                named,
                format!(
                    "{shown} is a JSON {}, and its row sends {}. {}",
                    type_of(one),
                    type_name(data_type),
                    type_advice(data_type)
                ),
            ));
        };
        if let Err(error) = DataTypes::standard().parse(data_type, &text) {
            return Err(problem(
                Kind::Type,
                named,
                format!(
                    "{shown} is not a valid {}: {}",
                    type_name(data_type),
                    js_slice(&error.message, 200)
                ),
            ));
        }
        lexical.push(text);
    }
    Ok(lexical)
}

/// The largest integer a JavaScript number holds exactly.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// `lexicalOf()`: the lexical form of one JSON scalar at a datatype, or
/// `None` when that JSON type may not reach it. A string reaches every type
/// (parsed after); a boolean only a boolean; a number only an integer — and
/// then only a whole one — or a double. A number is read as JavaScript reads
/// it, a double, so `3.0` is the whole number 3 and an integer past 2^53 is
/// not one exactly.
#[tracing::instrument(level = "debug", skip_all)]
pub fn lexical_of(type_uri: &str, value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            (js_length(text) <= MAX_VALUE).then(|| text.clone())
        }
        Value::Bool(b) => (type_uri == types::BOOLEAN).then(|| b.to_string()),
        Value::Number(number) => {
            let n = number.as_f64().filter(|n| n.is_finite())?;
            let fits = match type_uri {
                types::INTEGER => {
                    n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER
                }
                types::DOUBLE => true,
                _ => false,
            };
            fits.then(|| js_number_string(n))
        }
        _ => None,
    }
}

/// `typeName()`: a datatype's short name, for a message.
#[tracing::instrument(level = "debug", skip_all)]
pub fn type_name(type_uri: &str) -> &str {
    TYPE_NAMES
        .iter()
        .find(|(_, uri)| *uri == type_uri)
        .map_or(type_uri, |(name, _)| *name)
}

/// `typeAdvice()`: what a caller should send for a datatype.
fn type_advice(type_uri: &str) -> &'static str {
    match type_uri {
        types::BOOLEAN => "Send true or false.",
        types::INTEGER => "Send a whole number; a fraction is refused.",
        types::DOUBLE => "Send a number.",
        types::STRING => {
            "Send a string; a number or a boolean is not quietly one."
        }
        _ => "Send a string in its lexical form.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_are_read_as_javascript_reads_them() {
        assert_eq!(lexical_of(types::INTEGER, &json!(3.0)).unwrap(), "3");
        assert!(lexical_of(types::INTEGER, &json!(1.5)).is_none());
        assert!(
            lexical_of(types::INTEGER, &json!(9007199254740993u64)).is_none()
        );
        assert_eq!(lexical_of(types::DOUBLE, &json!(2.5)).unwrap(), "2.5");
        assert_eq!(lexical_of(types::DOUBLE, &json!(1e21)).unwrap(), "1e+21");
        assert!(lexical_of(types::STRING, &json!(3)).is_none());
        assert!(lexical_of(types::STRING, &json!(true)).is_none());
        assert_eq!(lexical_of(types::BOOLEAN, &json!(true)).unwrap(), "true");
    }

    #[test]
    fn a_path_is_at_most_six_names() {
        assert!(segments_of("a.b.c.d.e.f").is_some());
        assert!(segments_of("a.b.c.d.e.f.g").is_none());
        for not_one in ["", ".", "a..b", "a b", "a\n"] {
            assert!(segments_of(not_one).is_none(), "{not_one:?}");
        }
    }

    #[test]
    fn a_reserved_identifier_is_refused_whatever_its_case() {
        for id in ["urn:sts:xacml:role", "URN:STS:XACML:Role"] {
            assert!(reserved_problem(id, category::RESOURCE).is_some());
        }
        assert!(reserved_problem("mail", category::ACCESS_SUBJECT).is_some());
        assert!(reserved_problem("mail", category::RESOURCE).is_none());
    }
}
