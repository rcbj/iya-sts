// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /xacml/pip`: the Policy Information Point asked from outside, by an
//! enforcement point whose own engine has no directory. The attributes asked
//! for are resolved as the embedded engine resolves them ([`crate::pip`]),
//! and what has no value is answered with the reason.

use sts_core::errors::{codes, ErrorCode};
use sts_xacml::builder::vocabulary as v;
use sts_xacml::datatypes::DataTypes;
use sts_xacml::model::{attribute, category, NS_XACML};
use sts_xacml::pdp::AttributeResolver;
use sts_xacml::policy::Designator;
use sts_xacml::xml::{escape, parse_pip_query, PipProblem, PipQuery, NS_PIP};

use crate::engine::Engine;
use crate::js::{self, Object};
use crate::pip::{
    attribute_of, directory_attribute_for, subject_kind_of, subject_of,
    Resolver, ATTRIBUTE_PREFIX,
};
use crate::ports::{Asked, Fault};

/// `validation.CAP`: a document, an identifier and a name.
const MOST_TEXT: usize = 1_048_576;
const MOST_IDENTIFIER: usize = 256;
const MOST_NAME: usize = 256;

/// Why a query is answered 400.
#[derive(Debug, Clone, PartialEq)]
pub struct NotAsked {
    pub code: ErrorCode,
    pub why: String,
}

/// The answer, and what the audit row says of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Told {
    pub document: String,
    pub subject: String,
    pub asked: Vec<String>,
    pub answered: usize,
}

/// `pipFail()`'s document.
#[tracing::instrument(level = "debug")]
pub fn error_document(error: &str, description: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PIPError \
         xmlns=\"{NS_PIP}\" error=\"{}\">\n  <Description>{}</Description>\n\
         </PIPError>\n",
        escape(error),
        escape(description)
    )
}

fn scalar_problem(what: &str, text: &str, most: usize) -> Option<String> {
    let length = js::length(text);
    if length > most {
        return Some(format!(
            "the {what} is {length} characters and the limit is {most}. It \
             is echoed back in <Unresolved>, written into this service's \
             audit log, and held in memory while the query is answered, so \
             its length is not the caller's to choose."
        ));
    }
    let is_control = |c: char| c < ' ' || c == '\u{7f}';
    text.contains(is_control).then(|| {
        format!(
            "the {what} carries a control character. It is written into an \
             XML attribute value and into a log line, and neither is a \
             place for one."
        )
    })
}

/// The query read and bounded.
fn read(text: &str, most: usize) -> Result<PipQuery, NotAsked> {
    let wrong = |why: String| NotAsked {
        code: codes::STS_XACML_0023,
        why,
    };
    let length = js::length(text);
    if js::trim(text).is_empty() {
        return Err(wrong(
            "the PIP query is empty. An empty body is not a document this \
             service can read anything out of."
                .to_string(),
        ));
    }
    if length > MOST_TEXT {
        return Err(wrong(format!(
            "the PIP query is {length} characters and the limit is \
             {MOST_TEXT}."
        )));
    }
    let query =
        parse_pip_query(text, most).map_err(|problem| match problem {
            PipProblem::Syntax(why) => wrong(why),
            PipProblem::TooMany(named) => NotAsked {
                code: codes::STS_XACML_0024,
                why: format!(
                    "A PIP query may name at most {most} designators \
                 (xacml.pipMaxDesignators); this one named {named}."
                ),
            },
        })?;
    let fields = query.designators.iter().flat_map(|one| {
        [
            ("category", &one.category),
            ("attributeId", &one.attribute_id),
            ("dataType", &one.data_type),
        ]
    });
    let subject = subject_of(&query.request).unwrap_or("");
    let problem = fields
        .into_iter()
        .find_map(|(what, text)| scalar_problem(what, text, MOST_IDENTIFIER))
        .or_else(|| scalar_problem("subject-id", subject, MOST_NAME));
    match problem {
        None => Ok(query),
        Some(why) => Err(NotAsked {
            code: codes::STS_XACML_0025,
            why,
        }),
    }
}

/// `pipWhy()`: why an attribute has no value.
fn why_none(
    designator: &Designator,
    subject: &str,
    kind: &str,
    entry: Option<&Object>,
) -> String {
    let id = attribute::SUBJECT_ID;
    if designator.category != category::ACCESS_SUBJECT {
        return "Only the access-subject category is resolved by this PIP: a \
                resource or environment designator has no directory entry \
                to be looked up on."
            .to_string();
    }
    if designator.attribute_id == v::ROLE {
        if subject.is_empty() {
            return format!(
                "The request names no {id}, so there is nobody whose roles \
                 could be resolved."
            );
        }
        // The article is said twice, as Node says it.
        let kind = match kind {
            "application" => "a an application",
            _ => "a a person",
        };
        return format!(
            "\"{subject}\" holds no configured role in this realm (as \
             {kind}). Only configured roles are resolved here; the built-in \
             ones describe the request and are the PEP's to assert."
        );
    }
    let Some(name) = directory_attribute_for(&designator.attribute_id) else {
        return format!(
            "That AttributeId is not a directory attribute name. This PIP \
             accepts a bare LDAP name (mail, employeeType) or the prefix \
             {ATTRIBUTE_PREFIX}<name>; a standard XACML URI is deliberately \
             never mapped to an entry, because a policy could then silently \
             read a different subject-id from the one being decided about."
        );
    };
    if subject.is_empty() {
        return format!(
            "The request names no {id}, so there is no entry to read. That \
             is an ordinary request rather than an error."
        );
    }
    let Some(entry) = entry else {
        return format!(
            "No directory entry resolves from the subject \"{subject}\"."
        );
    };
    let Some(raw) = attribute_of(entry, name) else {
        return format!(
            "The entry for \"{subject}\" does not hold \"{name}\"."
        );
    };
    format!(
        "The entry for \"{subject}\" holds {} value(s) for \"{name}\", and \
         none of them parses as {}. Each was dropped with a warning rather \
         than making the decision Indeterminate: one bad value among five \
         must not take the other four with it.",
        raw.as_array().map_or(1, Vec::len),
        designator.data_type
    )
}

/// `writePipResponse()`: the values by category, in the order each category
/// was first asked for, then what had none.
fn written(
    answers: &[(&Designator, Vec<String>)],
    unresolved: &[(&Designator, String)],
) -> String {
    let mut parts = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
        format!("<PIPResponse xmlns=\"{NS_PIP}\">"),
    ];
    let mut categories: Vec<&str> = Vec::new();
    for (one, _) in answers {
        if !categories.contains(&one.category.as_str()) {
            categories.push(&one.category);
        }
    }
    for category in categories {
        parts.push(format!(
            "  <Attributes xmlns=\"{NS_XACML}\" Category=\"{}\">",
            escape(category)
        ));
        let of = answers.iter().filter(|(one, _)| one.category == category);
        for (one, values) in of {
            parts.push(format!(
                "    <Attribute AttributeId=\"{}\" IncludeInResult=\"false\">",
                escape(&one.attribute_id)
            ));
            for value in values {
                parts.push(format!(
                    "      <AttributeValue DataType=\"{}\">{}\
                     </AttributeValue>",
                    escape(&one.data_type),
                    escape(value)
                ));
            }
            parts.push("    </Attribute>".to_string());
        }
        parts.push("  </Attributes>".to_string());
    }
    if !unresolved.is_empty() {
        parts.push("  <Unresolved>".to_string());
        for (one, why) in unresolved {
            parts.push(format!(
                "    <Designator Category=\"{}\" AttributeId=\"{}\" \
                 DataType=\"{}\" MustBePresent=\"{}\">",
                escape(&one.category),
                escape(&one.attribute_id),
                escape(&one.data_type),
                one.must_be_present
            ));
            parts.push(format!("      <Reason>{}</Reason>", escape(why)));
            parts.push("    </Designator>".to_string());
        }
        parts.push("  </Unresolved>".to_string());
    }
    parts.push("</PIPResponse>".to_string());
    parts.join("\n") + "\n"
}

/// Answers a query, which names at most `most` attributes. A directory that
/// cannot be read is a fault and never an answer without the values.
#[tracing::instrument(level = "debug", skip(engine, text))]
pub fn answer(
    engine: &Engine,
    realm: &str,
    text: &str,
    most: usize,
) -> Asked<Result<Told, NotAsked>> {
    let query = match read(text, most) {
        Ok(query) => query,
        Err(refused) => return Ok(Err(refused)),
    };
    let request = &query.request;
    let subject = subject_of(request).unwrap_or("");
    let information = engine.information();
    let entry = if subject.is_empty() {
        None
    } else {
        information.entry_of(realm, subject)?
    };
    let resolver =
        Resolver::new(information, engine.registers(), realm, request);
    let types = DataTypes::standard();
    let mut answers = Vec::new();
    let mut unresolved = Vec::new();
    for one in &query.designators {
        let values = resolver.resolve(one);
        if values.is_empty() {
            let kind = subject_kind_of(request);
            unresolved
                .push((one, why_none(one, subject, kind, entry.as_ref())));
            continue;
        }
        let written: Result<Vec<String>, _> = values
            .iter()
            .map(|value| types.write(&one.data_type, value))
            .collect();
        answers.push((one, written.map_err(|e| Fault(e.message))?));
    }
    if let Some(fault) = resolver.fault() {
        return Err(fault);
    }
    Ok(Ok(Told {
        document: written(&answers, &unresolved),
        subject: subject.to_string(),
        asked: query
            .designators
            .iter()
            .map(|one| one.attribute_id.clone())
            .collect(),
        answered: answers.len(),
    }))
}
