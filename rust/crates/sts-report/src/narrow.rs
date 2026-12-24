// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A FILTER LETS A READ BE NARROWED BY (`report/sources.ts`, #985): the
//! questions an index answers whose rows together hold every row the filter
//! can match, and the refusals of a read none of them narrows.

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;

use crate::catalog::{flag, Catalog};
use crate::js::date_parse;
use crate::properties::{CANDIDATE_CAP, INDEX_LOOKUP_CAP, NEEDLE_MIN};
use crate::query::Plan;
use crate::refusal::Refusal;

/// How a lookup asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Any of the values, exactly.
    Is(Vec<String>),
    /// A substring, in lower case.
    Contains(String),
    /// From the first instant, in milliseconds, up to and without the
    /// second; `None` is no bound on that side.
    Between(Option<i64>, Option<i64>),
}

/// One question an index answers (`Lookup`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub field: String,
    pub ask: Ask,
}

fn is_exact(all: &[Lookup]) -> bool {
    all.iter().all(|one| matches!(one.ask, Ask::Is(_)))
}

fn leaf(node: &Json, indexed: &dyn Fn(&str) -> Vec<String>) -> Option<Lookup> {
    let field = node["field"].as_str().unwrap_or("");
    let op = node["op"].as_str().unwrap_or("");
    if !indexed(field).iter().any(|one| one == op) {
        return None;
    }
    let value = &node["value"];
    let ask = match op {
        "eq" | "in" => {
            let list = match value.as_array() {
                Some(list) if op == "in" => list.as_slice(),
                _ if op == "eq" => std::slice::from_ref(value),
                _ => &[],
            };
            let values: Vec<String> = list
                .iter()
                .map(|one| one.as_str().filter(|s| !s.trim().is_empty()))
                .map(|one| one.map(str::to_string))
                .collect::<Option<_>>()?;
            // The lock is indexed and its absence is not (#1028): everybody
            // else is no narrower a read.
            let not_locked =
                field == "status" && values.iter().any(|one| one != "locked");
            if values.is_empty() || not_locked {
                return None;
            }
            Ask::Is(values)
        }
        "lt" | "le" | "gt" | "ge" => {
            let at = match value {
                Json::Number(at) => at.as_f64()? as i64,
                other => date_parse(other.as_str().unwrap_or(""))?,
            };
            // `le` and `gt` move by a second, which is what the directory's
            // times resolve.
            match op {
                "ge" => Ask::Between(Some(at), None),
                "gt" => Ask::Between(Some(at + 1000), None),
                "lt" => Ask::Between(None, Some(at)),
                _ => Ask::Between(None, Some(at + 1000)),
            }
        }
        "contains" | "startsWith" => {
            let needle = value.as_str().unwrap_or("").trim().to_lowercase();
            if needle.encode_utf16().count() < NEEDLE_MIN {
                return None;
            }
            Ask::Contains(needle)
        }
        _ => return None,
    };
    Some(Lookup {
        field: field.to_string(),
        ask,
    })
}

// Two bounds on one date are one span (#1028).
fn span(first: &Lookup, bounds: &[Lookup]) -> Lookup {
    let (mut from, mut to) = (None, None);
    for one in bounds.iter().filter(|one| one.field == first.field) {
        if let Ask::Between(low, high) = &one.ask {
            from = from.max(*low);
            to = match (to, *high) {
                (Some(a), Some(b)) => Some(std::cmp::min::<i64>(a, b)),
                (a, b) => a.or(b),
            };
        }
    }
    Lookup {
        field: first.field.clone(),
        ask: Ask::Between(from, to),
    }
}

/// `reportIndexedLookups()`: an `and` is the lookups of one of its arms, an
/// `or` those of every arm; `None` where nothing narrows the read.
#[tracing::instrument(level = "debug", skip_all)]
pub fn lookups(
    node: &Json,
    indexed: &dyn Fn(&str) -> Vec<String>,
) -> Option<Vec<Lookup>> {
    asked(node, indexed, 0)
}

fn asked(
    node: &Json,
    indexed: &dyn Fn(&str) -> Vec<String>,
    depth: usize,
) -> Option<Vec<Lookup>> {
    if !node.is_object() || depth > 4 {
        return None;
    }
    let arms = node["args"].as_array().into_iter().flatten();
    let mut arms = arms.map(|arm| asked(arm, indexed, depth + 1));
    match node["op"].as_str() {
        Some("and") => {
            let mut best: Option<Vec<Lookup>> = None;
            let mut bounds = Vec::new();
            for arm in arms.flatten() {
                if let [Lookup {
                    ask: Ask::Between(..),
                    ..
                }] = arm.as_slice()
                {
                    bounds.push(arm[0].clone());
                }
                if best
                    .as_ref()
                    .is_none_or(|had| is_exact(&arm) && !is_exact(had))
                {
                    best = Some(arm);
                }
            }
            match best.as_deref() {
                Some(
                    [one @ Lookup {
                        ask: Ask::Between(..),
                        ..
                    }],
                ) if bounds.len() > 1 => Some(vec![span(one, &bounds)]),
                _ => best,
            }
        }
        Some("or") => {
            let all: Vec<Lookup> =
                arms.try_fold(Vec::new(), |mut all, arm| {
                    all.extend(arm?);
                    Some(all)
                })?;
            (1..=INDEX_LOOKUP_CAP).contains(&all.len()).then_some(all)
        }
        Some("not") => None,
        _ => leaf(node, indexed).map(|one| vec![one]),
    }
}

/// The lookups of a plan by its own source's indexes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn of_plan(plan: &Plan) -> Option<Vec<Lookup>> {
    let catalog = Catalog::every();
    lookups(&plan.filter, &|field| {
        catalog.indexed_for(&plan.source, field)
    })
}

/// The lookups on some of a source's fields alone (#1040): each kind is
/// asked of the filter on its own, so an `and` gives every kind it names.
#[tracing::instrument(level = "debug", skip(plan))]
pub fn of_fields(plan: &Plan, fields: &[&str]) -> Vec<Lookup> {
    let catalog = Catalog::every();
    let found = lookups(&plan.filter, &|field| {
        if fields.contains(&field) {
            catalog.indexed_for(&plan.source, field)
        } else {
            Vec::new()
        }
    });
    found.unwrap_or_default()
}

/// The values some lookups name exactly, each once.
#[tracing::instrument(level = "debug", skip_all)]
pub fn values(all: &[Lookup]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in all {
        if let Ask::Is(values) = &one.ask {
            for value in values {
                if !out.contains(value) {
                    out.push(value.clone());
                }
            }
        }
    }
    out
}

/// `reportMustVisitEverybody()`: a filter nothing narrowed, an order or a
/// count needs the last row.
#[tracing::instrument(level = "debug", skip_all)]
pub fn needs_everybody(plan: &Plan) -> bool {
    !plan.filter.is_null() || !plan.order_by.is_empty() || plan.counted
}

/// `reportAnchorRefusal()`: a filter on people that names no indexed field,
/// where the directory is a window over a database.
///
/// # Errors
/// It would read every person.
#[tracing::instrument(level = "debug", skip_all)]
pub fn anchored(plan: &Plan) -> Result<(), Refusal> {
    let catalog = Catalog::every();
    let source = &plan.source;
    let held = catalog.source(source).filter(|one| flag(one, "anchored"));
    if held.is_none() || plan.filter.is_null() || of_plan(plan).is_some() {
        return Ok(());
    }
    Err(Refusal::new(
        codes::STS_REPORT_0040,
        "invalid_query",
        format!(
            "A filter on {source} has to name an indexed field, as a \
             condition of an \"and\" or in every arm of an \"or\": {}. The \
             other fields narrow that read.",
            catalog.indexed_phrases(source).join(", ")
        ),
    )
    .logged())
}

/// `reportAuthzenInputs()`: what an AuthZEN search is asked with, off the
/// filter; `None` for every other source.
///
/// # Errors
/// One is missing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn authzen_inputs(
    plan: &Plan,
) -> Result<Option<Map<String, Json>>, Refusal> {
    let source = &plan.source;
    let Some(names) = Catalog::authzen_inputs(source) else {
        return Ok(None);
    };
    let filter = &plan.filter;
    let leaves = match filter["args"].as_array() {
        Some(all) if filter["op"] == "and" => all.as_slice(),
        _ => std::slice::from_ref(filter),
    };
    let mut given = Map::new();
    for leaf in leaves.iter().filter(|leaf| leaf["op"] == "eq") {
        let field = leaf["field"].as_str().unwrap_or("");
        let value = leaf["value"].as_str().filter(|v| !v.is_empty());
        if let Some(value) = value.filter(|_| names.iter().any(|n| n == field))
        {
            given.insert(field.into(), value.into());
        }
    }
    let missing: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| !given.contains_key(*name))
        .collect();
    if missing.is_empty() {
        return Ok(Some(given));
    }
    Err(Refusal::new(
        codes::STS_REPORT_0054,
        "invalid_query",
        format!(
            "A query on {source} is one AuthZEN search, asked with {}, each \
             as an eq filter of the top-level \"and\" (or as the whole \
             filter); missing: {}.",
            names.join(", "),
            missing.join(", ")
        ),
    )
    .logged())
}

/// `reportUnboundedFilter()`: a synchronous read of every person, which a
/// job may make.
#[tracing::instrument(level = "debug")]
pub fn reads_everybody(source: &str) -> Refusal {
    let named = Catalog::every().indexed_phrases(source).join(", ");
    Refusal::new(
        codes::STS_REPORT_0036,
        "result_too_large",
        format!(
            "This query would read every person. Filter on {named}, or run \
             it as a job."
        ),
    )
    .as_unbounded()
    .logged()
}

/// `reportTooManyCandidates()`.
#[tracing::instrument(level = "debug")]
pub fn too_many_candidates() -> Refusal {
    Refusal::new(
        codes::STS_REPORT_0041,
        "result_too_large",
        format!(
            "The filter matches more than {CANDIDATE_CAP} people. Narrow it: \
             a shorter date span, a longer name, or add a group (memberOf)."
        ),
    )
    .logged()
}

/// `reportTooManyPeople()`: an order or a count over more people than a job
/// may read.
#[tracing::instrument(level = "debug")]
pub fn too_many_people(everybody: i64, most: i64) -> Refusal {
    let named = Catalog::every().indexed_phrases("users").join(", ");
    Refusal::new(
        codes::STS_REPORT_0046,
        "result_too_large",
        format!(
            "This query would read all {everybody} people to order or count \
             them, more than a job may read ({most}). Filter on {named}."
        ),
    )
    .logged()
}

/// `reportTooManyHolders()`: a synchronous one is for a job to try, which
/// has a larger cap.
#[tracing::instrument(level = "debug")]
pub fn too_many_holders(n: i64, cap: i64, sync: bool, what: &str) -> Refusal {
    let said = if n > cap {
        format!("more than {cap}")
    } else {
        n.to_string()
    };
    let (who, how) = if sync {
        ("a synchronous query", "Run it as a job, or n")
    } else {
        ("a job", "N")
    };
    let no = Refusal::new(
        codes::STS_REPORT_0039,
        "result_too_large",
        format!(
            "This query would read {said} {what}, more than {who} may read \
             ({cap}). {how}arrow it: filter on a mechanism fewer people hold, \
             or on memberOf."
        ),
    );
    let no = if sync { no.as_unbounded() } else { no };
    no.logged()
}

/// `reportOnlyMechanisms()`: a filter that names nothing but `mechanism`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn only_mechanisms(node: &Json) -> bool {
    match node["op"].as_str() {
        None => true,
        Some("and" | "or") => node["args"]
            .as_array()
            .is_none_or(|all| all.iter().all(only_mechanisms)),
        Some("not") => only_mechanisms(&node["arg"]),
        Some(_) => node["field"] == "mechanism",
    }
}

/// A source nothing answers in this service.
#[tracing::instrument(level = "debug")]
pub fn not_available(source: &str) -> Refusal {
    Refusal::new(
        codes::STS_REPORT_0024,
        "unavailable",
        format!("The source {source} is not available in this service."),
    )
    .logged()
}
