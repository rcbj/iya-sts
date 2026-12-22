// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a read asks for (RFC 7644 section 3.4.2): the parameters, the
//! filter, the order and the page, and the ListResponse they come to.

use std::cmp::Ordering;

use serde_json::{json, Map, Value};
use sts_core::errors::codes;
use sts_core::log::tag;

use crate::discovery::LIST_SCHEMA;
use crate::error::{ScimError, ScimType, Thrown};
use crate::filter::{self, Filter, Folded};
use crate::instance::{Instance, Step};
use crate::js;
use crate::schema::Schema;

/// The longest text read as a filter.
pub const QUERY_MAX: usize = 4096;

/// The schema of a `.search` body.
pub const SEARCH_SCHEMA: &str =
    "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

// How many resources a page holds where nothing says.
const PAGE: i64 = 20;

const TEXTS: [&str; 5] = [
    "filter",
    "attributes",
    "excludedAttributes",
    "sortBy",
    "sortOrder",
];

/// A read's parameters, from a query or from a `.search` body.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Params {
    pub filter: Option<String>,
    pub attributes: Option<String>,
    pub excluded_attributes: Option<String>,
    pub sort_by: Option<String>,
    pub sort_order: Option<String>,
    pub start_index: Option<i64>,
    pub count: Option<i64>,
}

fn invalid(kind: ScimType, detail: impl Into<String>) -> Thrown {
    Thrown::scim(400, Some(kind), detail)
}

// A whole number, as `Number()` reads one. One beyond an `i64` is as good
// as the largest: no list is that long.
fn whole(name: &str, text: &str, number: f64) -> Result<i64, Thrown> {
    if !number.is_finite() || number.fract() != 0.0 {
        let e = ScimError::new(
            400,
            Some(ScimType::InvalidValue),
            format!("Expected {name} to be an integer; got \"{text}\"."),
        );
        return Err(e.coded(codes::STS_SCIM_0005).into());
    }
    Ok(number as i64)
}

impl Params {
    fn put(&mut self, name: &str, value: String) {
        match name {
            "filter" => self.filter = Some(value),
            "attributes" => self.attributes = Some(value),
            "excludedAttributes" => self.excluded_attributes = Some(value),
            "sortBy" => self.sort_by = Some(value),
            _ => self.sort_order = Some(value),
        }
    }

    // No page is larger than the service says a page may be.
    fn bounded(mut self, max_results: i64) -> Params {
        self.count =
            Some(self.count.map_or(max_results, |c| c.min(max_results)));
        self
    }

    /// `queryParams()`: from a query, its names and values decoded. Of a
    /// name said twice, the first counts.
    #[tracing::instrument(level = "debug", skip(query))]
    pub fn from_query(
        query: &[(String, String)],
        max_results: i64,
    ) -> Result<Params, Thrown> {
        let first = |name: &str| {
            query
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
                .filter(|v| !v.is_empty())
        };
        let mut out = Params::default();
        for name in TEXTS {
            let Some(text) = first(name) else { continue };
            let long = js::length(text);
            if long > QUERY_MAX {
                let e = ScimError::new(
                    400,
                    Some(ScimType::InvalidFilter),
                    format!(
                        "The \"{name}\" parameter is {long} characters and \
                         the limit is {QUERY_MAX}. A filter is an expression \
                         this service parses rather than a value it \
                         compares, so its cost is a property of its length."
                    ),
                );
                return Err(e.coded(codes::STS_SCIM_0004).into());
            }
            out.put(name, text.to_string());
        }
        let number = |name: &str| {
            first(name)
                .map(|t| whole(name, t, js::to_number(t)))
                .transpose()
        };
        out.start_index = number("startIndex")?;
        out.count = number("count")?;
        Ok(out.bounded(max_results))
    }

    /// `searchParams()`: from a `.search` body.
    #[tracing::instrument(level = "debug", skip(body))]
    pub fn from_search(
        body: &Value,
        max_results: i64,
    ) -> Result<Params, Thrown> {
        let mut out = Params::default();
        for name in TEXTS {
            let text = body.get(name).map(js::string).unwrap_or_default();
            if !text.is_empty() {
                out.put(name, text);
            }
        }
        let number = |name: &str| {
            body.get(name)
                .map(|v| {
                    let text = js::string(v);
                    let number = match v {
                        Value::Null => 0.0,
                        Value::Bool(b) => f64::from(u8::from(*b)),
                        _ => js::to_number(&text),
                    };
                    whole(name, &text, number)
                })
                .transpose()
        };
        out.start_index = number("startIndex")?;
        out.count = number("count")?;
        Ok(out.bounded(max_results))
    }
}

/// What a read asks for, once its expressions have been read.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    /// The filter; the id's own where one resource is asked for.
    pub filter: Option<Filter>,
    /// What each resource is cut to.
    pub cut: Option<Filter>,
    sort_by: Option<String>,
    descending: bool,
    start_index: i64,
    count: i64,
}

fn cut_of(params: &Params) -> Result<Option<Filter>, Thrown> {
    let listed = |name: &str, text: &str| {
        if js::trim(text).is_empty() {
            return Err(invalid(
                ScimType::InvalidFilter,
                format!("Expected {name} to be a comma-separated list string"),
            ));
        }
        Ok(())
    };
    let mut out = None;
    if let Some(text) = &params.excluded_attributes {
        listed("excludedAttributes", text)?;
        out = Some(filter::unwanted(text)?);
    }
    if let Some(text) = &params.attributes {
        listed("attributes", text)?;
        out = Some(filter::wanted(text)?);
    }
    Ok(out)
}

impl Query {
    /// A read, a change or a delete of the resource with this id.
    #[tracing::instrument(level = "debug", skip(params))]
    pub fn one(id: &str, params: &Params) -> Result<Query, Thrown> {
        let filter = Filter::new(&format!("id eq \"{id}\""))?;
        Query::with(Some(filter), params)
    }

    /// A list, or a create.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn many(params: &Params) -> Result<Query, Thrown> {
        let filter = match &params.filter {
            None => None,
            Some(text) if js::trim(text).is_empty() => {
                return Err(invalid(
                    ScimType::InvalidFilter,
                    "Expected filter to be a non-empty string",
                ))
            }
            Some(text) => Some(Filter::new(text)?),
        };
        Query::with(filter, params)
    }

    fn with(filter: Option<Filter>, params: &Params) -> Result<Query, Thrown> {
        Ok(Query {
            filter,
            cut: cut_of(params)?,
            sort_by: params.sort_by.clone(),
            descending: params.sort_order.as_deref() == Some("descending"),
            start_index: params.start_index.unwrap_or(1).max(1),
            count: params.count.unwrap_or(PAGE).max(0),
        })
    }
}

/// `applyFilter()`: which resources a filter keeps, by their place. One
/// that cannot be evaluated is refused rather than answered with an empty
/// list: the two are different answers.
#[tracing::instrument(level = "debug", skip_all, fields(n = values.len()))]
pub fn keep(
    filter: Option<&Filter>,
    values: &[Value],
    schema: &Schema,
) -> Result<Vec<usize>, Thrown> {
    let Some(filter) = filter else {
        return Ok((0..values.len()).collect());
    };
    let folded = Folded::new(filter, schema)?;
    folded.matches(values).map_err(|e| {
        tracing::warn!(
            "{}scim: a filter could not be evaluated ({e}). This is refused \
             rather than answered with an empty list, because \"no results\" \
             and \"I could not read your filter\" are different answers and \
             a client can only act on the second.",
            tag(codes::STS_SCIM_0006)
        );
        let why = match &e {
            Thrown::Scim(e) => e.detail.clone(),
            Thrown::Type(text) => text.clone(),
        };
        ScimError::new(
            400,
            Some(ScimType::InvalidFilter),
            format!(
                "This filter could not be evaluated against the resources \
                 here: {why}"
            ),
        )
        .coded(codes::STS_SCIM_0006)
        .into()
    })
}

// ---------------------------------------------------------------------------
// The page.
// ---------------------------------------------------------------------------

// What a resource is sorted by: of a list, the primary value or the first.
fn sorted_by<'v>(one: &'v Instance<'_>, path: &str) -> Option<&'v Value> {
    let first = |value: &'v Value| -> Option<&'v Value> {
        let Value::Array(items) = value else {
            return Some(value);
        };
        let primary = |v: &&Value| v.get("primary").is_some_and(js::truthy);
        let head = items.first();
        let chosen = items.iter().find(primary).or(head);
        chosen
            .and_then(|v| v.get("value"))
            .filter(|v| !v.is_null())
            .or(head)
    };
    let mut parts = path.split('.');
    let top = Step::Key(parts.next()?.to_string());
    let mut node = first(one.at(&[top])?)?;
    for part in parts {
        let Value::Object(map) = node else {
            return None;
        };
        let lower = || map.iter().find(|(k, _)| k.to_lowercase() == part);
        node = first(map.get(part).or_else(|| lower().map(|(_, v)| v))?)?;
    }
    (!node.is_null()).then_some(node)
}

fn order(a: Option<&Value>, b: Option<&Value>) -> Ordering {
    let (a, b) = match (a, b) {
        (None, None) => return Ordering::Equal,
        (None, _) => return Ordering::Greater,
        (_, None) => return Ordering::Less,
        (Some(a), Some(b)) => (a, b),
    };
    if let (Some(a), Some(b)) = (a.as_f64(), b.as_f64()) {
        return a.partial_cmp(&b).unwrap_or(Ordering::Equal);
    }
    let (a, b) = (js::string(a), js::string(b));
    if js::is_iso_date(&a) && js::is_iso_date(&b) {
        return js::date_ms(&a).cmp(&js::date_ms(&b));
    }
    js::locale_compare(&a, &b)
}

fn place(at: i64) -> usize {
    usize::try_from(at).unwrap_or(usize::MAX)
}

/// The ListResponse: the resources in the order and the page asked for.
#[tracing::instrument(level = "debug", skip_all, fields(n = found.len()))]
pub fn page(mut found: Vec<Instance<'_>>, query: &Query) -> Value {
    let total = found.len();
    if let Some(path) = &query.sort_by {
        found.sort_by(|a, b| order(sorted_by(a, path), sorted_by(b, path)));
        if query.descending {
            found.reverse();
        }
    }
    let skipped = place(query.start_index - 1);
    let resources: Vec<Value> = found
        .into_iter()
        .skip(skipped)
        .take(place(query.count))
        .map(Instance::into_value)
        .collect();
    let size = resources.len();
    json!({
        "schemas": [LIST_SCHEMA],
        "Resources": resources,
        "startIndex": query.start_index,
        "itemsPerPage": size,
        "totalResults": total,
    })
}

// ---------------------------------------------------------------------------
// The search across both resource types.
// ---------------------------------------------------------------------------

/// `SearchRequest`: a `.search` across every resource type.
#[derive(Debug, Clone, PartialEq)]
pub struct Search {
    /// What each type is read with. It carries no order and no page.
    pub each: Query,
    /// The order and the page of what they come to together.
    pub all: Query,
}

impl Search {
    /// The search a body's parameters ask for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(params: &Params) -> Result<Search, Thrown> {
        let refused = |what: &str, kind: &str| {
            invalid(
                ScimType::InvalidValue,
                format!("Expected '{what}' parameter to be {kind}"),
            )
        };
        let blank = |text: &Option<String>| {
            text.as_deref().is_some_and(|t| js::trim(t).is_empty())
        };
        let names = |text: &Option<String>| {
            let text = text.as_deref().unwrap_or_default();
            let kept: Vec<&str> = text
                .split(',')
                .map(js::trim)
                .filter(|p| !p.is_empty())
                .collect();
            (!kept.is_empty()).then(|| kept.join(","))
        };
        if blank(&params.filter) {
            return Err(refused("filter", "a non-empty string"));
        }
        if blank(&params.sort_by) {
            return Err(refused("sortBy", "a non-empty string"));
        }
        let orders = ["ascending", "descending"];
        if params
            .sort_order
            .as_deref()
            .is_some_and(|o| !orders.contains(&o))
        {
            return Err(refused(
                "sortOrder",
                "either 'ascending' or 'descending'",
            ));
        }
        if params.start_index.is_some_and(|n| n < 1) {
            return Err(refused("startIndex", "a positive integer"));
        }
        if params.count.is_some_and(|n| n < 1) {
            return Err(refused("count", "a positive integer"));
        }
        let each = Query::many(&Params {
            filter: params.filter.clone(),
            attributes: names(&params.attributes),
            excluded_attributes: names(&params.excluded_attributes),
            ..Params::default()
        })?;
        let all = Query::with(
            None,
            &Params {
                sort_by: params.sort_by.clone(),
                sort_order: params.sort_order.clone(),
                start_index: params.start_index,
                count: params.count,
                ..Params::default()
            },
        )?;
        Ok(Search { each, all })
    }

    // A hot path: a cut of a list, so no span.
    /// What one type gives to the whole: its first page.
    pub fn first_page<T>(&self, mut found: Vec<T>) -> Vec<T> {
        found.truncate(place(self.each.count));
        found
    }
}

/// A `.search` body's own check: that it says it is one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn is_search(body: &Value) -> Result<(), Thrown> {
    let empty = Map::new();
    let said = body.as_object().unwrap_or(&empty).get("schemas");
    let says = said
        .and_then(Value::as_array)
        .is_some_and(|l| l.iter().any(|v| v == SEARCH_SCHEMA));
    if says {
        return Ok(());
    }
    Err(ScimError::new(
        400,
        Some(ScimType::InvalidSyntax),
        format!(
            "A .search body must carry schemas: [\"{SEARCH_SCHEMA}\"] (RFC \
             7644 section 3.4.3)."
        ),
    )
    .coded(codes::STS_SCIM_0018)
    .into())
}
