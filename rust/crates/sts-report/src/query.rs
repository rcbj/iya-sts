// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REPORT IS A DOCUMENT (`report/query.ts`): one source of the catalog,
//! the fields to project, a filter tree, an order, a limit, a format and a
//! mode. It is not a statement, and what is refused is never repeated.
//!
//! **THE SHAPE IS THE MODEL'S.** What `QueryDocument` and the six `Filter`
//! forms of `models/api/report.tsp` say — the operators of each form, the
//! caps on every list, the language tag — is read from the document that
//! model generates ([`crate::openapi`]); the sentences are chosen here, in
//! Node's order: the source, then the scalars, the fields, the filter, and
//! only then the size.

use std::sync::LazyLock;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_registers::js::len_utf16;

use crate::catalog::{flag, Catalog};
use crate::js::{self, date_parse};
use crate::limits::Limits;
use crate::properties::{STAMP_CAP, WHERE_DEPTH};
use crate::refusal::Refusal;

type Object = Map<String, Json>;

/// JavaScript's largest safe integer, which the model's `integer` is held to.
const SAFE: f64 = 9_007_199_254_740_991.0;

/// What the model says of the filter's forms and the document's lists.
struct Shapes {
    logical: Vec<String>,
    not: Vec<String>,
    is_null: Vec<String>,
    formats: Vec<String>,
    modes: Vec<String>,
    keys: Vec<String>,
    select: usize,
    group_by: usize,
    order_by: usize,
    args: usize,
    in_min: usize,
    in_max: usize,
    param: usize,
    locale: usize,
}

static SHAPES: LazyLock<Shapes> = LazyLock::new(|| {
    let schemas = &crate::openapi::generated()["components"]["schemas"];
    let of = |name: &str| &schemas[name]["properties"];
    let list = |value: &Json| -> Vec<String> {
        let all = value.as_array().into_iter().flatten();
        all.filter_map(Json::as_str).map(str::to_string).collect()
    };
    let most = |value: &Json| value.as_u64().unwrap_or(0) as usize;
    let document = of("QueryDocument");
    let keys = document.as_object().into_iter().flatten();
    Shapes {
        logical: list(&of("FilterLogical")["op"]["enum"]),
        not: list(&of("FilterNot")["op"]["enum"]),
        is_null: list(&of("FilterIsNull")["op"]["enum"]),
        formats: list(&document["format"]["enum"]),
        modes: list(&document["mode"]["enum"]),
        keys: keys.map(|(k, _)| k.clone()).collect(),
        select: most(&document["select"]["maxItems"]),
        group_by: most(&document["groupBy"]["maxItems"]),
        order_by: most(&document["orderBy"]["maxItems"]),
        args: most(&of("FilterLogical")["args"]["maxItems"]),
        in_min: most(&of("FilterIn")["value"]["minItems"]),
        in_max: most(&of("FilterIn")["value"]["maxItems"]),
        param: most(&of("FilterParam")["param"]["maxLength"]),
        locale: most(&document["locale"]["maxLength"]),
    }
});

/// One field of an order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub field: String,
    pub descending: bool,
}

/// A document that was accepted: what is read, and how it is answered.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub source: String,
    pub select: Vec<String>,
    /// The filter, its parameters replaced by their values; null for none.
    pub filter: Json,
    pub order_by: Vec<Order>,
    pub limit: i64,
    pub format: String,
    pub mode: String,
    pub locale: Option<String>,
    /// A count of rows, by `group_by`.
    pub counted: bool,
    pub group_by: Vec<String>,
    /// Answered now; otherwise by a job.
    pub sync: bool,
    /// The columns of the result.
    pub fields: Vec<String>,
}

impl Plan {
    /// Node's `QueryPlan`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        let order = |one: &Order| {
            json!({ "field": one.field,
                    "dir": if one.descending { "desc" } else { "asc" } })
        };
        json!({
            "source": self.source, "select": self.select,
            "where": self.filter,
            "orderBy": self.order_by.iter().map(order).collect::<Vec<_>>(),
            "limit": self.limit, "format": self.format, "mode": self.mode,
            "locale": self.locale,
            "aggregate": self.counted.then_some("count"),
            "groupBy": self.group_by,
            "execution": if self.sync { "sync" } else { "async" },
            "fields": self.fields,
        })
    }
}

/// Reads documents against a catalog and the caps.
pub struct Query<'a> {
    pub catalog: &'a Catalog,
    pub limits: &'a Limits,
}

/// What one validation is over: the source, and a saved definition's values.
struct Around<'a> {
    query: &'a Query<'a>,
    source: String,
    parameters: Option<&'a Object>,
}

fn wrong(description: impl Into<String>) -> Refusal {
    Refusal::new(codes::STS_REPORT_0004, "invalid_query", description)
}

fn unsupported(description: &str) -> Refusal {
    Refusal::new(codes::STS_REPORT_0003, "unsupported_operation", description)
}

fn too_large(description: &str) -> Refusal {
    Refusal::new(codes::STS_REPORT_0005, "result_too_large", description)
}

fn has(list: &[String], one: &str) -> bool {
    list.iter().any(|held| held == one)
}

fn is_tag(text: &str) -> bool {
    let mut parts = text.split('-');
    let first = parts.next().unwrap_or("");
    let alphabetic = first.bytes().all(|b| b.is_ascii_alphabetic());
    (2..=3).contains(&first.len())
        && alphabetic
        && parts.all(|p| {
            (2..=8).contains(&p.len())
                && p.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// A member that is there and not null.
fn given<'j>(document: &'j Object, key: &str) -> Option<&'j Json> {
    document.get(key).filter(|v| !v.is_null())
}

fn says(value: Option<&Json>) -> &str {
    value.and_then(Json::as_str).unwrap_or("")
}

/// What is wrong with a list of field ids: the list, its first wrong entry,
/// then its length.
fn names(
    value: Option<&Json>,
    key: &str,
    most: usize,
    too_long: &str,
) -> Result<Vec<String>, Refusal> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(list) = value.as_array() else {
        return Err(wrong(format!("The {key} list is not a list.")));
    };
    let mut out: Vec<String> = Vec::new();
    for one in list {
        match one.as_str() {
            Some(id) if !id.is_empty() => out.push(id.to_string()),
            _ => {
                let said = format!("A {key} entry is not a field id.");
                return Err(wrong(said));
            }
        }
    }
    if out.len() > most {
        return Err(wrong(too_long));
    }
    let twice = |(at, id): (usize, &String)| out[..at].contains(id);
    if out.iter().enumerate().any(twice) {
        return Err(wrong("A field is named twice."));
    }
    Ok(out)
}

fn order_of(value: Option<&Json>) -> Result<Vec<Order>, Refusal> {
    const SHAPE: &str = "An order entry is a field and a direction.";
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(list) = value.as_array() else {
        return Err(wrong("The order is not a list."));
    };
    if list.len() > SHAPES.order_by {
        return Err(wrong(format!(
            "A query orders by at most {} fields.",
            SHAPES.order_by
        )));
    }
    let mut out: Vec<Order> = Vec::new();
    for one in list {
        let Some(entry) = one.as_object() else {
            return Err(wrong(
                "An order entry is not a field and a direction.",
            ));
        };
        let field = match entry.get("field") {
            None => return Err(wrong(SHAPE)),
            Some(Json::String(id)) if !id.is_empty() => id.clone(),
            Some(_) => return Err(wrong("An order entry names no field.")),
        };
        let descending = match entry.get("dir") {
            None => return Err(wrong(SHAPE)),
            Some(dir) if dir == "asc" => false,
            Some(dir) if dir == "desc" => true,
            Some(_) => return Err(wrong("An order direction is asc or desc.")),
        };
        if entry.len() > 2 {
            return Err(wrong(SHAPE));
        }
        out.push(Order { field, descending });
    }
    let twice = |(at, one): (usize, &Order)| {
        out[..at].iter().any(|before| before.field == one.field)
    };
    if out.iter().enumerate().any(twice) {
        return Err(wrong("A field is named twice."));
    }
    Ok(out)
}

impl Query<'_> {
    /// `validate()`: the plan, or the first thing wrong with the document.
    /// `parameters` are a saved definition's values; an ad hoc query has
    /// none, and a filter that names one is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn validate(
        &self,
        document: &Json,
        parameters: Option<&Object>,
    ) -> Result<Plan, Refusal> {
        self.read(document, parameters).map_err(Refusal::logged)
    }

    fn read(
        &self,
        document: &Json,
        parameters: Option<&Object>,
    ) -> Result<Plan, Refusal> {
        let statement = || wrong("A report is a document, not a statement.");
        let document = document.as_object().ok_or_else(statement)?;
        if document.contains_key("query") || document.contains_key("sources") {
            return Err(statement());
        }
        if document.keys().any(|key| !has(&SHAPES.keys, key)) {
            return Err(wrong(
                "The document has a key this service does not read.",
            ));
        }
        let source = match document.get("source") {
            None => return Err(wrong("The document names no source.")),
            Some(Json::String(id)) if id.is_empty() => {
                return Err(wrong("The document names no source."))
            }
            Some(Json::String(id)) => id.clone(),
            Some(_) => return Err(wrong("A report reads one source.")),
        };
        let Some(held) = self.catalog.source(&source) else {
            return Err(Refusal::new(
                codes::STS_REPORT_0001,
                "unknown_source",
                "No such source.",
            ));
        };
        let bounded = flag(held, "bounded");
        let one_of = |key: &str, all: &[String]| {
            let value = document.get(key);
            value.is_none() || has(all, says(value))
        };
        if !one_of("format", &SHAPES.formats) {
            return Err(Refusal::new(
                codes::STS_REPORT_0003,
                "unsupported_format",
                "The format is not json, csv or pdf.",
            ));
        }
        if !one_of("mode", &SHAPES.modes) {
            return Err(unsupported("The mode is not sync, async or auto."));
        }
        let locale = given(document, "locale");
        let tag = says(locale);
        if locale.is_some() && (tag.len() > SHAPES.locale || !is_tag(tag)) {
            return Err(wrong("The locale is not a language tag."));
        }
        let aggregate = given(document, "aggregate");
        if aggregate.is_some_and(|a| a != "count") {
            return Err(unsupported("The only aggregate is count."));
        }
        let counted = aggregate.is_some();
        let around = Around {
            query: self,
            source: source.clone(),
            parameters,
        };
        let (select, group_by, order_by) = around.fields(document, counted)?;
        around.filter(document.get("where").unwrap_or(&Json::Null), 1)?;
        let limit = match document.get("limit") {
            None => self.limits.sync_max_rows(),
            Some(limit) => limit
                .as_f64()
                .filter(|n| n.fract() == 0.0 && (1.0..=SAFE).contains(n))
                .ok_or_else(|| wrong("A limit is a positive whole number."))?
                as i64,
        };
        let or = |key: &str, other: &str| {
            document
                .get(key)
                .and_then(Json::as_str)
                .unwrap_or(other)
                .into()
        };
        let format: String = or("format", "json");
        let mode: String = or("mode", "auto");
        self.size(limit, &format, &mode, bounded)?;
        let sync = mode == "sync"
            || (mode == "auto"
                && bounded
                && limit <= self.limits.sync_max_rows());
        let mut fields = select.clone();
        if counted {
            if fields.is_empty() {
                fields.clone_from(&group_by);
            }
            fields.push("count".into());
        }
        Ok(Plan {
            source,
            select,
            filter: around.copied(document.get("where")),
            order_by,
            limit,
            format,
            mode,
            locale: locale.map(|_| tag.to_string()),
            counted,
            group_by,
            sync,
            fields,
        })
    }

    // The size caps, after every other check. A PDF over its own names CSV,
    // the format that can carry the rows.
    fn size(
        &self,
        limit: i64,
        format: &str,
        mode: &str,
        bounded: bool,
    ) -> Result<(), Refusal> {
        if format == "pdf" && limit > self.limits.pdf_max_rows() {
            return Err(too_large(
                "A PDF cannot hold this many rows. Ask for CSV.",
            ));
        }
        if mode == "sync" {
            if limit > self.limits.sync_max_rows() {
                return Err(too_large(
                    "The limit is above the synchronous cap.",
                ));
            }
            if !bounded {
                return Err(too_large(
                    "This source cannot be read synchronously.",
                ));
            }
        } else if limit > self.limits.async_max_rows() {
            return Err(too_large("The limit is above the asynchronous cap."));
        }
        Ok(())
    }
}

type Fields = (Vec<String>, Vec<String>, Vec<Order>);

impl Around<'_> {
    // The selected, grouped and ordered fields. One the source does not have
    // is said before what a field may not be used for.
    fn fields(
        &self,
        document: &Object,
        counted: bool,
    ) -> Result<Fields, Refusal> {
        let too_many = |what: &str, most: usize| {
            format!("A query {what} at most {most} fields.")
        };
        let select = names(
            document.get("select"),
            "select",
            SHAPES.select,
            &too_many("selects", SHAPES.select),
        )?;
        if select.is_empty() && !counted {
            return Err(wrong("A query with no aggregate names no field."));
        }
        let group_by = names(
            document.get("groupBy"),
            "groupBy",
            SHAPES.group_by,
            &too_many("groups by", SHAPES.group_by),
        )?;
        if !group_by.is_empty() && !counted {
            return Err(wrong("groupBy needs a count."));
        }
        let order_by = order_of(document.get("orderBy"))?;
        let ordered = order_by.iter().map(|one| &one.field);
        for id in select.iter().chain(&group_by).chain(ordered.clone()) {
            self.spec(id)?;
        }
        for id in &group_by {
            if !flag(self.spec(id)?, "group") {
                return Err(unsupported("That field cannot be grouped."));
            }
        }
        for id in ordered.clone() {
            if !flag(self.spec(id)?, "sort") && !counted {
                return Err(unsupported("That field cannot be sorted."));
            }
        }
        if counted {
            if select.iter().any(|id| !group_by.contains(id)) {
                return Err(wrong("A counted field has to be grouped."));
            }
            if !order_by.is_empty() && group_by.is_empty() {
                return Err(wrong("A count of every row has no order."));
            }
            if ordered.clone().any(|id| !group_by.contains(id)) {
                return Err(wrong("A count is ordered by a grouped field."));
            }
        }
        Ok((select, group_by, order_by))
    }

    fn spec(&self, id: &str) -> Result<&Json, Refusal> {
        self.query.catalog.field(&self.source, id).ok_or_else(|| {
            Refusal::new(
                codes::STS_REPORT_0002,
                "unknown_field",
                "The source has no such field.",
            )
        })
    }

    fn filter(&self, node: &Json, depth: usize) -> Result<(), Refusal> {
        if node.is_null() {
            return Ok(());
        }
        if depth > WHERE_DEPTH {
            return Err(wrong("The filter is nested too deep."));
        }
        let shaped = node.as_object().and_then(|held| {
            held.get("op").and_then(Json::as_str).map(|op| (held, op))
        });
        let Some((node, op)) = shaped else {
            return Err(wrong("The filter is not a tree of operators."));
        };
        if has(&SHAPES.logical, op) {
            let args = node.get("args").and_then(Json::as_array);
            let Some(args) = args.filter(|_| node.len() == 2) else {
                return Err(wrong("An and or an or takes a list of filters."));
            };
            if args.is_empty() || args.len() > SHAPES.args {
                return Err(wrong(format!(
                    "An and or an or takes between 1 and {} filters.",
                    SHAPES.args
                )));
            }
            return args.iter().try_for_each(|a| self.filter(a, depth + 1));
        }
        if has(&SHAPES.not, op) {
            return match node.get("arg") {
                Some(arg) if node.len() == 2 => self.filter(arg, depth + 1),
                _ => Err(wrong("A not takes one filter.")),
            };
        }
        self.leaf(node, op)
    }

    // A comparison: the form, the field, the operator against its type, and
    // the value against that type.
    fn leaf(&self, node: &Object, op: &str) -> Result<(), Refusal> {
        if has(&SHAPES.is_null, op) {
            if !node.contains_key("field") || node.len() != 2 {
                return Err(wrong("isNull names a field and nothing else."));
            }
            self.leaf_field(node, op)?;
            return Ok(());
        }
        let (value, param) = (node.get("value"), node.get("param"));
        match (value, param) {
            (Some(_), Some(_)) => {
                return Err(wrong(
                    "A filter names a value or a parameter, not both.",
                ))
            }
            (None, None) => {
                return Err(wrong("A filter names a value or a parameter."))
            }
            _ => {}
        }
        if param.is_some() && self.parameters.is_none() {
            return Err(wrong("A saved parameter was not given."));
        }
        let read = ["op", "field", "value", "param"];
        if node.keys().any(|key| !read.contains(&key.as_str())) {
            return Err(wrong(
                "The filter has a key this service does not read.",
            ));
        }
        let kind = self.leaf_field(node, op)?;
        let value = match param {
            None => value.unwrap_or(&Json::Null),
            Some(name) => {
                let name = name.as_str().filter(|name| {
                    (1..=SHAPES.param).contains(&len_utf16(name))
                });
                let Some(name) = name else {
                    return Err(wrong(
                        "A parameter name is a string of 1 to 64 characters.",
                    ));
                };
                let held = self.parameters.and_then(|bag| bag.get(name));
                held.ok_or_else(|| wrong("A parameter is missing."))?
            }
        };
        if op != "in" {
            return one_value(&kind, value);
        }
        let list = value.as_array().filter(|list| {
            (SHAPES.in_min..=SHAPES.in_max).contains(&list.len())
        });
        let Some(list) = list else {
            return Err(wrong(format!(
                "in takes between {} and {} values.",
                SHAPES.in_min, SHAPES.in_max
            )));
        };
        list.iter().try_for_each(|one| one_value(&kind, one))
    }

    // The type of a comparison's field, which takes the operator.
    fn leaf_field(&self, node: &Object, op: &str) -> Result<String, Refusal> {
        let field = says(node.get("field"));
        if field.is_empty() {
            return Err(wrong("A filter names no field."));
        }
        let spec = self.spec(field)?;
        if !flag(spec, "filter") {
            return Err(unsupported("That field cannot be filtered."));
        }
        let kind = says(spec.get("type")).to_string();
        if op != "isNull" && !has(&Catalog::operators_for(&kind), op) {
            return Err(unsupported(
                "That operator does not apply to the field.",
            ));
        }
        Ok(kind)
    }

    // The filter with each parameter replaced by the value it named.
    fn copied(&self, node: Option<&Json>) -> Json {
        let Some(node) = node.filter(|n| !n.is_null()) else {
            return Json::Null;
        };
        match says(node.get("op")) {
            op @ ("and" | "or") => {
                let args = node["args"].as_array().into_iter().flatten();
                let args: Vec<Json> =
                    args.map(|one| self.copied(Some(one))).collect();
                json!({ "op": op, "args": args })
            }
            "not" => {
                json!({ "op": "not", "arg": self.copied(node.get("arg")) })
            }
            "isNull" => json!({ "op": "isNull", "field": node["field"] }),
            op => {
                let named = node.get("param").map(js::text);
                let value = match named {
                    None => node.get("value"),
                    Some(name) => {
                        self.parameters.and_then(|bag| bag.get(&name))
                    }
                };
                json!({ "op": op, "field": node["field"], "value": value })
            }
        }
    }
}

fn one_value(kind: &str, value: &Json) -> Result<(), Refusal> {
    let (held, said) = match kind {
        "string" => (value.is_string(), "The value is not a string."),
        "number" => (value.is_number(), "The value is not a finite number."),
        "boolean" => (value.is_boolean(), "The value is not a boolean."),
        "timestamp" => {
            let stamp = |text: &str| {
                (1..=STAMP_CAP).contains(&len_utf16(text))
                    && date_parse(text).is_some()
            };
            let held = value.is_number() || value.as_str().is_some_and(stamp);
            (held, "The value is not a timestamp.")
        }
        _ => (false, "The value is not usable."),
    };
    if held {
        Ok(())
    } else {
        Err(wrong(said))
    }
}
