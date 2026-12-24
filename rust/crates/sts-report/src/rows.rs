// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ROWS A PLAN KEEPS WHILE A SOURCE IS PAGED (`report/rows.ts`): the
//! filter, the projection, an order over a bounded heap and a count by
//! group. No more than the plan's `limit` rows are ever held, and a count
//! holds its groups alone.
//!
//! Every row of a source passes through here, so nothing below carries a
//! span.

use std::cmp::Ordering;
use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};

use crate::catalog::Catalog;
use crate::js::{compare, date_parse, stringify, text};
use crate::query::Plan;

/// One row, by field id.
pub type Row = Map<String, Json>;

/// The fields that are a list drawn as one string (#1002): `eq`, `ne` and
/// `in` ask each value of it.
const LIST_FIELDS: [&str; 2] = ["memberOf", "methodsUsed"];

struct Group {
    row: Row,
    count: i64,
}

/// The rows kept so far.
pub struct Rows<'a> {
    plan: &'a Plan,
    types: HashMap<String, String>,
    kept: Vec<Row>,
    groups: Vec<Group>,
    /// Where each group is in `groups`, by its values.
    by_key: HashMap<String, usize>,
    stopped: bool,
}

fn stamp(value: &Json) -> Option<f64> {
    match value {
        Json::Number(n) => n.as_f64(),
        Json::String(text) => date_parse(text).map(|ms| ms as f64),
        _ => None,
    }
}

fn parts_of(field: &str, value: &Json) -> Vec<Json> {
    let split = value.as_str().filter(|_| LIST_FIELDS.contains(&field));
    let parts: Vec<Json> = split
        .into_iter()
        .flat_map(|text| text.split(", "))
        .filter(|one| !one.is_empty())
        .map(|one| json!(one))
        .collect();
    if parts.is_empty() {
        vec![value.clone()]
    } else {
        parts
    }
}

// JavaScript's `===`, and two instants compared as instants.
fn same(kind: &str, left: &Json, right: &Json) -> bool {
    if kind == "timestamp" {
        let (a, b) = (stamp(left), stamp(right));
        return a.is_some() && a == b;
    }
    match (left, right) {
        (Json::Number(a), Json::Number(b)) => a.as_f64() == b.as_f64(),
        // Two objects are never the same one.
        (Json::Array(_) | Json::Object(_), _) => false,
        _ => left == right,
    }
}

fn before(kind: &str, left: &Json, right: &Json) -> bool {
    let (a, b) = if kind == "timestamp" {
        (stamp(left), stamp(right))
    } else {
        (left.as_f64(), right.as_f64())
    };
    matches!((a, b), (Some(a), Some(b)) if a < b)
}

fn any_part_same(kind: &str, field: &str, value: &Json, asked: &Json) -> bool {
    // The primary passkey lane's old name (#2444): a definition saved with
    // `classical` still means that lane.
    let renamed = json!("primary");
    let wanted = if field == "lane" && asked == "classical" {
        &renamed
    } else {
        asked
    };
    parts_of(field, value)
        .iter()
        .any(|part| same(kind, part, wanted))
}

fn at<'r>(row: &'r Row, field: &str) -> &'r Json {
    row.get(field).unwrap_or(&Json::Null)
}

impl<'a> Rows<'a> {
    /// `types` is by the catalog; a count is a number.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(plan: &'a Plan, catalog: &Catalog) -> Rows<'a> {
        let source = catalog.source(&plan.source);
        let fields = source.and_then(|s| s["fields"].as_array());
        let mut types: HashMap<String, String> =
            HashMap::from([("count".into(), "number".into())]);
        types.extend(
            fields
                .into_iter()
                .flatten()
                .map(|f| (text(&f["id"]), text(&f["type"]))),
        );
        Rows {
            plan,
            types,
            kept: Vec::new(),
            groups: Vec::new(),
            by_key: HashMap::new(),
            stopped: false,
        }
    }

    // A hot path: no span.
    pub fn plan(&self) -> &Plan {
        self.plan
    }

    /// Offers one row of the source. False: the limit is met, and the source
    /// need not be read further.
    // A hot path: no span.
    pub fn take(&mut self, row: &Row) -> bool {
        if self.stopped {
            return false;
        }
        if !self.matches(&self.plan.filter, row) {
            return true;
        }
        if self.plan.counted {
            self.count(row, 1);
            return true;
        }
        let kept = picked(row, &self.plan.select);
        if self.plan.order_by.is_empty() {
            self.kept.push(kept);
            self.stopped = self.kept.len() as i64 >= self.plan.limit;
            return !self.stopped;
        }
        self.heap(kept);
        true
    }

    /// Offers a row that stands for `n` alike (#1040): the password's own,
    /// whose count the directory keeps. Only a count takes it.
    // A hot path: no span.
    pub fn take_counted(&mut self, row: &Row, n: i64) -> bool {
        let taken = self.plan.counted && self.matches(&self.plan.filter, row);
        if taken {
            self.count(row, n);
        }
        taken
    }

    /// The rows the plan asked for, in order.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish(mut self) -> Vec<Row> {
        let limit = usize::try_from(self.plan.limit).unwrap_or(usize::MAX);
        let mut rows = std::mem::take(&mut self.kept);
        if self.plan.counted {
            let show = if self.plan.select.is_empty() {
                &self.plan.group_by
            } else {
                &self.plan.select
            };
            let mut groups = std::mem::take(&mut self.groups);
            if groups.is_empty() && self.plan.group_by.is_empty() {
                groups.push(Group {
                    row: Row::new(),
                    count: 0,
                });
            }
            let each = groups.into_iter().map(|held| {
                let mut out = picked(&held.row, show);
                out.insert("count".into(), json!(held.count));
                out
            });
            rows = each.collect();
        }
        if !self.plan.order_by.is_empty() {
            rows.sort_by(|a, b| self.order(a, b));
        }
        rows.truncate(limit);
        rows
    }

    fn count(&mut self, row: &Row, n: i64) {
        let held = picked(row, &self.plan.group_by);
        let ids = self.plan.group_by.iter();
        let values: Vec<Json> = ids.map(|id| at(&held, id).clone()).collect();
        let key = stringify(&Json::Array(values));
        if let Some(group) = self
            .by_key
            .get(&key)
            .and_then(|at| self.groups.get_mut(*at))
        {
            group.count += n;
            return;
        }
        self.by_key.insert(key, self.groups.len());
        self.groups.push(Group {
            row: held,
            count: n,
        });
    }

    // At most `limit` rows, those that sort first; the root is the worst of
    // them. Kept as Node keeps it, so that rows alike under the order come
    // out the same ones and in the same order.
    fn heap(&mut self, row: Row) {
        if (self.kept.len() as i64) < self.plan.limit {
            self.kept.push(row);
            let mut at = self.kept.len() - 1;
            while at > 0 {
                let parent = (at - 1) / 2;
                if !self.worse(at, parent) {
                    break;
                }
                self.kept.swap(at, parent);
                at = parent;
            }
            return;
        }
        if self.order(&row, &self.kept[0]) != Ordering::Less {
            return;
        }
        self.kept[0] = row;
        let mut at = 0;
        loop {
            let mut worst = at;
            for child in [at * 2 + 1, at * 2 + 2] {
                if child < self.kept.len() && self.worse(child, worst) {
                    worst = child;
                }
            }
            if worst == at {
                break;
            }
            self.kept.swap(at, worst);
            at = worst;
        }
    }

    fn worse(&self, a: usize, b: usize) -> bool {
        self.order(&self.kept[a], &self.kept[b]) == Ordering::Greater
    }

    fn order(&self, a: &Row, b: &Row) -> Ordering {
        for key in &self.plan.order_by {
            let (left, right) = (at(a, &key.field), at(b, &key.field));
            let found = self.compared(&key.field, left, right);
            if found != Ordering::Equal {
                return if key.descending {
                    found.reverse()
                } else {
                    found
                };
            }
        }
        Ordering::Equal
    }

    fn compared(&self, field: &str, left: &Json, right: &Json) -> Ordering {
        match (left.is_null(), right.is_null()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let number = |value: &Json| match self.type_of(field) {
            "timestamp" => Some(stamp(value).unwrap_or(0.0)),
            "number" => value.as_f64(),
            _ => None,
        };
        match (number(left), number(right)) {
            (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
            _ => compare(&text(left), &text(right)),
        }
    }

    fn type_of(&self, field: &str) -> &str {
        self.types.get(field).map_or("", String::as_str)
    }

    fn matches(&self, node: &Json, row: &Row) -> bool {
        let args = || node["args"].as_array().into_iter().flatten();
        match node["op"].as_str() {
            None => true,
            Some("and") => args().all(|one| self.matches(one, row)),
            Some("or") => args().any(|one| self.matches(one, row)),
            Some("not") => !self.matches(&node["arg"], row),
            Some(op) => self.leaf(op, node, row),
        }
    }

    fn leaf(&self, op: &str, node: &Json, row: &Row) -> bool {
        let field = node["field"].as_str().unwrap_or("");
        let (value, asked) = (at(row, field), &node["value"]);
        let kind = self.type_of(field);
        let both = || Some((value.as_str()?, asked.as_str()?));
        match op {
            "isNull" => value.is_null() || value == "",
            "in" => {
                let mut list = asked.as_array().into_iter().flatten();
                list.any(|one| any_part_same(kind, field, value, one))
            }
            "eq" => any_part_same(kind, field, value, asked),
            "ne" => !any_part_same(kind, field, value, asked),
            "contains" => both().is_some_and(|(v, a)| v.contains(a)),
            "startsWith" => both().is_some_and(|(v, a)| v.starts_with(a)),
            "lt" => before(kind, value, asked),
            "le" => before(kind, value, asked) || same(kind, value, asked),
            "gt" => before(kind, asked, value),
            "ge" => before(kind, asked, value) || same(kind, value, asked),
            _ => false,
        }
    }
}

fn picked(row: &Row, ids: &[String]) -> Row {
    let each = ids.iter().map(|id| (id.clone(), at(row, id).clone()));
    each.collect()
}
