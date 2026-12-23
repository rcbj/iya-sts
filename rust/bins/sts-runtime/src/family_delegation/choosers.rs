// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TWO CHOOSERS of the delegation pages (`delegationChooser()`), and
//! the query a page's links carry (`WebKit.listViewOf()`).

use serde_json::{json, Value as Json};
use sts_mgmt_api::request::Query;

use super::looks::query_with;
use super::register::{number, text};

/// `WebKit.CHOOSER_HITS`.
const HITS: usize = 20;

/// `LIST_PARAMS['/admin/delegation']`: what is a view of the page rather
/// than a question asked once.
const CARRIED: [&str; 19] = [
    "type",
    "mode",
    "outcome",
    "protocol",
    "q",
    "per",
    "page",
    "appq",
    "appfrom",
    "userq",
    "userfrom",
    "permq",
    "grantq",
    "chainsPage",
    "permissionsPage",
    "grantsPage",
    "pairsPage",
    "flagsPage",
    "mechanismsPage",
];

/// `WebKit.queryOne()`: a parameter's text, the first where it is repeated.
// A hot path (each parameter of a page): no span.
pub fn query_one(query: &Query, key: &str) -> String {
    let value = query.get(key);
    let one = match value {
        Some(Json::Array(all)) => all.first(),
        other => other,
    };
    match one {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// `WebKit.listViewOf('/admin/delegation', query)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn list_view(query: &Query) -> Vec<(String, String)> {
    CARRIED
        .iter()
        .map(|key| (key.to_string(), query_one(query, key)))
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

/// `WebKit.chooserMatches()`.
// A hot path (each row of a list): no span.
pub fn matches<'a>(
    names: impl IntoIterator<Item = &'a str>,
    wanted: &str,
) -> bool {
    let needle = wanted.to_lowercase();
    wanted.is_empty()
        || names
            .into_iter()
            .any(|name| name.to_lowercase().contains(&needle))
}

/// What a chooser is of.
pub enum Catalogue<'a> {
    Applications(&'a [Json]),
    People(&'a [Json]),
}

struct Row {
    key: String,
    names: Vec<String>,
    label: String,
    detail: String,
    href: String,
}

fn spelt<'a>(row: &'a Json, key: &str) -> impl Iterator<Item = String> + 'a {
    let all = row[key].as_array().into_iter().flatten();
    all.filter_map(Json::as_str).map(String::from)
}

fn page(path: &str, carry: &[(String, String)], key: &str, of: &str) -> String {
    let mut query = carry.to_vec();
    query.push((key.to_string(), of.to_string()));
    format!("{path}{}", query_with(&query))
}

fn counted(facts: &[(i64, &str)]) -> Vec<String> {
    let some = facts.iter().filter(|(n, _)| *n != 0);
    some.map(|(n, what)| format!("{n} {what}")).collect()
}

fn application(row: &Json, carry: &[(String, String)]) -> Row {
    let identifier = text(row, "identifier");
    let roles = &row["roles"];
    let played = counted(&[
        (number(roles, "intermediary"), "as the intermediary"),
        (number(roles, "target"), "as the target"),
        (number(roles, "initial"), "as the initial identity"),
    ]);
    Row {
        key: text(row, "key").to_string(),
        names: std::iter::once(identifier.to_string())
            .chain(spelt(row, "spellings"))
            .collect(),
        label: identifier.to_string(),
        detail: format!(
            "{} act(s): {}",
            number(row, "acts"),
            played.join(", ")
        ),
        href: page(
            "/admin/delegation/application",
            carry,
            "application",
            identifier,
        ),
    }
}

fn person(row: &Json, carry: &[(String, String)]) -> Row {
    let key = text(row, "key");
    let facts = counted(&[
        (number(row, "authentications"), "sign-in(s)"),
        (number(&row["tokens"], "issued"), "token(s)"),
        (number(row, "artifacts"), "artifact(s)"),
        (number(row, "acts"), "delegation act(s)"),
    ]);
    let is_client = row["isClient"] == json!(true);
    Row {
        key: key.to_string(),
        names: [key, text(row, "presented")]
            .map(String::from)
            .into_iter()
            .chain(spelt(row, "forms"))
            .collect(),
        label: format!("{key}{}", if is_client { " (a client)" } else { "" }),
        detail: match facts.is_empty() {
            true => "nothing yet".to_string(),
            false => facts.join(", "),
        },
        href: page("/admin/delegation/user", carry, "user", key),
    }
}

impl Catalogue<'_> {
    /// `delegationChooser()`: the rows whose names hold what was typed,
    /// twenty of them from where the page asks.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn chooser(&self, query: &Query, carry: &[(String, String)]) -> Json {
        type Drawn = fn(&Json, &[(String, String)]) -> Row;
        let (listed, search, start, drawn): (_, _, _, Drawn) = match self {
            Catalogue::Applications(all) => {
                (*all, "appq", "appfrom", application)
            }
            Catalogue::People(all) => (*all, "userq", "userfrom", person),
        };
        let wanted = query_one(query, search).trim().to_string();
        let found: Vec<Row> = listed
            .iter()
            .map(|row| drawn(row, carry))
            .filter(|row| {
                matches(row.names.iter().map(String::as_str), &wanted)
            })
            .collect();
        let asked = query_one(query, start);
        let digits: String = asked
            .trim_start()
            .trim_start_matches('+')
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        let from = digits.parse().ok().filter(|n| *n < found.len());
        let from = from.unwrap_or(0);
        let entries: Vec<Json> = found
            .iter()
            .skip(from)
            .take(HITS)
            .map(|row| {
                json!({ "key": row.key, "names": row.names,
                        "label": row.label, "detail": row.detail,
                        "href": row.href })
            })
            .collect();
        json!({ "total": listed.len(), "entries": entries,
                "slice": { "matched": found.len(), "from": from },
                "search": "contains", "complete": true })
    }
}
