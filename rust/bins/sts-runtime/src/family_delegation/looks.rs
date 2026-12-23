// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A BOX OF A DELEGATION PICTURE IS (`admin_views.ts`'s
//! `delegationNodeLook()`), and which of an answer's names somebody is
//! known by (`delegationFacts()`).
//!
//! The directory says whether a box is a person and the registry whether it
//! is an application; one that neither knows has the shape its part in the
//! acts implies, and a dashed outline.

use std::collections::{BTreeSet, HashSet};

use serde_json::{json, Map, Value as Json};
use sts_directory::EntryExt;
use sts_mgmt_api::request::encode_component;
use sts_registers::applications::checks::uris::{
    identifiers_of, IdentifierRow,
};
use sts_registers::applications::ApplicationRegistry;

use super::register::text;
use crate::family::Door;

/// The longest name asked about (`delegationFacts()`).
const LONGEST_NAME: usize = 512;

/// `WebKit.queryWith()`: a query of the values that are not empty.
#[tracing::instrument(level = "debug", skip_all)]
pub fn query_with(values: &[(String, String)]) -> String {
    let parts: Vec<String> = values
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, value)| {
            format!("{}={}", encode_component(key), encode_component(value))
        })
        .collect();
    match parts.is_empty() {
        true => String::new(),
        false => format!("?{}", parts.join("&")),
    }
}

/// A page of the console about one name.
fn page_of(path: &str, key: &str, name: &str) -> String {
    let query = query_with(&[(key.to_string(), name.to_string())]);
    format!("{path}{query}")
}

/// Who and what a picture's boxes are looked up in.
pub struct Looking<'a> {
    pub door: &'a Door,
    pub apps: &'a ApplicationRegistry,
    /// Every identity the console has seen (`knownUserKeys()`).
    pub known: BTreeSet<String>,
}

/// A person's entry: its DN and common name.
struct Person {
    dn: String,
    cn: String,
}

/// The value drawn on a box and the names it is that of.
struct Named {
    value: String,
    names: Vec<String>,
}

impl Looking<'_> {
    fn person(&self, key: &str) -> Option<Person> {
        if key.is_empty() {
            return None;
        }
        self.door.read(|tree, r| {
            tree.locate(r, key).map(|entry| Person {
                dn: entry.dn.clone(),
                cn: entry.first("cn").unwrap_or("").to_string(),
            })
        })?
    }

    /// `delegationLooks()`: each box's look, by its id.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn at(&self, graph: &Json) -> Json {
        let nodes = graph["nodes"].as_array();
        nodes
            .into_iter()
            .flatten()
            .map(|n| (text(n, "id").to_string(), self.look(n)))
            .collect::<Map<String, Json>>()
            .into()
    }

    // `delegationNodeLook()`.
    fn look(&self, node: &Json) -> Json {
        if node["kind"] == "sts" {
            return this_service(node);
        }
        let (id, key) = (text(node, "id"), text(node, "key"));
        let presented = text(node, "application");
        let person = self.person(key);
        let application = match presented {
            "" => None,
            name => self.apps.get(name),
        };
        let role = text(node, "chiefRole");
        let shape = match (&person, &application) {
            (Some(_), Some(_)) => "both",
            (None, Some(_)) => "application",
            (Some(_), None) => "person",
            _ if role == "initial" => "person",
            _ => "application",
        };
        let first = |of: &Json, keys: &[&str]| {
            keys.iter()
                .map(|k| text(of, k))
                .find(|v| !v.is_empty())
                .unwrap_or("")
                .to_string()
        };
        let called = [
            person.as_ref().map(|p| p.cn.clone()),
            application.as_ref().map(|a| first(a, &["name", "dnLabel"])),
        ];
        let label = called
            .into_iter()
            .flatten()
            .find(|name| !name.is_empty())
            .unwrap_or_else(|| id.to_string());
        let identifiers = application
            .as_ref()
            .and_then(|a| a["fields"].as_object())
            .map(identifiers_of)
            .unwrap_or_default();
        let chosen = chosen(&identifiers, presented);
        let identifier = match &chosen {
            Some(one) if one.value == label => one.names.join(" / "),
            Some(one) => format!("{}: {}", one.names.join(" / "), one.value),
            None if presented != label => presented.to_string(),
            None => String::new(),
        };
        let sublabel = match (&person, &application) {
            (Some(_), Some(_)) => "person + application".to_string(),
            (Some(_), None) => "person".to_string(),
            (None, Some(_)) => "application".to_string(),
            _ => {
                let missing = match shape {
                    "person" => "not in the directory",
                    _ => "not in the registry",
                };
                match role {
                    "" => missing.to_string(),
                    role => format!("{role}, {missing}"),
                }
            }
        };
        let href = if self.known.contains(key) {
            page_of("/admin/users", "user", key)
        } else if application.is_some() {
            page_of("/admin/applications", "application", presented)
        } else {
            String::new()
        };
        json!({
            "shape": shape, "label": label, "sublabel": sublabel,
            "identifier": identifier, "href": href,
            "title": title(&Titled {
                node, label: &label, person: person.as_ref(),
                application: application.as_ref(),
                identifiers: &identifiers, chosen: chosen.as_ref(),
            }),
            "dashed": person.is_none() && application.is_none(),
        })
    }

    /// `delegationFacts(answer)`: of every name the answer says, the known
    /// people and the registered applications.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn facts(&self, answer: &[&Json]) -> Json {
        let mut names = HashSet::new();
        answer.iter().for_each(|part| said(part, &mut names));
        let mut users = Map::new();
        let mut apps = Map::new();
        for name in names {
            if self.known.contains(name) {
                users.insert(name.to_string(), json!(true));
            }
            if let Some(entry) = self.apps.get(name) {
                apps.insert(
                    name.to_string(),
                    json!({ "name": text(&entry, "name"),
                            "dnLabel": text(&entry, "dnLabel") }),
                );
            }
        }
        json!({ "users": users, "apps": apps })
    }
}

/// Every text of an answer that may be a name.
fn said<'a>(value: &'a Json, names: &mut HashSet<&'a str>) {
    match value {
        Json::String(s) if s.encode_utf16().count() <= LONGEST_NAME => {
            names.insert(s);
        }
        Json::Array(all) => all.iter().for_each(|v| said(v, names)),
        Json::Object(all) => all.values().for_each(|v| said(v, names)),
        _ => {}
    }
}

/// The identifier a box is drawn with: the one the act presented, or the
/// first the application answers to, by every name that value has.
fn chosen(identifiers: &[IdentifierRow], presented: &str) -> Option<Named> {
    let mut by_value: Vec<Named> = Vec::new();
    for row in identifiers {
        for value in &row.values {
            match by_value.iter_mut().find(|one| one.value == *value) {
                Some(one) if one.names.contains(&row.name) => {}
                Some(one) => one.names.push(row.name.clone()),
                None => by_value.push(Named {
                    value: value.clone(),
                    names: vec![row.name.clone()],
                }),
            }
        }
    }
    let at = by_value.iter().position(|one| one.value == presented);
    (!by_value.is_empty()).then(|| by_value.swap_remove(at.unwrap_or(0)))
}

fn this_service(node: &Json) -> Json {
    let realm = &node["realm"];
    let (id, name) = (text(realm, "id"), text(realm, "name"));
    let aside = match realm["isDefault"] == true {
        true => String::new(),
        false => format!(" ({id})"),
    };
    let issuer = match text(node, "issuer") {
        "" => "(unset)",
        issuer => issuer,
    };
    json!({
        "shape": "sts", "label": "IYA STS",
        "sublabel": format!("realm: {name}{aside}"),
        "title": format!(
            "THIS SERVICE, in the trust realm {name} ({id}).\nIssuer: \
             {issuer}\nEvery line in this picture exists because this service \
             issued or refused a credential: {} issued, {} refused.\nThe \
             dashed lines leaving it go to whoever ASKED — the intermediary \
             where a chain has one, the initial identity where it does not.",
            node["issued"], node["refused"]
        ),
        "href": "/admin/realms", "dashed": false,
    })
}

/// What a box's tooltip is written from.
struct Titled<'a> {
    node: &'a Json,
    label: &'a str,
    person: Option<&'a Person>,
    application: Option<&'a Json>,
    identifiers: &'a [IdentifierRow],
    chosen: Option<&'a Named>,
}

fn title(of: &Titled<'_>) -> String {
    let node = of.node;
    let (id, presented) = (text(node, "id"), text(node, "presented"));
    let application = text(node, "application");
    let list = |key: &str| -> Vec<&str> {
        let all = node[key].as_array().into_iter().flatten();
        all.filter_map(Json::as_str).collect()
    };
    let mut parts = vec![match of.label == id {
        true => id.to_string(),
        false => format!("{} — {id}", of.label),
    }];
    if !presented.is_empty() && presented != id {
        parts.push(format!("presented as {presented}"));
    }
    if !application.is_empty() && application != id {
        parts.push(format!("named as an application: {application}"));
    }
    if !list("aliases").is_empty() {
        parts.push(format!(
            "also named as {}, which this application registered",
            list("aliases").join(", ")
        ));
    }
    match of.person {
        Some(entry) => {
            parts.push(format!("In the directory at {}.", entry.dn));
        }
        None if !text(node, "key").is_empty() => {
            parts.push("No entry under ou=users names this.".to_string());
        }
        None => {}
    }
    match of.application {
        Some(entry) => parts.push(match text(entry, "dn") {
            "" => "In the applications registry.".to_string(),
            dn => format!("In the applications registry at {dn}."),
        }),
        None if !application.is_empty() => parts.push(
            "NOT in the applications registry — the registry holds what this \
             service has been ASKED ABOUT, and a delegation naming something \
             nobody has otherwise mentioned is ordinary for an RFC 8693 \
             audience."
                .to_string(),
        ),
        None => {}
    }
    if !of.identifiers.is_empty() {
        let each: Vec<String> = of
            .identifiers
            .iter()
            .map(|row| {
                format!(
                    "{} {} ({})",
                    row.name,
                    row.values.join(", "),
                    row.families.join(", ")
                )
            })
            .collect();
        parts.push(format!("It answers to: {}.", each.join("; ")));
    }
    if of.chosen.is_some_and(|one| one.value != application)
        && !application.is_empty()
    {
        parts.push(format!(
            "THE NAME ON THE BOX IS NOT THE NAME THIS ACT PRESENTED. It \
             presented \"{application}\", which none of the identifier \
             attributes above carries — so which family spells it that way \
             cannot be said, and the first declared identifier is drawn \
             instead. An entry created by a protocol sighting carries that \
             family's attribute; one made by hand, or reached through an \
             audience it registered, need not."
        ));
    }
    let roles = &node["roles"];
    parts.push(format!(
        "Roles: initial {}, intermediary {}, target {}.",
        roles["initial"], roles["intermediary"], roles["target"]
    ));
    if node["selfTarget"] == true {
        parts.push(
            "Some act named this party as BOTH the intermediary and the \
             target — a ticket to ITSELF, which is what S4U2Self is. There \
             is no line for it because an arrow leaving a box and coming \
             back is a drawing of nothing."
                .to_string(),
        );
    }
    if !list("protocols").is_empty() {
        parts.push(format!("Seen over: {}.", list("protocols").join(", ")));
    }
    if !text(node, "what").is_empty() {
        parts.push(text(node, "what").to_string());
    }
    parts.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, values: &[&str]) -> IdentifierRow {
        IdentifierRow {
            attribute: name.to_string(),
            name: name.to_string(),
            families: Vec::new(),
            values: values.iter().map(|v| v.to_string()).collect(),
        }
    }

    #[test]
    fn the_name_presented_is_the_one_drawn() {
        let rows = [
            row("client_id", &["web"]),
            row("AppliesTo", &["https://web"]),
            row("entityID", &["https://web"]),
        ];
        let one = chosen(&rows, "https://web");
        assert_eq!(
            one.map(|n| n.names.join(" / ")).as_deref(),
            Some("AppliesTo / entityID")
        );
        let other = chosen(&rows, "an audience");
        assert_eq!(other.map(|n| n.value).as_deref(), Some("web"));
        assert!(chosen(&[], "web").is_none());
    }

    #[test]
    fn a_query_leaves_out_what_is_empty() {
        let of = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(query_with(&[of("q", "")]), "");
        assert_eq!(
            query_with(&[of("q", ""), of("user", "a b&c")]),
            "?user=a%20b%26c"
        );
    }
}
