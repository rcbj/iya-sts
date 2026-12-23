// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT ONE SCHEMA OF A MODEL'S DOCUMENT IS COMPILED WITH: itself and the
//! components it reaches, never the whole of them.
//!
//! A compiled schema keeps its root document. Each operation's was compiled
//! beside every component there is and kept, so a process that had answered
//! each of some four hundred operations once held more than ten gigabytes
//! of copies (2026-12-23).

use serde_json::{json, Map, Value as Json};

const SCHEMAS: &str = "#/components/schemas/";

// Every `$ref` in a schema.
fn refs<'a>(node: &'a Json, found: &mut Vec<&'a str>) {
    match node {
        Json::Array(all) => all.iter().for_each(|one| refs(one, found)),
        Json::Object(map) => {
            if let Some(to) = map.get("$ref").and_then(Json::as_str) {
                found.push(to);
            }
            map.values().for_each(|one| refs(one, found));
        }
        _ => {}
    }
}

/// `{ allOf: [schema], components }`, with [`reached`]'s components.
#[tracing::instrument(level = "debug", skip_all)]
pub fn root_of(schema: &Json, components: &Json) -> Json {
    json!({ "allOf": [schema], "components": reached(schema, components) })
}

/// The components a schema reaches. A reference to one that is not there
/// stays, and the schema does not compile; one of a form this does not
/// follow brings them all.
#[tracing::instrument(level = "debug", skip_all)]
pub fn reached(schema: &Json, components: &Json) -> Json {
    let all = components.get("schemas").and_then(Json::as_object);
    let mut held = Map::new();
    let mut open = Vec::new();
    refs(schema, &mut open);
    while let Some(to) = open.pop() {
        let Some(name) = to.strip_prefix(SCHEMAS) else {
            return components.clone();
        };
        // A pointer into a component needs the component.
        let name = name.split('/').next().unwrap_or(name);
        let name = name.replace("~1", "/").replace("~0", "~");
        if held.contains_key(&name) {
            continue;
        }
        if let Some(one) = all.and_then(|all| all.get(&name)) {
            held.insert(name, one.clone());
            refs(one, &mut open);
        }
    }
    json!({ "schemas": held })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(root: &Json) -> Vec<&String> {
        let held = root["components"]["schemas"].as_object();
        held.into_iter().flat_map(Map::keys).collect()
    }

    #[test]
    fn a_schema_brings_what_it_reaches_and_no_more() {
        let to = |name: &str| json!({ "$ref": format!("{SCHEMAS}{name}") });
        let components = json!({ "schemas": {
            "A": { "properties": { "b": to("B"), "own": to("A") } },
            "B": { "items": { "anyOf": [to("C~1D"), { "type": "null" }] } },
            "C/D": { "type": "string" },
            "Other": { "properties": { "a": to("A") } },
        } });
        let asked = json!({ "type": "array", "items": to("A") });
        let root = root_of(&asked, &components);
        let mut held = names(&root);
        held.sort();
        assert_eq!(held, ["A", "B", "C/D"]);
        assert_eq!(root["allOf"], json!([asked]));
        // Nothing asked, nothing brought.
        assert!(names(&root_of(&json!({}), &components)).is_empty());
        // One that is not there is left for the compiler to refuse.
        let root = root_of(&to("Gone"), &components);
        assert_eq!(root["allOf"], json!([to("Gone")]));
        assert!(names(&root).is_empty());
        // A form that is not followed.
        let odd = json!({ "$ref": "#/components/parameters/X" });
        assert_eq!(root_of(&odd, &components)["components"], components);
    }
}
