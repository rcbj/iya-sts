// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(dead_code)] // each test file uses a part of it

//! The vectors, and what is compared with them.

use serde_json::{json, Value};
use sts_xacml::request::Request;

pub fn vectors() -> Option<Value> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("skipped: STS_CRYPTO_VECTORS is not set");
        return None;
    };
    let path = std::path::Path::new(&dir).join("pdp-node.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Some(serde_json::from_str(&text).unwrap())
}

pub fn rows(of: &Value) -> &[Value] {
    let rows = of.as_array().unwrap();
    assert!(!rows.is_empty());
    rows
}

pub fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

pub fn request_json(r: &Request) -> Value {
    let attribute = |a: &sts_xacml::request::RequestAttribute| {
        let values = a.values.iter();
        let values =
            values.map(|v| json!({ "type": v.type_uri, "lexical": v.lexical }));
        json!({ "attributeId": a.attribute_id, "issuer": a.issuer,
                "includeInResult": a.include_in_result,
                "values": values.collect::<Vec<_>>() })
    };
    let categories = r.categories.iter().map(|c| {
        let attributes: Vec<Value> =
            c.attributes.iter().map(attribute).collect();
        json!({ "category": c.category, "id": c.id, "content": null,
                "attributes": attributes })
    });
    json!({ "returnPolicyIdList": r.return_policy_id_list,
            "combinedDecision": r.combined_decision,
            "categories": categories.collect::<Vec<_>>() })
}

/// Differences are gathered, so one run shows them all.
#[derive(Default)]
pub struct Differences {
    found: Vec<String>,
    compared: usize,
}

impl Differences {
    pub fn check(&mut self, what: &str, ours: &Value, nodes: &Value) {
        self.compared += 1;
        let (ours, nodes) = (unparsed(ours), unparsed(nodes));
        if ours == nodes {
            return;
        }
        let (at, a, b) = first_difference("", &ours, &nodes);
        self.found
            .push(format!("{what} at {at}\n  ours {a}\n  node {b}"));
    }

    pub fn done(self, least: usize) {
        let first: Vec<_> = self.found.iter().take(12).cloned().collect();
        assert!(
            self.found.is_empty(),
            "{} of {} differ:\n{}",
            self.found.len(),
            self.compared,
            first.join("\n")
        );
        assert!(self.compared >= least, "only {} compared", self.compared);
    }
}

/// An answer without the XML parser's own words, which are not Node's: that
/// a document does not load is compared, and why it does not is left out.
fn unparsed(of: &Value) -> Value {
    const SAID: &str = " does not load: ";
    match of {
        Value::String(text) => match text.split_once(SAID) {
            Some((before, _)) => json!(format!("{before}{SAID}")),
            None => of.clone(),
        },
        Value::Array(all) => all.iter().map(unparsed).collect(),
        Value::Object(all) => {
            let all = all.iter().map(|(k, v)| (k.clone(), unparsed(v)));
            let mut all: serde_json::Map<String, Value> = all.collect();
            // The engine does not say which attribute was missing.
            if let Some(status) = all.get_mut("status") {
                if let Some(status) = status.as_object_mut() {
                    status.remove("detail");
                }
            }
            Value::Object(all)
        }
        _ => of.clone(),
    }
}

fn first_difference(
    at: &str,
    a: &Value,
    b: &Value,
) -> (String, String, String) {
    let cut = |v: &Value| v.to_string().chars().take(300).collect::<String>();
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys = x.keys().chain(y.keys());
            for key in keys {
                let (l, r) = (x.get(key), y.get(key));
                if l != r {
                    let none = json!("(absent)");
                    let (l, r) = (l.unwrap_or(&none), r.unwrap_or(&none));
                    return first_difference(&format!("{at}.{key}"), l, r);
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (l, r)) in x.iter().zip(y).enumerate() {
                if l != r {
                    return first_difference(&format!("{at}[{i}]"), l, r);
                }
            }
        }
        _ => {}
    }
    (at.to_string(), cut(a), cut(b))
}
