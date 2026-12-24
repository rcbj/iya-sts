// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE POLICY TEMPLATES (`xacml/xacml_templates.ts`): a policy made from a
//! form's answers. The catalogue, the rules no answer changes and their
//! sentences are Node's, exported by `tests/tools/export-xacml-admin.js`;
//! what an answer does change is built here.
//!
//! The service's own policies are not built from these: `sts_pdp::builtin`
//! carries them as documents. A template is what an administrator starts
//! from, and what it makes is validated by the repository like any other
//! document.

mod access;
pub mod build;
mod issuance;
mod small;

use std::collections::HashMap;
use std::sync::LazyLock;

use serde_json::{json, Value as Json};
use sts_pdp::builtin::slug;
use sts_pdp::js;
use sts_xacml::policy::PolicyNode;

use crate::{surface, tree};

pub use small::uma_owner_policy_id;

/// What the form answered, each parameter filled in.
type Answers = HashMap<String, String>;

static RULES: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/rules.json")).unwrap_or_else(
        |e| {
            tracing::error!("xacml: rules.json cannot be read: {e}");
            Json::Null
        },
    )
});

// One of the exported parts, for a policy of this id.
fn exported(part: &Json, base: &str) -> Json {
    match part {
        Json::String(text) => Json::String(text.replace("@base@", base)),
        Json::Array(list) => {
            list.iter().map(|one| exported(one, base)).collect()
        }
        Json::Object(held) => Json::Object(
            held.iter()
                .map(|(k, v)| (k.clone(), exported(v, base)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `catalogue()`: every template and the parameters it takes, without what
/// builds it.
#[tracing::instrument(level = "debug")]
pub fn catalogue() -> Json {
    surface::rows("templates")
        .iter()
        .map(|one| {
            let parameters: Vec<Json> = one["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| {
                    json!({ "name": p["name"], "label": p["label"],
                            "help": p["help"], "type": p["type"],
                            "dflt": p["dflt"] })
                })
                .collect();
            json!({ "id": one["id"], "label": one["label"],
                    "blurb": one["blurb"], "what": one["what"],
                    "parameters": parameters })
        })
        .collect()
}

/// `build()`: the policy a template makes of `answers`, an unanswered or
/// blank parameter taking its default. The error is Node's sentence.
#[tracing::instrument(level = "debug", skip(answers))]
pub fn build(
    id: &str,
    answers: &Json,
    name: &str,
) -> Result<PolicyNode, String> {
    let rows = surface::rows("templates");
    let Some(template) = rows.iter().find(|one| one["id"] == id) else {
        let ids: Vec<&str> =
            rows.iter().filter_map(|one| one["id"].as_str()).collect();
        return Err(format!(
            "There is no template \"{id}\". The ones here are: {}.",
            ids.join(", ")
        ));
    };
    let filled: Answers = template["parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|parameter| {
            let name = js::text(parameter.get("name"));
            let given = js::defined(answers.get(&name));
            let given = js::trim(&given);
            let value = if given.is_empty() {
                js::text(parameter.get("dflt"))
            } else {
                given.to_string()
            };
            (name, value)
        })
        .collect();
    let name = if name.is_empty() { id } else { name };
    let base = format!("urn:sts:xacml:policy:{}", slug(name));
    let given = Given(&filled);
    let policy = match id {
        "role-issuance" => issuance::build(&given, &base),
        "risk-response" => small::risk_response(&given, &base),
        "signal-response" => small::signal_response(&given, &base),
        "access-control" => access::build(&given, &base),
        "rbac" => small::rbac(&given, &base),
        "abac" => small::abac(&given, &base),
        "fga-default" => small::fga_default(&given),
        "uma-authorization" => exported(&RULES["uma"], &base),
        "uma-owner-default" => small::uma_owner_default(&given),
        "blank" => small::blank(&given, &base),
        _ => return Err(format!("The template \"{id}\" is not built here.")),
    };
    tree::from_json(&policy)
}

/// The filled answers, read as the builders read them.
struct Given<'a>(&'a Answers);

impl Given<'_> {
    fn text(&self, name: &str) -> &str {
        self.0.get(name).map_or("", String::as_str)
    }

    // `listOf()`: commas or lines between, blanks dropped.
    fn list(&self, name: &str) -> Vec<String> {
        self.text(name)
            .split([',', '\n'])
            .map(js::trim)
            .filter(|one| !one.is_empty())
            .map(str::to_string)
            .collect()
    }

    // A list where `none` is how to say nothing.
    fn list_or_none(&self, name: &str) -> Vec<String> {
        let mut list = self.list(name);
        list.retain(|one| one.to_lowercase() != "none");
        list
    }

    // `yes()`: anything but a no is a yes. `dflt` answers a blank.
    fn yes(&self, name: &str, dflt: bool) -> bool {
        let text = js::trim(self.text(name)).to_lowercase();
        if text.is_empty() {
            return dflt;
        }
        !matches!(text.as_str(), "no" | "false" | "off" | "0" | "n")
    }
}
