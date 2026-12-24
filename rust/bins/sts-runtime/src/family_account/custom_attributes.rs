// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM'S CUSTOM ATTRIBUTES ON A PERSON'S OWN ACCOUNT (#700,
//! `portal/account_overview.ts`): what the Overview shows of them, and the
//! person's own change of one.
//!
//! The definition alone says whether an attribute is shown and whether it is
//! the person's to change: no switch of the Overview's reaches one.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_mgmt_api::account::{refuse, AccountPorts as _, Asked, Out};

use super::Account;
use crate::admin_api::LiveDir;
use crate::family_policy::PersonAttributes;
use crate::person_rules::object_of;

/// The most of an unknown name a refusal repeats.
const SHOWN: usize = 64;
const DOOR: &str = "the user portal";

/// A refusal: the status, the code recorded, and what the person reads.
type No = (u16, ErrorCode, String);

/// One value added, removed or set: a row of the audit log each.
struct Step {
    mode: &'static str,
    left: usize,
}

/// What a change came to.
struct Change {
    label: String,
    name: String,
    dn: String,
    steps: Vec<Step>,
}

fn within(list: &[String], one: &str) -> bool {
    list.iter().any(|v| v.to_lowercase() == one.to_lowercase())
}

/// The values an entry holds of an attribute, the empty ones aside.
fn values_on(attributes: &Json, name: &str) -> Vec<String> {
    let held = attributes[name.to_lowercase()].as_array();
    held.into_iter()
        .flatten()
        .filter_map(Json::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect()
}

/// The values a request carries, trimmed: one, or a list of them. An empty
/// box is no value.
fn values_sent(sent: Option<&Json>) -> Vec<String> {
    let sent = match sent {
        Some(Json::Array(all)) => all.as_slice(),
        Some(one) => std::slice::from_ref(one),
        None => &[],
    };
    sent.iter()
        .filter_map(Json::as_str)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// What an attribute holds after the change, and the steps it took: of
/// several values the new ones are added before the old ones go.
fn changed(
    multi: bool,
    held: &[String],
    wanted: &[String],
) -> (Vec<String>, Vec<Step>) {
    let adds = wanted.iter().filter(|v| !within(held, v));
    let adds: Vec<&String> = adds.collect();
    let gone = held.iter().filter(|v| !within(wanted, v)).count();
    if adds.is_empty() && gone == 0 {
        return (held.to_vec(), Vec::new());
    }
    if !multi {
        let step = Step {
            mode: "set",
            left: wanted.len(),
        };
        return (wanted.to_vec(), vec![step]);
    }
    let most = held.len() + adds.len();
    let added = (held.len() + 1..=most).map(|left| Step { mode: "add", left });
    let removed = (1..=gone).map(|n| Step {
        mode: "remove",
        left: most - n,
    });
    let steps = added.chain(removed).collect();
    let kept = held.iter().filter(|v| within(wanted, v));
    (kept.chain(adds).cloned().collect(), steps)
}

impl Account {
    /// `customAttributesOf(entry)`: the ones the realm shows, by name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn custom_attributes_on(&self, entry: &Json) -> Vec<Json> {
        let shown = self.policies().definitions().into_iter();
        shown
            .filter(|one| one.portal_visible)
            .map(|one| {
                json!({ "name": one.name, "label": one.label,
                        "description": one.description,
                        "syntax": one.syntax, "multi": one.multi,
                        "values": values_on(&entry["attributes"], &one.name),
                        "editable": one.portal_editable })
            })
            .collect()
    }

    /// `POST /account-api/attributes`: the person's own values of one
    /// custom attribute, every one it is to hold.
    ///
    /// The definition, the entry and the policy are read inside the act that
    /// writes, so an attribute an administrator closes meanwhile is not
    /// written, and the list is written whole or not at all.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn set_custom_attribute(&self, asked: &Asked<'_>) -> Out {
        let who = asked.who();
        let name = asked.said("attribute");
        let sent = values_sent(asked.body.get("values"));
        let done = self.shared.door.act(
            |dir| self.custom_attribute_written(dir, who, name.trim(), &sent),
            || {
                let why = "Your change was not stored: the directory was \
                           being written by others. Try again.";
                (400, codes::STS_LDAP_0110, why.to_string())
            },
        );
        let change = match done {
            Ok(change) => change,
            Err((status, code, why)) => {
                return refuse(status, code, why, json!({}));
            }
        };
        for step in &change.steps {
            self.audit(&json!({
                "category": "admin", "action": "admin.user.attribute",
                "actor": who, "target": change.dn, "outcome": "success",
                "summary":
                    format!("{} {} on {}", step.mode, change.name, change.dn),
                "detail": { "attribute": change.name, "mode": step.mode,
                            "values": step.left, "via": DOOR },
            }));
        }
        let label = [("label", change.label.as_str())];
        let message = self.text(who, "portal.done.attribute", &label);
        Out::ok(json!({ "ok": true, "go": "/portal", "message": message }))
    }

    // The checks in the order the person is told of them, and the write.
    fn custom_attribute_written(
        &self,
        dir: &std::sync::Arc<LiveDir>,
        who: &str,
        asked: &str,
        sent: &[String],
    ) -> Result<Change, No> {
        let policies = self.policies();
        let mut all = policies.definitions().into_iter();
        let named = |name: &str| name.to_lowercase() == asked.to_lowercase();
        let Some(one) = all.find(|one| named(&one.name)) else {
            let shown: String = asked.chars().take(SHOWN).collect();
            let why = format!(
                "This realm has no custom attribute called \"{shown}\", so \
                 nothing was changed."
            );
            return Err((400, codes::STS_PORTAL_0626, why));
        };
        if !one.portal_visible {
            let why = format!(
                "{} is not shown on this portal, so it is not changed here. \
                 Ask an administrator.",
                one.name
            );
            return Err((403, codes::STS_PORTAL_0627, why));
        }
        if !one.portal_editable {
            let why = format!(
                "{} is shown here but is not yours to change. Ask an \
                 administrator.",
                one.name
            );
            return Err((403, codes::STS_PORTAL_0628, why));
        }
        let found = self.shared.door.read(|tree, r| {
            let entry = tree.existing_user_entry(r, who)?;
            Some((entry.dn.clone(), object_of(&entry.attributes)))
        });
        let Some((dn, attributes)) = found.flatten() else {
            let why = format!(
                "You have no directory entry here to hold {}.",
                one.name
            );
            return Err((400, codes::STS_PORTAL_0629, why));
        };
        let unchanged =
            |why: &str| format!("Your {} was not changed: {why}", one.label);
        let wanted = policies
            .check_values(&one.name, sent)
            .map_err(|why| (400, codes::STS_PORTAL_0629, unchanged(&why)))?;
        let attributes = Json::Object(attributes);
        let held = values_on(&attributes, &one.name);
        let (after, steps) = changed(one.multi, &held, &wanted);
        let change = Change {
            label: one.label.clone(),
            name: one.name.clone(),
            dn,
            steps,
        };
        if change.steps.is_empty() {
            return Ok(change);
        }
        let key = one.name.to_lowercase();
        if after.is_empty() {
            let why = emptied(&policies, &key, &held, &attributes);
            if let Some(why) = why {
                return Err((400, codes::STS_LDAP_0164, unchanged(&why)));
            }
        }
        let changes = [(key, after)];
        let written = {
            let mut tree = dir.tree();
            let id = sts_core::realm::current_id();
            match LiveDir::realm_index(&tree, &id) {
                Some(r) => {
                    tree.write_person_attributes(r, &change.dn, &changes)
                }
                None => Ok(false),
            }
        };
        match written {
            Ok(true) => Ok(change),
            Ok(false) => {
                let why = unchanged("The directory did not store it.");
                Err((400, codes::STS_LDAP_0110, why))
            }
            Err(e) => {
                let code = e.code.unwrap_or(codes::STS_LDAP_0110);
                Err((400, code, unchanged(&e.message)))
            }
        }
    }
}

/// Why the realm's attribute policy refuses to leave one without a value.
fn emptied(
    policies: &PersonAttributes,
    key: &str,
    held: &[String],
    attributes: &Json,
) -> Option<String> {
    let of = |values: &[String]| {
        let mut out = Map::new();
        out.insert(key.to_string(), json!(values));
        out
    };
    let mut whole = attributes.as_object().cloned().unwrap_or_default();
    whole.insert(key.to_string(), json!([]));
    policies.edit_refusal_of(&of(held), &of(&[]), &whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(of: &[&str]) -> Vec<String> {
        of.iter().map(|v| v.to_string()).collect()
    }

    fn told(multi: bool, held: &[&str], wanted: &[&str]) -> String {
        let (after, steps) = changed(multi, &all(held), &all(wanted));
        let steps: Vec<String> = steps
            .iter()
            .map(|s| format!("{}{}", s.mode, s.left))
            .collect();
        format!("{} | {}", after.join(","), steps.join(","))
    }

    #[test]
    fn several_values_are_added_before_any_is_removed() {
        let told_of = told(true, &["Ada", "Countess"], &["countess", "E"]);
        assert_eq!(told_of, "Countess,E | add3,remove2");
        assert_eq!(told(true, &["a"], &["A"]), "a | ");
        assert_eq!(told(true, &["a", "b"], &[]), " | remove1,remove0");
    }

    #[test]
    fn one_value_is_set() {
        assert_eq!(told(false, &["12B"], &["12C"]), "12C | set1");
        assert_eq!(told(false, &["12B"], &[]), " | set0");
        assert_eq!(told(false, &[], &[]), " | ");
    }

    #[test]
    fn a_box_left_empty_is_no_value() {
        let sent = values_sent(Some(&json!([" a ", "", "  "])));
        assert_eq!(sent, ["a"]);
        assert_eq!(values_sent(Some(&json!("12C"))), ["12C"]);
        assert!(values_sent(None).is_empty());
    }
}
