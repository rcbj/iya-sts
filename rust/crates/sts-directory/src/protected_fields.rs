// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/protected_fields.ts` (#2971): the fields the model marks
//! `@protectedField` — a group's members, a role's, a person's `uid`, `cn`
//! and `sn`, the name of an entry — and which of them a write changes.
//!
//! Ported: the question the LDAP socket asks (`protectedLdapRefusal()`),
//! which `directory.rs` turns into a refusal. NOT ported: the principal
//! each HTTP door states around its work (`ProtectedFields.as()`), which
//! `putEntry()` asks in Node; those doors are other crates'.

use crate::entry::Attributes;
use crate::model::DirectoryModel;

// `namesFor(dn)`: the protected attributes, lower-cased, of the objects
// filed under the DN's container, and the operational object's.
fn names_for(model: &DirectoryModel, dn: &str) -> Vec<String> {
    // The text after the first comma no backslash escapes (RFC 4514
    // section 2.4).
    let mut escaped = false;
    let mut rest = "";
    for (i, c) in dn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => {
                rest = &dn[i + 1..];
                break;
            }
            _ => {}
        }
    }
    let parent: String = rest
        .split(',')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase();
    let mut names: Vec<String> = Vec::new();
    for object in model.protected.values() {
        let container = object.container.to_lowercase();
        if !container.is_empty() && container != parent {
            continue;
        }
        for field in &object.fields {
            let lower = field.name.to_lowercase();
            if !names.contains(&lower) {
                names.push(lower);
            }
        }
    }
    names
}

// `comparable()`: neither case nor the spaces around a comma make another
// value.
fn comparable(value: &str) -> String {
    value
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(",")
        .to_lowercase()
}

fn values_in(attributes: &Attributes, lower: &str) -> Vec<String> {
    attributes
        .iter()
        .filter(|(k, _)| k.to_lowercase() == lower)
        .flat_map(|(_, v)| v.iter())
        .filter(|v| !v.is_empty())
        .map(|v| comparable(v))
        .collect()
}

/// `ProtectedFields.changed()`: the protected fields whose SET of values
/// differs between before and after, lower-cased, in the model's order.
#[tracing::instrument(level = "debug", skip(model, before, after))]
pub fn changed(
    model: &DirectoryModel,
    dn: &str,
    before: &Attributes,
    after: &Attributes,
) -> Vec<String> {
    names_for(model, dn)
        .into_iter()
        .filter(|lower| {
            let was = values_in(before, lower);
            let now = values_in(after, lower);
            was.len() != now.len()
                || was.iter().any(|one| !now.contains(one))
                || now.iter().any(|one| !was.contains(one))
        })
        .collect()
}
