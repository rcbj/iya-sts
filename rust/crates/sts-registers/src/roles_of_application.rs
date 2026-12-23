// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `applicationRolesState()`: an application's page of roles — those it
//! holds as itself and could be given, and those it requires of whoever uses
//! it and could require (#458).
//!
//! A requirement is shown as it is STORED, and says what it resolves to by
//! the rule an issue is held to: one that resolves to nothing refuses
//! everybody, which looks like a broken application and is said.

use serde_json::{json, Value};

use super::{is_built_in, RoleRow, Roles, BUILT_IN, DEFAULT_REQUIRED_ROLE};

// A role by the name it is carried under inside its application.
fn carried(role: &RoleRow) -> &str {
    if role.local_name.is_empty() {
        &role.name
    } else {
        &role.local_name
    }
}

impl Roles {
    /// `applicationRolesState(identifier)`, of the requirement on its entry.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn application_state(
        &self,
        identifier: &str,
        required: &[String],
    ) -> Value {
        let key = identifier.to_lowercase();
        let all = self.all();
        let holds = |role: &&RoleRow| {
            role.applications.iter().any(|a| a.to_lowercase() == key)
        };
        let owned = |role: &&RoleRow| {
            !role.application.is_empty()
                && role.application.to_lowercase() == key
        };
        let wide = |role: &&RoleRow| role.application.is_empty();
        let held: Vec<Value> = all
            .iter()
            .filter(holds)
            .map(|role| {
                json!({ "name": role.name, "id": role.id,
                        "displayName": role.display_name,
                        "application": role.application,
                        "carriedAs": carried(role),
                        "permissions": role.permissions })
            })
            .collect();
        let offerable: Vec<&str> = all
            .iter()
            .filter(|role| {
                let takes = &role.member_types;
                let any = takes.is_empty();
                !holds(role)
                    && (any || takes.iter().any(|t| t == "application"))
            })
            .map(|role| role.name.as_str())
            .collect();
        let stored: Vec<&str> = required
            .iter()
            .map(|one| crate::js::trim(one))
            .filter(|one| !one.is_empty())
            .collect();
        let resolved: Vec<Value> = stored
            .iter()
            .map(|name| {
                let said = |how: &str, label: &str, role: &str| {
                    json!({ "name": name, "resolves": how,
                            "displayName": label, "role": role })
                };
                if is_built_in(name) {
                    return said("built-in", "", name);
                }
                let own = all
                    .iter()
                    .find(|role| owned(role) && role.local_name == *name);
                if let Some(own) = own {
                    return said("application", &own.display_name, &own.name);
                }
                match all.iter().find(|role| wide(role) && role.name == *name) {
                    Some(one) => said("realm", &one.display_name, &one.name),
                    None => said("none", "", ""),
                }
            })
            .collect();
        let mut requirable: Vec<&str> = Vec::new();
        let candidates = BUILT_IN
            .iter()
            .map(|one| one.name)
            .filter(|name| *name != DEFAULT_REQUIRED_ROLE)
            .chain(all.iter().filter(wide).map(|role| role.name.as_str()))
            .chain(all.iter().filter(owned).map(carried));
        for name in candidates {
            if !requirable.contains(&name) && !stored.contains(&name) {
                requirable.push(name);
            }
        }
        json!({ "held": held, "offerable": offerable, "required": resolved,
                "requirable": requirable })
    }
}
