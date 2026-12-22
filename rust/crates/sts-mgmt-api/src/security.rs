// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH WRITES ONLY A SECURITY ADMINISTRATOR MAY MAKE (#645):
//! `common/security_operations.ts`'s `classify()`. A write that decides who
//! holds the role, that acts on the account of somebody who holds it, or
//! that changes the policy an application, a group or a person names takes
//! `admin:security` and SECURITY_ADMIN instead of Admin Write, so an
//! administrator cannot make themselves a Security Administrator.
//!
//! The rules are here and what they read of the realm is a port
//! ([`SecurityReads`]). The setting's rule is the gate's own
//! ([`crate::gate::setting_change`]).
//!
//! A GROUP IS NAMED TWO WAYS, by its `cn` and by its whole DN, and the
//! group writer takes either. So the Security Administrator's group is
//! recognised by what the name resolves to
//! ([`SecurityReads::names_security_group`]) and never by its spelling.
//!
//! NOT HERE, because no operation this crate routes makes them: a named
//! policy's save, reset or act (`/admin/policies`), an LDIF import, and a
//! hardware token's holder, which its register names.

use serde_json::Value as Json;

use crate::gate::ConsoleOperation;

/// What the rules read of the realm the request is about (`SecurityHooks`).
pub trait SecurityReads {
    /// Whether a group named this way — `cn` or DN — is the one
    /// `admin.securityGroup` names.
    fn names_security_group(&self, group: &str) -> bool;
    /// Whether a person holds the role by membership, never through the
    /// open window (`holdsSecurity()`).
    fn holds_security(&self, username: &str) -> bool;
    /// What an application holds of one attribute now.
    fn application_values(&self, id: &str, attribute: &str) -> Vec<String>;
    /// What a person's entry holds of one attribute now.
    fn person_values(&self, name: &str, attribute: &str) -> Vec<String>;
    /// What a group's entry holds of one attribute now.
    fn group_values(&self, group: &str, attribute: &str) -> Vec<String>;
}

/// `referenceAttributes('application')`: the attributes by which an
/// application names a policy, one per kind that has one.
pub const APPLICATION_REFERENCES: [&str; 5] = [
    "appPasswordPolicy",
    "appAuthnPolicy",
    "appPasskeyPolicy",
    "appLocalePolicy",
    "appPostLoginPolicy",
];

/// `referenceAttributes('group')`.
pub const GROUP_REFERENCES: [&str; 6] = [
    "stsPasswordPolicy",
    "stsAuthnPolicy",
    "stsPasskeyPolicy",
    "stsLocalePolicy",
    "stsAttributePolicy",
    "stsPostLoginPolicy",
];

/// `referenceAttributes('person')`.
pub const PERSON_REFERENCES: [&str; 2] =
    ["stsServiceAccountPolicy", "stsAttributePolicy"];

const REGISTER_ROLE: &str = "SECURITY_ADMIN";
const FIELD_PREFIX: &str = "field.";

/// `String(value)` of one value, `''` for none.
fn text(v: &Json) -> String {
    match v {
        Json::Null => String::new(),
        Json::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `String(body.a || body.b || '').trim()`.
fn said(body: &Json, names: &[&str]) -> String {
    names
        .iter()
        .filter_map(|n| body.get(*n))
        .map(text)
        .find(|t| !t.is_empty())
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// `normal(values)`: a reference as a comparable set, `''` and `default`
/// both being no named policy.
fn normal(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = values
        .iter()
        .map(|v| v.trim().to_lowercase())
        .filter(|v| !v.is_empty() && v != "default")
        .collect();
    out.sort();
    out.dedup();
    out
}

fn differ(before: &[String], after: &[String]) -> bool {
    normal(before) != normal(after)
}

/// `bodyValues(body, attribute)`: what a body would write to one attribute,
/// read every way the writers read one — an `attributes` or `fields`
/// object, a grid's `field.<attribute>` and its boxes
/// (`field.<attribute>.<n>`), and the attribute's own name. `None` when the
/// body says nothing of it, which is not an empty value: that clears it.
#[tracing::instrument(level = "debug", skip(body))]
pub fn body_values(body: &Json, attribute: &str) -> Option<Vec<String>> {
    let wanted = attribute.to_lowercase();
    let mut found: Option<Vec<String>> = None;
    let mut scan = |object: Option<&Json>, prefix: &str| {
        let Some(Json::Object(o)) = object else {
            return;
        };
        for (key, value) in o {
            let lower = key.to_lowercase();
            let Some(name) = lower.strip_prefix(prefix) else {
                continue;
            };
            let boxed = name.rsplit_once('.').is_some_and(|(stem, n)| {
                stem == wanted
                    && !n.is_empty()
                    && n.chars().all(|c| c.is_ascii_digit())
            });
            if name != wanted && !boxed {
                continue;
            }
            let held = found.get_or_insert_with(Vec::new);
            match value {
                Json::Array(list) => held.extend(list.iter().map(text)),
                one => held.push(text(one)),
            }
        }
    };
    scan(body.get("attributes"), "");
    scan(body.get("fields"), "");
    scan(Some(body), FIELD_PREFIX);
    scan(Some(body), "");
    found
}

/// `changedReferences()`: the reference attributes this body would change.
fn changed_references(
    references: &[&str],
    body: &Json,
    current: &dyn Fn(&str) -> Vec<String>,
) -> Vec<String> {
    references
        .iter()
        .filter(|a| {
            body_values(body, a)
                .is_some_and(|given| differ(&current(a), &given))
        })
        .map(|a| a.to_lowercase())
        .collect()
}

/// `SecurityOperations.classify(op, hooks)`'s detail for a write, or `None`
/// when Admin Write may make it.
#[tracing::instrument(level = "debug", skip(body, reads))]
pub fn classify(
    operation: &ConsoleOperation,
    body: &Json,
    reads: &dyn SecurityReads,
) -> Option<String> {
    let action = if operation.action.is_empty() {
        said(body, &["action"])
    } else {
        operation.action.trim().to_string()
    };
    match operation.path.trim_end_matches('/') {
        "/admin/rbac" => roster_change(&action, body),
        "/admin/roles" => register_change(body),
        "/admin/groups" => group_change(&action, body, reads),
        "/admin/applications" => application_change(&action, body, reads),
        "/admin/users" => person_change(&action, body, reads),
        "/admin/mfa" => {
            holder_change(&said(body, &["user", "username"]), reads)
        }
        "/admin/hardware-tokens" => {
            holder_change(&said(body, &["username"]), reads)
        }
        "/admin/pki" if said(body, &["target"]) == "person" => {
            holder_change(&said(body, &["identifier"]), reads)
        }
        _ => None,
    }
}

fn roster_change(action: &str, body: &Json) -> Option<String> {
    let hit = (action == "grant" || action == "revoke")
        && said(body, &["role"]).eq_ignore_ascii_case("security");
    hit.then(|| format!("a {action} of the Security Administrator's role"))
}

fn register_change(body: &Json) -> Option<String> {
    said(body, &["role", "name"])
        .eq_ignore_ascii_case(REGISTER_ROLE)
        .then(|| {
            format!(
                "a change to {REGISTER_ROLE}, the Security Administrator's \
                 role"
            )
        })
}

fn group_change(
    action: &str,
    body: &Json,
    reads: &dyn SecurityReads,
) -> Option<String> {
    let group = said(body, &["group", "displayName", "cn"]);
    if !group.is_empty() && reads.names_security_group(&group) {
        return Some(format!(
            "{group} is the Security Administrator's group, so \"{action}\" \
             changes who holds the role"
        ));
    }
    if action == "set-policy" {
        let attribute = said(body, &["attribute"]);
        let changes = GROUP_REFERENCES
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&attribute))
            && differ(
                &reads.group_values(&group, &attribute),
                &[said(body, &["policy"])],
            );
        return changes.then(|| {
            format!(
                "it changes the policy the group {group} names in {attribute}"
            )
        });
    }
    let creating = action == "create";
    let changed = changed_references(&GROUP_REFERENCES, body, &|a| {
        if creating {
            Vec::new()
        } else {
            reads.group_values(&group, a)
        }
    });
    (!changed.is_empty()).then(|| {
        format!(
            "it changes the policy the group {} names in {}",
            if group.is_empty() { "(new)" } else { &group },
            changed.join(", ")
        )
    })
}

fn application_change(
    action: &str,
    body: &Json,
    reads: &dyn SecurityReads,
) -> Option<String> {
    let id = said(body, &["application", "identifier"]);
    let current = |attribute: &str| {
        if id.is_empty() {
            Vec::new()
        } else {
            reads.application_values(&id, attribute)
        }
    };
    let is_reference = |a: &str| {
        APPLICATION_REFERENCES
            .iter()
            .any(|r| r.eq_ignore_ascii_case(a))
    };
    let mut changed: Vec<String> = Vec::new();
    if ["set", "add", "remove"].contains(&action) {
        let attribute = said(body, &["attribute"]);
        if is_reference(&attribute) {
            let before = current(&attribute);
            let value = body.get("value").map(text).unwrap_or_default();
            let after: Vec<String> = match action {
                "set" => vec![value],
                "add" => before.iter().cloned().chain([value]).collect(),
                _ => before
                    .iter()
                    .filter(|one| {
                        one.trim().to_lowercase() != value.trim().to_lowercase()
                    })
                    .cloned()
                    .collect(),
            };
            if differ(&before, &after) {
                changed = vec![attribute];
            }
        }
    } else {
        let creating = action == "create";
        changed = changed_references(&APPLICATION_REFERENCES, body, &|a| {
            if creating {
                Vec::new()
            } else {
                current(a)
            }
        });
        // A grid names what it covers, and an attribute it covers and says
        // nothing of is one it clears.
        for one in sts_registers::applications::actions::fields_covered_by(body)
        {
            let one = one.to_lowercase();
            if is_reference(&one)
                && !changed.contains(&one)
                && differ(
                    &current(&one),
                    &body_values(body, &one).unwrap_or_default(),
                )
            {
                changed.push(one);
            }
        }
    }
    (!changed.is_empty()).then(|| {
        format!(
            "it changes the policy the application {} names in {}",
            if id.is_empty() { "(new)" } else { &id },
            changed.join(", ")
        )
    })
}

fn person_change(
    action: &str,
    body: &Json,
    reads: &dyn SecurityReads,
) -> Option<String> {
    let who = said(body, &["user", "username"]);
    let creating = action == "create";
    if !creating {
        if let Some(holder) = holder_change(&who, reads) {
            return Some(holder);
        }
    }
    let changed = changed_references(&PERSON_REFERENCES, body, &|a| {
        if who.is_empty() || creating {
            Vec::new()
        } else {
            reads.person_values(&who, a)
        }
    });
    (!changed.is_empty()).then(|| {
        format!(
            "it changes the policy {} names in {}",
            if who.is_empty() {
                "the new person"
            } else {
                &who
            },
            changed.join(", ")
        )
    })
}

fn holder_change(who: &str, reads: &dyn SecurityReads) -> Option<String> {
    (!who.is_empty() && reads.holds_security(who)).then(|| {
        format!(
            "{who} holds the Security Administrator's role, so their account \
             is a Security Administrator's to act on"
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use super::*;
    use serde_json::json;

    /// `eve` holds the role; `portal`, `staff` and `dora` name policies.
    struct Realm;
    impl SecurityReads for Realm {
        fn names_security_group(&self, group: &str) -> bool {
            group.eq_ignore_ascii_case("keyholders")
                || group == "cn=keyholders,ou=groups,dc=example"
        }
        fn holds_security(&self, username: &str) -> bool {
            username == "eve"
        }
        fn application_values(&self, id: &str, a: &str) -> Vec<String> {
            (id == "portal" && a.eq_ignore_ascii_case("appAuthnPolicy"))
                .then(|| "strict".to_string())
                .into_iter()
                .collect()
        }
        fn person_values(&self, _: &str, _: &str) -> Vec<String> {
            Vec::new()
        }
        fn group_values(&self, group: &str, a: &str) -> Vec<String> {
            (group == "staff" && a.eq_ignore_ascii_case("stsAuthnPolicy"))
                .then(|| "strict".to_string())
                .into_iter()
                .collect()
        }
    }

    fn is_one(page: &str, action: &str, body: Json) -> bool {
        let operation = ConsoleOperation {
            path: format!("/admin/{page}"),
            action: action.into(),
        };
        classify(&operation, &body, &Realm).is_some()
    }

    #[test]
    fn who_holds_the_role_is_a_security_administrators_to_say() {
        for (page, action, body) in [
            (
                "rbac",
                "grant",
                json!({ "username": "a", "role": "security" }),
            ),
            (
                "rbac",
                "revoke",
                json!({ "username": "a", "role": "Security" }),
            ),
            ("roles", "add-member", json!({ "role": "SECURITY_ADMIN" })),
            ("roles", "create", json!({ "name": "security_admin" })),
            ("groups", "add-member", json!({ "group": "KeyHolders" })),
            (
                "groups",
                "add-member",
                json!({ "group": "cn=keyholders,ou=groups,dc=example" }),
            ),
            ("groups", "create", json!({ "group": "keyholders" })),
            ("users", "disable", json!({ "user": "eve" })),
            ("mfa", "clear-totp", json!({ "username": "eve" })),
            (
                "pki",
                "issue",
                json!({ "target": "person", "identifier": "eve" }),
            ),
        ] {
            assert!(is_one(page, action, body.clone()), "{page} {body}");
        }
        for (page, action, body) in [
            ("rbac", "grant", json!({ "username": "a", "role": "write" })),
            ("roles", "add-member", json!({ "role": "editors" })),
            ("groups", "add-member", json!({ "group": "staff" })),
            ("users", "disable", json!({ "user": "dora" })),
            // A new person holds nothing yet, whatever they are called.
            ("users", "create", json!({ "user": "eve" })),
            (
                "pki",
                "issue",
                json!({ "target": "host", "identifier": "eve" }),
            ),
        ] {
            assert!(!is_one(page, action, body.clone()), "{page} {body}");
        }
    }

    #[test]
    fn the_policy_an_object_names_is_a_security_administrators_to_change() {
        let set = |value: &str| {
            json!({ "application": "portal", "attribute": "appAuthnPolicy",
                    "value": value })
        };
        assert!(is_one("applications", "set", set("lax")));
        assert!(is_one("applications", "set", set("default")));
        assert!(is_one("applications", "remove", set("strict")));
        assert!(!is_one("applications", "set", set("Strict ")), "the same");
        assert!(!is_one(
            "applications",
            "set",
            json!({ "application": "portal", "attribute": "appName",
                    "value": "x" })
        ));
        assert!(is_one(
            "applications",
            "create",
            json!({ "identifier": "new",
                    "fields": { "appPasskeyPolicy": ["lax"] } })
        ));
        // Covered by the form and sent without a value: it is cleared.
        assert!(is_one(
            "applications",
            "update-fields",
            json!({ "application": "portal", "present": "appAuthnPolicy" })
        ));
        assert!(is_one(
            "groups",
            "set-policy",
            json!({ "group": "staff", "attribute": "stsAuthnPolicy",
                    "policy": "default" })
        ));
        assert!(is_one(
            "users",
            "update-fields",
            json!({ "user": "dora", "field.stsAttributePolicy.0": "lax" })
        ));
    }
}
