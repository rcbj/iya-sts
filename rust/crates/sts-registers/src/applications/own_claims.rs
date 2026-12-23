// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN APPLICATION'S OWN TOKENS SAY (`admin_actions.ts`'s
//! `applicationsAction()`): the typed claims it adds to a set, the
//! directory attributes it selects in place of the realm's, and the
//! attributes each permission it exposes maps.
//!
//! A change is refused for a set whose protocol the application is not
//! declared for: it would read as a rule in force and reach nothing. What
//! the catalogue holds, and what a set selects now, are the caller's to say
//! ([`ActionPorts`]).

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};

use super::actions::{refused_by, ActionPorts};
use super::{refused, ApplicationRegistry, Marked};
use crate::app_permissions::permissions_of;
use crate::claim_rows as rows;
use crate::js;

const PERMISSION_CLAIMS: &str = "oauthPermissionClaims";

/// The columns of an application's own OAuth selections.
const COLUMNS: [&str; 3] = ["access_token", "id_token", "userinfo"];

/// The acts of this file.
pub(crate) const ACTIONS: [&str; 7] = [
    "set-custom-claim",
    "remove-custom-claim",
    "set-claim-attributes",
    "set-claim-selections",
    "inherit-claim-attributes",
    "set-permission-claims",
    "clear-permission-claims",
];

/// The families one of which an application is declared for before a set of
/// its own is changed (`SET_FAMILIES`, `SELECTION_FAMILIES`).
fn families_of(set: &str) -> &'static [&'static str] {
    match set {
        "access_token" => &["oauth2", "oidc", "oid4vci"],
        "id_token" | "userinfo" => &["oidc", "oauth2"],
        "saml2" => &["saml2"],
        "saml11" => &["saml11"],
        "kerberos-pac" => &["krb5"],
        "gnap_access_token" => &["gnap"],
        "credential" => &["oid4vci"],
        _ => &[],
    }
}

/// The names of a list, or of a text split at white space and commas.
fn offered(value: Option<&Value>) -> Vec<Value> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.clone(),
        Some(other) => {
            js::split_on(&js::string(other), |c| js::is_space(c) || c == ',')
                .into_iter()
                .map(Value::from)
                .collect()
        }
    }
}

fn text(body: &Value, name: &str) -> String {
    js::or_empty(body.get(name))
}

fn no_such(code: ErrorCode, identifier: &str) -> Marked {
    let why = format!("There is no application called \"{identifier}\".");
    refused(code, vec![why])
}

fn same_names(a: &[String], b: &[String]) -> bool {
    let sorted = |list: &[String]| {
        let mut out: Vec<String> =
            list.iter().map(|one| one.to_lowercase()).collect();
        out.sort();
        out
    };
    sorted(a) == sorted(b)
}

fn one_of(sets: &[&str], asked: &str) -> String {
    format!(
        "set must be one of {}, not \"{}\".",
        sets.join(", "),
        js::slice_utf16(asked, 60)
    )
}

impl ApplicationRegistry {
    fn is_declared_for(&self, entry: &Value, families: &[&str]) -> bool {
        js::strings(entry["fields"].get("appAllowedProtocol"))
            .iter()
            .any(|one| {
                families.contains(&js::trim(one).to_lowercase().as_str())
            })
    }

    fn write_one(&self, identifier: &str, name: &str, value: &str) -> Marked {
        self.update_application(
            identifier,
            &json!({ "mode": "set", "attribute": name, "value": value }),
        )
    }

    /// The seven acts on what an application's own tokens say.
    #[tracing::instrument(level = "debug", skip(self, body, ports))]
    pub(super) fn own_claims_action(
        &self,
        action: &str,
        identifier: &str,
        body: &Value,
        ports: &dyn ActionPorts,
    ) -> Marked {
        match action {
            "set-custom-claim" | "remove-custom-claim" => {
                self.custom_claim(action, identifier, body)
            }
            "set-claim-selections" => {
                self.claim_selections(identifier, body, ports)
            }
            "set-claim-attributes" | "inherit-claim-attributes" => {
                self.claim_attributes(action, identifier, body, ports)
            }
            _ => self.permission_claims(action, identifier, body, ports),
        }
    }

    fn custom_claim(
        &self,
        action: &str,
        identifier: &str,
        body: &Value,
    ) -> Marked {
        let code = codes::STS_REG_0206;
        let set = text(body, "set");
        let Some(attribute) = rows::own_attribute_of(&set) else {
            let sets: Vec<&str> = rows::SETS.iter().map(|s| s.id).collect();
            return refused(code, vec![one_of(&sets, &set)]);
        };
        let Some(entry) = self.get(identifier) else {
            return no_such(code, identifier);
        };
        let setting = action == "set-custom-claim";
        if setting && !self.is_declared_for(&entry, families_of(&set)) {
            return refused(
                code,
                vec![format!(
                    "The application \"{identifier}\" is not declared for \
                     {}, so a {set} claim would reach nothing. Tick the \
                     family first.",
                    families_of(&set).join(" or ")
                )],
            );
        }
        let mut claims = match rows::own_claims_of(&set, &entry) {
            Ok(claims) => claims,
            Err(why) => {
                tracing::warn!(
                    "applications: the {set} claims of \"{identifier}\" are \
                     written anew, because the ones held are {why}."
                );
                Vec::new()
            }
        };
        let name = js::trim(&text(body, "name")).to_string();
        let held = claims.len();
        claims.retain(|row| row["name"] != json!(name));
        if !setting && claims.len() == held {
            return refused(
                code,
                vec![format!(
                    "The application \"{identifier}\" has no {set} claim \
                     called \"{}\".",
                    js::slice_utf16(&name, 120)
                )],
            );
        }
        if setting {
            claims.push(row_from(&name, body));
        }
        let checked = rows::check_entries(&set, &claims);
        if !checked.errors.is_empty() {
            return refused(code, checked.errors);
        }
        let claims = checked.claims;
        let value = if claims.is_empty() {
            String::new()
        } else {
            json!(claims).to_string()
        };
        let written = self.write_one(identifier, attribute, &value);
        if written.refused() {
            return refused_by(code, written);
        }
        let message = if setting {
            format!(
                "The {set} claim \"{name}\" is set on \"{identifier}\"; it \
                 is added to the realm's set and wins by name."
            )
        } else {
            format!(
                "The {set} claim \"{name}\" was taken off \"{identifier}\"."
            )
        };
        Marked::ok(json!({ "ok": true, "application": identifier,
            "set": set, "claims": claims, "message": message }))
    }

    /// `set-claim-selections`: the three OAuth columns of a page at once. A
    /// column that says what is in force already is left as it is, so an
    /// inherited one stays inherited.
    fn claim_selections(
        &self,
        identifier: &str,
        body: &Value,
        ports: &dyn ActionPorts,
    ) -> Marked {
        let code = codes::STS_REG_0215;
        let Some(entry) = self.get(identifier) else {
            return no_such(code, identifier);
        };
        if !self.is_declared_for(&entry, &["oauth2", "oidc"]) {
            return refused(
                code,
                vec![format!(
                    "The application \"{identifier}\" is not declared for \
                     OAuth 2.0 or OpenID Connect, so its access token, ID \
                     Token and UserInfo selections would reach nothing. Tick \
                     the family first."
                )],
            );
        }
        let mut asked = Vec::new();
        for set in COLUMNS {
            let Some(value) = body.get(set) else {
                continue;
            };
            let (names, errors) =
                ports.check_claim_names(set, &offered(Some(value)));
            if !errors.is_empty() {
                return refused(code, errors);
            }
            asked.push((set, names));
        }
        let (mut sets, mut changed) = (Vec::new(), Vec::new());
        for (set, names) in asked {
            let (in_force, own) = ports.claim_selection(set, &entry);
            if same_names(&names, &in_force) {
                sets.push(json!({ "set": set, "changed": false,
                    "inherited": !own, "attributes": in_force }));
                continue;
            }
            let attribute =
                rows::selection_attribute_of(set).unwrap_or_default();
            let value = json!(names).to_string();
            let written = self.write_one(identifier, attribute, &value);
            if written.refused() {
                return refused_by(code, written);
            }
            changed.push(set);
            sets.push(json!({ "set": set, "changed": true,
                "inherited": false, "attributes": names }));
        }
        let message = if changed.is_empty() {
            format!(
                "Nothing changed: every column of \"{identifier}\" is as it \
                 was."
            )
        } else {
            format!(
                "\"{identifier}\" now holds its own {} selection{}, in place \
                 of the realm's; the other columns are as they were.",
                changed.join(", "),
                if changed.len() == 1 { "" } else { "s" }
            )
        };
        Marked::ok(json!({ "ok": true, "application": identifier,
            "sets": sets, "message": message }))
    }

    fn claim_attributes(
        &self,
        action: &str,
        identifier: &str,
        body: &Value,
        ports: &dyn ActionPorts,
    ) -> Marked {
        let code = codes::STS_REG_0215;
        let set = text(body, "set");
        let Some(attribute) = rows::selection_attribute_of(&set) else {
            return refused(code, vec![one_of(&rows::SELECTIONS, &set)]);
        };
        let Some(entry) = self.get(identifier) else {
            return no_such(code, identifier);
        };
        let setting = action == "set-claim-attributes";
        if setting && !self.is_declared_for(&entry, families_of(&set)) {
            return refused(
                code,
                vec![format!(
                    "The application \"{identifier}\" is not declared for \
                     {}, so a {set} selection would reach nothing. Tick the \
                     family first.",
                    families_of(&set).join(" or ")
                )],
            );
        }
        let mut names = None;
        if setting {
            let asked = body.get("attributes").or(body.get("attribute"));
            let (found, errors) =
                ports.check_claim_names(&set, &offered(asked));
            if !errors.is_empty() {
                return refused(code, errors);
            }
            names = Some(found);
        }
        let value = names
            .as_ref()
            .map_or(String::new(), |n| json!(n).to_string());
        let written = self.write_one(identifier, attribute, &value);
        if written.refused() {
            return refused_by(code, written);
        }
        let message = match &names {
            None => format!(
                "\"{identifier}\" uses the realm's {set} selection again."
            ),
            Some(names) => format!(
                "\"{identifier}\" now selects {} for its {set} set, in place \
                 of the realm's selection.",
                or_no_attribute(names)
            ),
        };
        Marked::ok(json!({ "ok": true, "application": identifier,
            "set": set, "inherited": names.is_none(),
            "attributes": names, "message": message }))
    }

    /// `set-permission-claims` and `clear-permission-claims` (#395): what a
    /// token granted one of the application's permissions carries. A mapping
    /// of a permission it no longer exposes goes with the next change.
    fn permission_claims(
        &self,
        action: &str,
        identifier: &str,
        body: &Value,
        ports: &dyn ActionPorts,
    ) -> Marked {
        let code = codes::STS_REG_0344;
        let permission = js::trim(&text(body, "permission")).to_string();
        let Some(entry) = self.get(identifier) else {
            return no_such(code, identifier);
        };
        let setting = action == "set-permission-claims";
        if setting && !self.is_declared_for(&entry, &["oauth2", "oidc"]) {
            return refused(
                code,
                vec![format!(
                    "The application \"{identifier}\" is not declared for \
                     oauth2 or oidc, so no access token is addressed to it. \
                     Tick the family first."
                )],
            );
        }
        let exposed: Vec<String> = permissions_of(&entry)
            .iter()
            .map(|one| js::unless_null(one.get("name")))
            .collect();
        if permission.is_empty() || (setting && !exposed.contains(&permission))
        {
            return refused(
                code,
                vec![format!(
                    "permission must name one of the permissions \
                     \"{identifier}\" exposes ({}), not \"{}\".",
                    if exposed.is_empty() {
                        "it exposes none".to_string()
                    } else {
                        exposed.join(", ")
                    },
                    js::slice_utf16(&permission, 60)
                )],
            );
        }
        let raw = js::strings(entry["fields"].get(PERMISSION_CLAIMS));
        let raw = raw.first().map_or("", String::as_str);
        let mut current: Map<String, Value> = match serde_json::from_str(raw) {
            Ok(held) => held,
            Err(e) => {
                if !raw.is_empty() {
                    tracing::warn!(
                        "applications: the permission claims of \
                         \"{identifier}\" are written anew, because what is \
                         held does not read: {e}"
                    );
                }
                Map::new()
            }
        };
        current.retain(|name, _| exposed.contains(name));
        let mut names = None;
        if setting {
            let asked = body.get("attributes").or(body.get("attribute"));
            let (found, errors) =
                ports.check_claim_names("access_token", &offered(asked));
            if !errors.is_empty() {
                return refused(code, errors);
            }
            current.insert(permission.clone(), json!(found));
            names = Some(found);
        } else {
            current.shift_remove(&permission);
        }
        let value = if current.is_empty() {
            String::new()
        } else {
            json!(current).to_string()
        };
        let written = self.write_one(identifier, PERMISSION_CLAIMS, &value);
        if written.refused() {
            return refused_by(code, written);
        }
        let message = match &names {
            None => format!(
                "The permission \"{permission}\" of \"{identifier}\" maps no \
                 claim now."
            ),
            Some(names) => format!(
                "An access token for \"{identifier}\" granted \
                 \"{permission}\" now carries {}.",
                or_no_attribute(names)
            ),
        };
        Marked::ok(json!({ "ok": true, "application": identifier,
            "permission": permission, "attributes": names,
            "mappings": current, "message": message }))
    }
}

fn or_no_attribute(names: &[String]) -> String {
    if names.is_empty() {
        "no attribute".to_string()
    } else {
        names.join(", ")
    }
}

/// The row a `set-custom-claim` body describes: an attribute's value, or
/// what was typed.
fn row_from(name: &str, body: &Value) -> Value {
    let attribute = js::trim(&text(body, "attribute")).to_string();
    let kind = text(body, "type");
    let mut row = json!({ "name": name });
    if attribute.is_empty() {
        row["value"] = json!(js::unless_null(body.get("value")));
        if !kind.is_empty() {
            row["type"] = json!(kind);
        }
    } else {
        let multi = text(body, "multi");
        let kind = if kind.is_empty() { "string" } else { &kind };
        row["attribute"] = json!(attribute);
        row["multi"] = json!(multi == "true" || multi == "yes");
        row["type"] = json!(kind);
    }
    for option in ["nameFormat", "namespace"] {
        let value = text(body, option);
        if !value.is_empty() {
            row[option] = json!(value);
        }
    }
    row
}
