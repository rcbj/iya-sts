// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT WAS TAKEN, FROM WHOM, AND WHICH TOKENS SAY SO
//! (`authorization_revocation.ts`' `Unit`, `keysOf()`, `carries()` and
//! `predicateOf()`). Only a token that carries what was taken is ended, and
//! only one whose claims were read before the change.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sts_ldap::service_dn::normalize_dn;
use sts_oauth::js::{string_of, to_number, truthy};
use sts_oauth::token_index::{carried_key, Carries};

use super::Json;

/// `KINDS`: the tokens an authorization is carried in.
const KINDS: [&str; 3] = ["access_token", "refresh_token", "gnap_access_token"];

/// `CHANGE_MARGIN_MS`: how far another node's clock may be ahead of the one
/// that stamped the change.
pub(super) const MARGIN_MS: i64 = 60_000;

/// What was taken away.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Carried {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Lower-cased: a group's name and its DN.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// The API the scopes are of, where they are one's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub audience: String,
}

/// Whose tokens of a client's: its own, those of the people who signed in
/// through it, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Holds {
    Own,
    People,
    #[default]
    Any,
}

/// One subject of a change, in Node's form. `dn`, `group`, `grantees` and
/// `declares` are this runtime's: who they stand for is looked up when the
/// unit is worked on, because the write that names them holds the directory.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Unit {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub person: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dn: String,
    /// The members of a group, by its name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<Holds>,
    /// The clients granted a delegated permission, by its id.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub grantees: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub index: Vec<String>,
    /// The tokens with a detail of a type an application declares.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub declares: String,
    /// Not matched but decided again.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub redecide: bool,
    pub carried: Carried,
}

impl Unit {
    // A hot path, a constructor: no span.
    pub fn person_at(dn: &str, carried: &Carried) -> Unit {
        Unit {
            person: sts_directory::Directory::username_of_dn(dn),
            dn: normalize_dn(Some(dn)),
            carried: carried.clone(),
            ..Unit::default()
        }
    }

    // A hot path, a constructor: no span.
    pub fn of_client(client: &str, holder: Holds, carried: &Carried) -> Unit {
        Unit {
            client: client.to_string(),
            holder: Some(holder),
            carried: carried.clone(),
            ..Unit::default()
        }
    }

    // A hot path, a constructor: no span.
    pub fn filed(index: Vec<String>) -> Unit {
        Unit {
            index,
            redecide: true,
            ..Unit::default()
        }
    }

    /// `keysOf()`: where the register files the tokens this may reach.
    // A hot path (each subject of a change): no span.
    pub fn keys(&self) -> Vec<String> {
        if !self.index.is_empty() {
            return self.index.clone();
        }
        if !self.person.is_empty() {
            let who = &self.person;
            return vec![format!("u:{who}"), format!("s:{who}")];
        }
        if self.client.is_empty() {
            return Vec::new();
        }
        let client = &self.client;
        let mut out = Vec::new();
        for role in &self.carried.roles {
            for name in [role.as_str(), local(role)] {
                out.push(carried_key(Carries::Role, client, name));
            }
        }
        for one in &self.carried.scopes {
            out.push(carried_key(Carries::Scope, client, one));
        }
        out
    }

    /// Whether the token is one this change ends, but for a decision made
    /// again, which `decided` makes.
    // A hot path (each token looked at): no span.
    pub fn takes(
        &self,
        record: &Json,
        until: i64,
        decided: &mut dyn FnMut(&Json) -> bool,
    ) -> bool {
        if !is_older(record, until) {
            return false;
        }
        if self.redecide {
            return decided(record);
        }
        if !self.person.is_empty() && own_client(record) {
            return false;
        }
        if !self.client.is_empty() {
            if string_of(record.get("client_id")) != self.client {
                return false;
            }
            let own = own_client(record);
            match self.holder.unwrap_or_default() {
                Holds::Own if !own => return false,
                Holds::People if own => return false,
                _ => {}
            }
        }
        self.carried.is_in(record)
    }
}

fn local(role: &str) -> &str {
    role.split_once('@').map_or(role, |(local, _)| local)
}

// `applicationOfToken()`: a token a client holds of its own.
fn own_client(record: &Json) -> bool {
    record["grant"] == "client_credentials"
}

/// Whether a token of these kinds had its claims read before then, which is
/// the change and the margin for it.
// A hot path: no span.
pub(super) fn is_older(record: &Json, until: i64) -> bool {
    let kind = record["kind"].as_str().unwrap_or("");
    let number = |name: &str| record.get(name).map_or(0.0, to_number);
    let read = [
        number("claimsAt"),
        number("iat") * 1000.0,
        number("issuedAt"),
    ]
    .into_iter()
    .find(|n| *n > 0.0);
    KINDS.contains(&kind) && read.is_some_and(|read| (read as i64) < until)
}

impl Carried {
    /// With what else was found to go with it.
    // A hot path (each unit of a change): no span.
    pub fn and(&self, more: &Carried) -> Carried {
        let both = |a: &[String], b: &[String]| {
            let mut out = a.to_vec();
            out.extend(b.iter().filter(|one| !a.contains(one)).cloned());
            out
        };
        Carried {
            roles: both(&self.roles, &more.roles),
            groups: both(&self.groups, &more.groups),
            scopes: both(&self.scopes, &more.scopes),
            audience: self.audience.clone(),
        }
    }

    /// `carries()`: a role by its name with or without the application it is
    /// of, a group by its name or its DN, a scope as written. A token that
    /// carries more roles or groups than its record names carries any.
    fn is_in(&self, record: &Json) -> bool {
        let lowered = |name: &str| -> Vec<String> {
            let held = record[name].as_array().into_iter().flatten();
            held.map(|one| string_of(Some(one)).trim().to_lowercase())
                .collect()
        };
        let unknown = |name: &str| truthy(record.get(name));
        let roles = lowered("roles");
        let has_role = !self.roles.is_empty()
            && (unknown("rolesUnknown")
                || self.roles.iter().any(|role| {
                    let role = role.to_lowercase();
                    roles.contains(&role)
                        || roles.iter().any(|held| held == local(&role))
                }));
        let groups = lowered("groups");
        let has_group = !self.groups.is_empty()
            && (unknown("groupsUnknown")
                || self.groups.iter().any(|one| groups.contains(one)));
        let words = |name: &str| record[name].as_str().unwrap_or("");
        let has = |name: &str, wanted: &str| {
            words(name).split_whitespace().any(|one| one == wanted)
        };
        let has_scope = self.scopes.iter().any(|one| has("scope", one))
            && (self.audience.is_empty()
                || record["kind"] == "refresh_token"
                || has("audience", &self.audience));
        has_role || has_group || has_scope
    }
}

/// Answers kept for the length of one slice, by question: many tokens of one
/// person and client are one.
pub(super) type Memo = HashMap<String, bool>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    fn takes(unit: &Unit, record: &Json) -> bool {
        unit.takes(record, 1_000_000 + MARGIN_MS, &mut |_| false)
    }

    fn token(more: Json) -> Json {
        let mut out = json!({ "kind": "access_token", "claimsAt": 1_000_000,
            "client_id": "till", "username": "dora",
            "grant": "authorization_code", "scope": "read write",
            "audience": "https://a.example/", "roles": ["Staff"],
            "groups": ["Readers"] });
        for (name, value) in more.as_object().unwrap() {
            out[name] = value.clone();
        }
        out
    }

    #[test]
    fn only_a_token_that_carries_what_was_taken_is_ended() {
        let of = |carried: Carried| Unit {
            person: "dora".into(),
            carried,
            ..Unit::default()
        };
        let role = |name: &str| {
            of(Carried {
                roles: vec![name.into()],
                ..Carried::default()
            })
        };
        assert!(takes(&role("staff"), &token(json!({}))));
        assert!(takes(&role("STAFF@till"), &token(json!({}))));
        assert!(!takes(&role("owner"), &token(json!({}))));
        let unknown = json!({ "rolesUnknown": true });
        assert!(takes(&role("owner"), &token(unknown)));
        let group = of(Carried {
            groups: vec!["readers".into()],
            ..Carried::default()
        });
        assert!(takes(&group, &token(json!({}))));
        assert!(!takes(&group, &token(json!({ "groups": [] }))));
        let none = json!({ "groups": [], "rolesUnknown": true });
        assert!(!takes(&group, &token(none)));
        // Its claims read after the change, and a kind that is none of these.
        let later = json!({ "claimsAt": 1_060_000 });
        assert!(!takes(&role("staff"), &token(later)));
        assert!(!takes(
            &role("staff"),
            &token(json!({ "kind": "id_token" }))
        ));
    }

    #[test]
    fn a_scope_of_an_api_is_taken_from_its_tokens() {
        let mut unit = Unit::of_client(
            "till",
            Holds::Any,
            &Carried {
                scopes: vec!["read".into()],
                audience: "https://a.example/".into(),
                ..Carried::default()
            },
        );
        assert_eq!(unit.keys(), ["cs:till read"]);
        assert!(takes(&unit, &token(json!({}))));
        let elsewhere = json!({ "audience": "https://b.example/" });
        assert!(!takes(&unit, &token(elsewhere.clone())));
        let mut refresh = elsewhere;
        refresh["kind"] = json!("refresh_token");
        assert!(takes(&unit, &token(refresh)));
        assert!(!takes(&unit, &token(json!({ "client_id": "other" }))));
        let own = token(json!({ "grant": "client_credentials" }));
        unit.holder = Some(Holds::People);
        assert!(!takes(&unit, &own) && takes(&unit, &token(json!({}))));
        unit.holder = Some(Holds::Own);
        assert!(takes(&unit, &own) && !takes(&unit, &token(json!({}))));
    }

    /// What Node wrote down is worked on here, and the other way round.
    #[test]
    fn a_unit_is_kept_in_nodes_form() {
        let nodes = json!({ "client": "till", "holder": "own",
                            "carried": { "roles": ["a"], "groups": [],
                                         "scopes": ["b"] } });
        let unit: Unit = serde_json::from_value(nodes).unwrap();
        assert_eq!(unit.holder, Some(Holds::Own));
        assert_eq!(unit.keys(), ["cr:till a", "cr:till a", "cs:till b"]);
        assert_eq!(
            serde_json::to_value(&unit).unwrap(),
            json!({ "client": "till", "holder": "own",
                    "carried": { "roles": ["a"], "scopes": ["b"] } })
        );
    }
}
