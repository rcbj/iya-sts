// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY DECIDE A TASK. The advice of the policy that denied names roles,
//! groups and owners; being one of them is a FACT the access-control policy
//! is asked with, and that policy decides. Only its explicit Permit does: a
//! gate that is off, or that could not ask, approves nothing.

use serde_json::{json, Value as Json};
use sts_authzen::access_request::shown::policy_object;
use sts_authzen::access_request::{text, texts};
use sts_directory::{Directory, EntryExt};
use sts_pdp::access::{action, resource};
use sts_pdp::builtin::BuiltIn;
use sts_registers::ownership::dn_key;
use sts_registers::roles::Who;

use super::decide::Approver;
use super::Requests;
use crate::admin_api::authzen::{listed, person};
use crate::admin_api::LiveDir;

/// How deep a group of groups is followed for the people who may decide.
const DEEP: usize = 2;

/// Who may decide by the advice alone, and whether that is all of them: a
/// role that is computed names nobody here.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Walk {
    pub names: Vec<String>,
    pub certain: bool,
}

/// Who decides, with what the registers say of them.
pub(super) struct Decider {
    pub by: Approver,
    /// Every name they go by, in lower case.
    pub names: Vec<String>,
    roles: Vec<String>,
    /// The groups they are in, by name and by the key of the name.
    groups: Vec<(String, String)>,
    /// The keys an owner of something is held to.
    keys: Vec<String>,
}

/// The owners of whoever acts for the subject, and whether the advice asks
/// for them.
struct Routed {
    asked: bool,
    owners: Vec<String>,
}

fn people(tree: &Directory, r: usize, key: &str, depth: usize) -> Vec<String> {
    let found = tree.locate(r, key).and_then(|one| person(tree, r, one));
    if let Some(one) = found {
        return vec![one.name];
    }
    if depth >= DEEP {
        return Vec::new();
    }
    let members = listed(tree, r, key).into_iter();
    members
        .flat_map(|one| people(tree, r, &one, depth + 1))
        .collect()
}

impl Requests {
    fn in_tree<R: Default>(
        &self,
        read: impl FnOnce(&Directory, usize) -> R,
    ) -> R {
        let here = sts_core::realm::current_id();
        self.shared.registers.dir.with(|tree| {
            LiveDir::realm_index(tree, &here)
                .map(|r| read(tree, r))
                .unwrap_or_default()
        })
    }

    // `actorOwnersOf()`: only of a link of the chain that is this realm's.
    fn routed(&self, task: &Json) -> Routed {
        let chain = task["actor"]["chain"].as_array();
        let local = task["actor"]["local"].as_array();
        let is_asked = task["terms"]["actorOwners"] == json!(true)
            && self.on().actor_routing;
        let (Some(chain), Some(local), true) = (chain, local, is_asked) else {
            return Routed {
                asked: false,
                owners: Vec::new(),
            };
        };
        let registers = &self.shared.registers;
        let mut owners = Vec::new();
        for link in local.iter().filter_map(Json::as_u64) {
            let link = usize::try_from(link).ok().and_then(|i| chain.get(i));
            let id = link.map(|one| text(&one["id"])).unwrap_or_default();
            let found = crate::admin_api::authzen::Callers::registered(
                &registers.dir,
                &registers.apps,
                &id,
            );
            let owned = found.filter(|one| {
                matches!(one.kind, "application" | "service-account")
            });
            if let Some(one) = owned {
                let facts = registers.ownership.object_of(one.kind, &one.name);
                owners.extend(texts(&facts["owners"]));
            }
        }
        owners.retain(|dn: &String| !dn.is_empty());
        Routed {
            asked: !chain.is_empty() && !local.is_empty(),
            owners,
        }
    }

    fn owners_of_application(&self, task: &Json) -> Vec<String> {
        let ownership = &self.shared.registers.ownership;
        let name = text(&task["application"]);
        texts(&ownership.object_of("application", &name)["owners"])
    }

    /// `approverIdentity()`: the person who decides, read once, for however
    /// many tasks are asked about. By every name they go by, so that a policy
    /// can say a requester does not approve their own request.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn decider(&self, by: &Approver) -> Decider {
        let registers = &self.shared.registers;
        let username = by.username.as_str();
        let who = registers.ownership.identity_of(username);
        let mut names = vec![username.to_string(), text(&who["dn"])];
        names.extend(self.in_tree(|tree, r| {
            let Some(entry) = tree.locate(r, username) else {
                return Vec::new();
            };
            let of = |name: &str| entry.values(name).iter().cloned();
            of("mail")
                .chain(of("uid"))
                .chain(of("entryuuid").map(|id| format!("urn:uuid:{id}")))
                .collect::<Vec<String>>()
        }));
        let mut known: Vec<String> = Vec::new();
        for name in names {
            let name = name.trim().to_lowercase();
            if !name.is_empty() && !known.contains(&name) {
                known.push(name);
            }
        }
        let roles = if username.is_empty() {
            Vec::new()
        } else {
            let who = Who::subject(false, username, true);
            registers.roles.roles_of(&who).into_iter().collect()
        };
        let groups = who["groups"].as_array().into_iter().flatten();
        Decider {
            names: known,
            roles,
            groups: groups
                .map(|one| {
                    let name = text(&one["cn"]).to_lowercase();
                    (name, dn_key(&text(&one["dn"])))
                })
                .collect(),
            keys: texts(&who["keys"]),
            by: by.clone(),
        }
    }

    /// `eligible()`: whether the advice names this person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn is_eligible(&self, who: &Decider, task: &Json) -> bool {
        let terms = &task["terms"];
        if who.by.username.is_empty() {
            return false;
        }
        let in_group = |wanted: &String| {
            let (name, key) = (wanted.to_lowercase(), dn_key(wanted));
            who.groups.iter().any(|(cn, dn)| *cn == name || *dn == key)
        };
        let owns = |owners: Vec<String>| {
            owners.iter().any(|dn| who.keys.contains(&dn_key(dn)))
        };
        texts(&terms["roles"])
            .iter()
            .any(|one| who.roles.contains(one))
            || texts(&terms["groups"]).iter().any(in_group)
            || (terms["owners"] == json!(true)
                && owns(self.owners_of_application(task)))
            || owns(self.routed(task).owners)
    }

    /// `mayDecide()`: whether the access-control policy permits it, or why
    /// not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn may_decide(
        &self,
        task: &Json,
        who: &Decider,
        asked: &str,
    ) -> Result<(), String> {
        let is_eligible = self.is_eligible(who, task);
        let by = &who.by;
        let answer = self.shared.access.check(&json!({
            "resource": resource::AUTHZEN_ACCESS_REQUEST,
            "action": asked,
            "subject": { "name": by.username, "kind": "user",
                         "authenticated": true, "roles": by.roles },
            "context": { "door": by.door },
            "accessRequestObject":
                policy_object(task, is_eligible, by.door, &who.names),
        }));
        if answer.allowed && answer.decision == "Permit" {
            return Ok(());
        }
        Err(if answer.allowed {
            format!(
                "No policy decided this ({}), and an access request is \
                 approved only on a Permit.",
                answer.why
            )
        } else {
            answer.why.to_string()
        })
    }

    /// `policyNamesRevoke()`: whether the policy in force knows the
    /// revocation as an action of its own. One that cannot be read does, so
    /// it is the revocation that is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn policy_names_revoke(&self) -> bool {
        let engine = &self.shared.engines.engine;
        let here = sts_core::realm::current_id();
        let Ok(snapshot) = engine.snapshot(&here) else {
            return true;
        };
        let name = engine.policy_name(&here, BuiltIn::Access);
        let row = snapshot.read(&name).filter(|row| row.enabled);
        row.is_none_or(|row| {
            row.document.contains(action::REVOKE_ACCESS_REQUEST)
        })
    }

    /// `approverWalk()`: the people the advice names, but for the subject.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn approvers(&self, task: &Json) -> Walk {
        let terms = &task["terms"];
        let (roles, mut groups) =
            (texts(&terms["roles"]), texts(&terms["groups"]));
        let mut is_certain = true;
        let mut names = Vec::new();
        for name in &roles {
            let row = self.shared.registers.roles.read(name);
            let Some(row) = row else {
                is_certain = false;
                continue;
            };
            is_certain &= !row.is_dynamic();
            names.extend(row.users);
            groups.extend(row.groups);
        }
        let has_owners = terms["owners"] == json!(true);
        let routed = self.routed(task);
        let mut owners = routed.owners.clone();
        if has_owners {
            owners.extend(self.owners_of_application(task));
        }
        names.extend(self.in_tree(|tree, r| {
            let of = |all: &[String], depth| {
                all.iter()
                    .flat_map(|one| people(tree, r, one, depth))
                    .collect::<Vec<String>>()
            };
            [of(&groups, 1), of(&owners, 0)].concat()
        }));
        let subject = text(&task["subject"]["id"]).to_lowercase();
        names.retain(|one| {
            !one.trim().is_empty() && one.trim().to_lowercase() != subject
        });
        let is_named = !roles.is_empty()
            || !texts(&terms["groups"]).is_empty()
            || has_owners
            || (routed.asked && !routed.owners.is_empty());
        Walk {
            names,
            certain: is_certain && is_named,
        }
    }
}
