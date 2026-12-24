// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE GROUPS A PARTNER NAMES (`provisionGroups()`, `applyFederatedGroups()`),
//! where its relationship takes them (`fedProvisionGroups`, off by default).
//!
//! **A GROUP THAT GRANTS SOMETHING BY BEING HELD IS NEVER MADE HERE, AND
//! NOBODY IS PUT INTO ONE**: a partner may say any name, and what the name
//! stands for in this realm is not the partner's to give. A name that a
//! setting, an entry or a policy uses is one of those whether or not there
//! is a group of it now. Nor is anybody put into a group that this
//! relationship did not make.
//!
//! What a name grants, whose the group is, the group itself and who is in it
//! are read and written in ONE act, and one node at a time does it: so a
//! group never stands without the mark of whose it is, and two sign-ins do
//! not make one name twice. A group that is not joined costs the person that
//! group and never the sign-in.

use std::sync::PoisonError;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_core::time::now_ms_f64;
use sts_directory::entries::Field;
use sts_directory::{Directory, Entry, EntryExt};
use sts_federation::map::Incoming;
use sts_federation::record::Record;
use sts_federation::subject::Decision;
use sts_ldap::service_dn::{name_usable_in_dn, normalize_dn};
use sts_oauth::consent::ConsentRegister;
use sts_registers::js;
use sts_registers::ownership::GRANTING_GROUP_SETTINGS;
use sts_store::codec::{granting_group_keys_of, GRANTING_ATTRIBUTES};
use sts_xml::dom::{Document, NodeId};

use super::Turn;
use crate::admin_api::groups::{write_group, Groups};
use crate::admin_api::LiveDir;

const MARK: &str = "federationrelationship";
/// What one node at a time does, beside a relationship's own people.
const ALL: &str = "* groups";

/// A name that was not applied.
struct Ignored {
    name: String,
    reason: &'static str,
    detail: String,
}

#[derive(Default)]
struct Applied {
    /// Each group made, and the person's DN put into each group.
    made: Vec<String>,
    joined: Vec<(String, String)>,
    ignored: Vec<Ignored>,
    /// Whether something would be written.
    writes: bool,
}

/// One partner's names for one person.
struct Names<'a> {
    settings: &'a Settings,
    relationship: &'a str,
    username: &'a str,
    names: &'a [String],
}

impl Names<'_> {
    // With `write` off it is only said what would be written.
    fn apply(
        &self,
        tree: &mut Directory,
        r: usize,
        write: bool,
    ) -> Result<Applied, String> {
        let person = tree
            .locate(r, self.username)
            .filter(|one| tree.is_person_dn(r, &one.dn))
            .map(|one| one.dn.clone())
            .ok_or("the person has no entry")?;
        let mut out = Applied::default();
        let mut seen = Vec::new();
        for raw in self.names {
            let name = js::trim(raw).to_string();
            let fold = name.to_lowercase();
            if name.is_empty() || seen.contains(&fold) {
                continue;
            }
            seen.push(fold);
            let mut ignored = |reason, detail: String| {
                out.ignored.push(Ignored {
                    name: name.clone(),
                    reason,
                    detail,
                });
            };
            if !name_usable_in_dn(Some(&name)) {
                ignored("unusable", String::new());
                continue;
            }
            let planned = Groups { tree, r }.group_dn_for(&name);
            let held = named(tree, r, &planned, &name).cloned();
            let dn = held.as_ref().map_or(&planned, |one| &one.dn).clone();
            if let Some(why) = granted_by(tree, r, self.settings, &name, &dn) {
                ignored("grants", why);
                continue;
            }
            let mut attributes = match &held {
                Some(one) => {
                    let group = !tree
                        .group_rule(r, &one.dn, &one.attributes)
                        .is_empty();
                    let ours = one.values(MARK);
                    if !group || !ours.iter().any(|m| m == self.relationship) {
                        ignored("exists", String::new());
                        continue;
                    }
                    one.attributes.clone()
                }
                None => {
                    let of = |all: &[&str]| -> Vec<String> {
                        all.iter().map(|one| one.to_string()).collect()
                    };
                    let note = format!(
                        "created for federation relationship {}",
                        self.relationship
                    );
                    [
                        ("objectclass", of(&["top", "groupOfNames"])),
                        ("cn", of(&[&name])),
                        ("description", of(&[&note])),
                        (MARK, of(&[self.relationship])),
                    ]
                    .into_iter()
                    .map(|(name, values)| (name.to_string(), values))
                    .collect()
                }
            };
            let members = attributes.entry("member".into()).or_default();
            let key = normalize_dn(Some(&person));
            if members.iter().any(|m| normalize_dn(Some(m)) == key) {
                continue;
            }
            members.push(person.clone());
            out.writes = true;
            if !write {
                continue;
            }
            let now = ConsentRegister::generalized_time(now_ms_f64());
            attributes.insert("modifytimestamp".into(), vec![now]);
            let all = attributes.into_iter().collect();
            let from = "federation";
            match write_group(self.settings, tree, r, &dn, all, from) {
                Ok(_) => {
                    if held.is_none() {
                        out.made.push(dn.clone());
                    }
                    out.joined.push((dn, person.clone()));
                }
                Err(why) => {
                    let reason = if held.is_some() { "add" } else { "create" };
                    out.ignored.push(Ignored {
                        name,
                        reason,
                        detail: why.reason().to_string(),
                    });
                }
            }
        }
        Ok(out)
    }
}

// `groupByFederatedName()`: whatever is at the name's own DN, or a group
// anywhere that has it as its `cn`.
fn named<'a>(
    tree: &'a Directory,
    r: usize,
    planned: &str,
    name: &str,
) -> Option<&'a Entry> {
    let wanted = name.to_lowercase();
    tree.get(r, planned).or_else(|| {
        let entries = &tree.realms().get(r)?.entries;
        [Field::CommonName, Field::OtherCommonName]
            .into_iter()
            .flat_map(|field| entries.holding(field, &wanted))
            .map(|(_, one)| one)
            .find(|one| {
                !one.values("cn").is_empty()
                    && !tree.group_rule(r, &one.dn, &one.attributes).is_empty()
            })
    })
}

/// `federatedGroupAuthority()`: what makes a group of this name, or at this
/// DN, grant something to whoever is in it. A value that names no group that
/// is there counts: a group made for it would be given what it says.
#[tracing::instrument(level = "debug", skip(tree, settings))]
fn granted_by(
    tree: &Directory,
    r: usize,
    settings: &Settings,
    name: &str,
    dn: &str,
) -> Option<String> {
    let cn = js::trim(name).to_lowercase();
    let setting = GRANTING_GROUP_SETTINGS.iter().find(|key| {
        let held = settings.value_of(key).as_str().to_string();
        js::trim(&held).to_lowercase() == cn
    });
    if let Some(key) = setting {
        return Some(format!("named by {key}"));
    }
    let at = normalize_dn(Some(dn));
    // What cannot be asked is not answered with "nothing".
    let Some(realm) = tree.realms().get(r) else {
        return Some("in a realm that is not here".to_string());
    };
    let entries = &realm.entries;
    // By the index, never by a walk: a service account's owner is among the
    // people, who may be any number.
    let named = [&cn, &at].into_iter().find_map(|key| {
        Some(entries.holding(Field::GrantingGroup, key).first()?.1)
    });
    if let Some(one) = named {
        let of = |attribute: &&&str| {
            let mut only = indexmap::IndexMap::new();
            only.insert(attribute.to_string(), one.values(attribute).to_vec());
            granting_group_keys_of(&only)
                .iter()
                .any(|key| *key == cn || normalize_dn(Some(key)) == at)
        };
        let attribute = GRANTING_ATTRIBUTES.iter().find(of).unwrap_or(&"");
        return Some(format!("{attribute} of {}", one.dn));
    }
    let policy = tree.in_container(r, "policies").into_iter().find(|one| {
        let mut all = one.values("xacmlpolicydocument").iter();
        all.any(|document| speaks_of(document, &cn, &at))
    })?;
    let policy = policy.first("cn").unwrap_or(&policy.dn);
    Some(format!("named by the XACML policy {policy}"))
}

// Whether a policy has this name as a value of its own, or this DN anywhere.
// One that cannot be read has it where its text does.
fn speaks_of(document: &str, cn: &str, dn: &str) -> bool {
    let text = document.to_lowercase();
    let Ok(doc) = Document::parse(document) else {
        return text.contains(cn) || text.contains(dn);
    };
    let mut left: Vec<NodeId> = doc.document_element().into_iter().collect();
    while let Some(at) = left.pop() {
        let inside = doc.child_elements(at);
        if inside.is_empty() {
            let value = doc.text(at).to_lowercase();
            if js::trim(&value) == cn || value.contains(dn) {
                return true;
            }
        }
        left.extend(inside);
    }
    text.contains(dn)
}

impl Turn<'_> {
    /// `provisionGroups()`. The sign-in stands, whatever comes of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn groups(
        &self,
        record: &Record,
        username: &str,
        mapped: &Incoming,
        decision: &Decision,
    ) {
        if !record.on("fedProvisionGroups", false) {
            return;
        }
        let deps = self.deps();
        let claim = deps.settings.value_of("groups.claimName");
        let names = mapped.group_names(claim.as_str());
        if names.is_empty() {
            return;
        }
        let id = record.id();
        let of = Names {
            settings: &deps.settings,
            relationship: id,
            username,
            names: &names,
        };
        let done = match self.put_in(&of) {
            Ok(done) => done,
            Err(why) => {
                tracing::warn!(
                    "{}federation: {id} could not apply group memberships \
                     for {username}: {why}. The sign-in stands.",
                    tag(codes::STS_FED_0161)
                );
                return;
            }
        };
        let row = |action: &str, dn: &str, summary: String, detail: Json| {
            deps.audit.audit(&json!({
                "action": action, "actor": format!("federation:{id}"),
                "channel": "internal", "protocol": "Federation",
                "target": dn, "summary": summary, "detail": detail,
            }));
        };
        for dn in &done.made {
            let note = format!("created for federation relationship {id}");
            let what = format!("created the group {dn}; {note}");
            row("group.create", dn, what, json!({ "reason": note }));
        }
        for (dn, member) in &done.joined {
            let what = format!("{member} was added to {dn}");
            let detail = json!({ "member": member, "resolves": true,
                                 "attribute": "member" });
            row("group.add-member", dn, what, detail);
        }
        for one in &done.ignored {
            self.ignored(record, username, &decision.subject, one);
        }
    }

    fn put_in(&self, of: &Names<'_>) -> Result<Applied, String> {
        let here = realm::current_id();
        let run = |dir: &LiveDir, write: bool| {
            let mut tree =
                dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
            let r = LiveDir::realm_index(&tree, &here)
                .ok_or("the realm has no directory")?;
            of.apply(&mut tree, r, write)
        };
        let door = &self.fed.shared.door;
        // The sign-in may have made the person since the copy was filled.
        door.refresh();
        // Most sign-ins change nothing, and wait for nobody.
        let as_it_is = run(door.dir(), false)?;
        if !as_it_is.writes {
            return Ok(as_it_is);
        }
        self.fed.shared.stored(
            self.rt,
            "the groups of a partner",
            || {
                let _turn = door.turn();
                self.fed.alone(self.rt, ALL)?;
                door.act_in_turn(
                    |dir| run(dir, true),
                    || "the directory never held still".to_string(),
                )
            },
            |_| false,
            |refusal| refusal.to_string(),
        )
    }

    fn ignored(
        &self,
        record: &Record,
        who: &str,
        subject: &str,
        one: &Ignored,
    ) {
        // A partner that reaches for authority is not a name that is taken.
        let (code, because): (ErrorCode, String) = match one.reason {
            "grants" => (
                codes::STS_FED_0164,
                format!("it grants something by being held: {}", one.detail),
            ),
            reason => (codes::STS_FED_0161, reason.to_string()),
        };
        let (id, group) = (record.id(), &one.name);
        tracing::warn!(
            "{}federation: {id} did not add {who} to \"{group}\" \
             ({because}). The sign-in stands.",
            tag(code)
        );
        self.deps().audit.audit(&json!({
            "action": "federation.group-ignored",
            "actor": format!("federation:{id}"),
            "channel": "internal", "protocol": "Federation",
            "target": who, "outcome": "refused", "errorCode": code.as_str(),
            "summary": format!(
                "{who} was not added to the group \"{group}\" through {id} \
                 ({because})"
            ),
            "detail": { "relationship": id, "username": who,
                        "subject": subject, "group": group,
                        "reason": one.reason },
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::speaks_of;

    #[test]
    fn a_policy_names_a_group_however_it_writes_it() {
        let of = |value: &str| {
            let policy = format!("<P><V a=\"x\"> {value}\n</V><V>o</V></P>");
            speaks_of(&policy, "r&d", "cn=r&d,ou=groups")
        };
        for yes in ["R&amp;D", "r&#38;d", "<![CDATA[R&D]]>"] {
            assert!(of(yes), "{yes}");
        }
        assert!(of("CN=R&amp;D,ou=groups"));
        assert!(!of("r&amp;d2") && !of("rd"));
        assert!(speaks_of("<P>r&d", "r&d", "cn=r&d"));
    }
}
