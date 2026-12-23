// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REMOTE PEP'S IDENTITY IS A SERVICE ACCOUNT (#1760; #444):
//! `service_accounts.ts`'s `designateRemotePep()` and `ldap_server.js`'s
//! `designateJoinedRemotePeps()`.
//!
//! A person who joins the group that grants REMOTE_PEPS is a program's
//! identity, so the entry is made a service account owned by the realm's
//! Admin Write group, or by its bootstrap administrator where there is no
//! such group. The flag and the owner are one write, and with neither owner
//! there is no write: the next start or the next change tries again.
//!
//! Two halves, because one happens under the directory's lock and the other
//! must not. [`Designator::joined`] writes the entries, in the caller's hold
//! of the tree and so in the caller's unit. [`Designator::told`] records
//! them and ends the browser sessions a service account may not have, once
//! the lock is let go and the entries are back in the live directory.

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_directory::{Directory, DirectoryModel, Entry, EntryExt};
use sts_ldap::service_dn::{is_under, normalize_dn};
use sts_store::cluster_secrets::ClusterSecrets;

use super::bootstrap::known_name;
use super::groups::Groups;
use super::LiveDir;

const FLAG: &str = "stsserviceaccount";
const OWNER: &str = "stsserviceaccountowner";

/// An entry made a service account, for [`Designator::told`].
#[must_use = "a designation is recorded, and ends sessions"]
pub struct Designated {
    username: String,
    owner: String,
    why: String,
}

/// Makes the people who hold REMOTE_PEPS service accounts.
pub struct Designator {
    pub dir: Arc<LiveDir>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub secrets: Arc<ClusterSecrets>,
    pub credentials: Arc<sts_credentials::credentials::Credentials>,
    pub logout: Arc<sts_logout::Logout>,
    pub audit: Arc<sts_audit::AuditLog>,
}

fn is_service_account(entry: &Entry) -> bool {
    entry
        .first(FLAG)
        .is_some_and(|v| v.eq_ignore_ascii_case("TRUE"))
}

// The members of a group's entry, by key, each once and in order.
fn member_keys(reads: &Groups<'_>, dn: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let read = reads.read_group_entry(dn);
    let members = read.as_ref().and_then(|g| g["members"].as_array());
    members
        .into_iter()
        .flatten()
        .map(|one| normalize_dn(one["dn"].as_str()))
        .filter(|key| !key.is_empty() && seen.insert(key.clone()))
        .collect()
}

impl Designator {
    // `remotePepGroupKey()`.
    fn wanted(&self) -> String {
        let named = self.settings.value_of("roles.remotePepGroup");
        named.as_str().trim().to_lowercase()
    }

    // `remotePepOwner(selfDn)`: `resolveServiceAccountOwner()` of the Admin
    // Write group's name, else of the bootstrap administrator's.
    fn owner(
        &self,
        tree: &Directory,
        r: usize,
        own_dn: &str,
    ) -> Option<String> {
        let group = self.settings.value_of("admin.writeGroup");
        let bootstrap = known_name(&self.settings, &self.mode, &self.secrets);
        let groups = tree.groups_dn(r);
        let named = [group.as_str().trim(), bootstrap.trim()];
        for text in named.into_iter().filter(|text| !text.is_empty()) {
            let reads = Groups { tree, r };
            let Some(e) = tree
                .locate(r, text)
                .or_else(|| tree.get(r, &reads.group_dn_for(text)))
            else {
                continue;
            };
            let grouped = is_under(Some(&e.dn), Some(&groups))
                && normalize_dn(Some(&e.dn)) != normalize_dn(Some(&groups));
            if (grouped || tree.is_person_dn(r, &e.dn))
                && normalize_dn(Some(&e.dn)) != normalize_dn(Some(own_dn))
            {
                return Some(e.dn.clone());
            }
        }
        None
    }

    // `designateRemotePep(key, why)`, its write alone.
    fn designate(
        &self,
        tree: &mut Directory,
        r: usize,
        key: &str,
        why: &str,
    ) -> Option<Designated> {
        let held = tree
            .get(r, key)
            .filter(|e| tree.is_person_dn(r, &e.dn))
            .filter(|e| !is_service_account(e))?
            .clone();
        let username = Directory::person_name_of(&held);
        let Some(owner) = self.owner(tree, r, &held.dn) else {
            tracing::warn!(
                "{}service_accounts: {username} holds REMOTE_PEPS and is not \
                 yet a service account: this realm has no Admin Write group \
                 and no bootstrap administrator to own it. It is tried again \
                 at the next start and the next change to the group.",
                tag(codes::STS_SVCACCT_0051)
            );
            return None;
        };
        let class = DirectoryModel::get().object_class("serviceAccount");
        let mut attributes: Vec<(String, Vec<String>)> = held
            .attributes
            .iter()
            .filter(|(name, _)| *name != FLAG && *name != OWNER)
            .map(|(name, values)| (name.clone(), values.clone()))
            .collect();
        for (name, values) in &mut attributes {
            if name == "objectclass"
                && !values.iter().any(|v| v.eq_ignore_ascii_case(&class))
            {
                values.push(class.clone());
            }
        }
        attributes.push((FLAG.to_string(), vec!["TRUE".to_string()]));
        attributes.push((OWNER.to_string(), vec![owner.clone()]));
        let put = tree.put_entry(
            r,
            &held.dn,
            &attributes,
            held.origin.as_deref(),
            None,
        );
        if let Err(refused) = put {
            tracing::warn!(
                "{}service_accounts: {username} holds REMOTE_PEPS and could \
                 not be made a service account: {}.",
                tag(codes::STS_SVCACCT_0052),
                refused.message
            );
            return None;
        }
        if let Some(created) = &held.created_at {
            tree.restamp_created(r, &held.dn, created);
        }
        Some(Designated {
            username,
            owner,
            why: why.to_string(),
        })
    }

    // Whether the entry at `dn` is the group that grants REMOTE_PEPS.
    fn grants(&self, entry: Option<&Entry>) -> bool {
        let wanted = self.wanted();
        !wanted.is_empty()
            && entry.is_some_and(|e| {
                e.values("cn")
                    .iter()
                    .any(|cn| cn.trim().to_lowercase() == wanted)
            })
    }

    /// The members the group at `dn` has now, where it grants REMOTE_PEPS:
    /// asked before a write of it, for [`Designator::joined`].
    #[tracing::instrument(level = "debug", skip(self, tree))]
    pub fn before(
        &self,
        tree: &Directory,
        r: usize,
        dn: &str,
    ) -> HashSet<String> {
        if !self.grants(tree.get(r, dn)) {
            return HashSet::new();
        }
        member_keys(&Groups { tree, r }, dn).into_iter().collect()
    }

    /// `designateJoinedRemotePeps()`: each person the write of the group at
    /// `dn` let in is made a service account, in the caller's hold of the
    /// tree. A failure never undoes the membership.
    #[tracing::instrument(level = "debug", skip(self, tree, before))]
    pub fn joined(
        &self,
        tree: &mut Directory,
        r: usize,
        dn: &str,
        before: &HashSet<String>,
    ) -> Vec<Designated> {
        if !self.grants(tree.get(r, dn)) {
            return Vec::new();
        }
        let now = member_keys(&Groups { tree, r }, dn);
        now.iter()
            .filter(|key| !before.contains(*key))
            .filter_map(|key| {
                self.designate(tree, r, key, &format!("joined {dn}"))
            })
            .collect()
    }

    /// `designateRemotePeps(why)`: everybody in the realm's group, once its
    /// bootstrap administrator is there to own them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn everybody(&self, realm_id: &str, why: &str) {
        let wanted = self.wanted();
        if wanted.is_empty() {
            return;
        }
        let made = {
            let mut tree = self.dir.tree();
            let Some(r) = LiveDir::realm_index(&tree, realm_id) else {
                return;
            };
            let reads = Groups { tree: &tree, r };
            let keys = member_keys(&reads, &reads.group_dn_for(&wanted));
            keys.iter()
                .filter_map(|key| self.designate(&mut tree, r, key, why))
                .collect::<Vec<_>>()
        };
        if !made.is_empty() {
            self.dir.write_back();
            self.told(made);
        }
    }

    /// Records each designation, and ends what a browser may no longer
    /// hold. Called with the directory's lock let go, in the realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn told(&self, made: Vec<Designated>) {
        for one in made {
            let Designated {
                username,
                owner,
                why,
            } = one;
            tracing::info!(
                "service_accounts: {username} holds REMOTE_PEPS, so it is \
                 now a service account, owned by {owner} ({why})."
            );
            self.audit.audit(&json!({
                "action": "admin.service-account.set", "actor": "system",
                "channel": "internal", "protocol": "Directory",
                "target": username, "outcome": "success",
                "summary": format!("make {username} a service account: it \
                    holds REMOTE_PEPS, so it is a remote PEP's identity"),
                "detail": { "owners": [owner], "reason": why,
                            "remotePep": true },
            }));
            self.end_browser(&username);
        }
    }

    // The next browser sign-in would be refused, and a session already open
    // is the same browser.
    fn end_browser(&self, username: &str) {
        if !self
            .credentials
            .service_account_refuses_door(username, "browser")
        {
            return;
        }
        let options = sts_logout::TerminateOptions {
            actor: "system".to_string(),
            by: "becoming a service account as a remote PEP's identity"
                .to_string(),
            channel: "internal".to_string(),
            initiating_entity: "policy".to_string(),
            ..Default::default()
        };
        if let Err(why) = self.logout.terminate(username, &[], &options) {
            tracing::warn!(
                "{}service_accounts: what {username} holds in the \"{}\" \
                 realm could not all be ended: {why}",
                tag(codes::STS_SVCACCT_0052),
                realm::current_id()
            );
        }
    }
}
