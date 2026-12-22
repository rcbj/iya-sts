// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What is queued: everything, when a client is reconciled, and what a
//! change to the directory touches (`reconcile()` and `observe()`).

use std::collections::{HashMap, HashSet};

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_directory::Entry;

use super::rules::problems;
use super::scope::{group_name, is_uuid, uuid_of};
use super::send::Provisioner;
use super::{Client, Event, Kept, Remote, Settings, What};
use crate::js;

/// What a reconciliation came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    pub ok: bool,
    pub users: usize,
    pub groups: usize,
    pub deprovisioned: usize,
    pub why: String,
}

/// A change to the directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    pub dn: String,
    /// The entry's id, after the change or before it. Empty where the change
    /// carries none.
    pub uuid: String,
    pub deleted: bool,
    pub user_name: String,
    /// The group whose membership it is about.
    pub group: Option<String>,
}

// What was decided of the directory, for the listing to be held against.
#[derive(Default)]
struct Decided {
    // Sent, or not to be touched because nobody knows.
    left_alone: HashSet<(What, String)>,
    administrators: HashMap<String, Entry>,
}

impl Provisioner {
    /// `reconcile()`: queues everything the client is to be sent, and
    /// everything there that it is not. It writes nothing at the service
    /// provider itself: each is decided again when it is delivered.
    #[tracing::instrument(level = "debug", skip_all, fields(id = c.identifier))]
    pub fn reconcile(&self, c: &Client, settings: &Settings) -> Reconciled {
        let mut result = Reconciled {
            ok: true,
            users: 0,
            groups: 0,
            deprovisioned: 0,
            why: String::new(),
        };
        let decided = self.queue_ours(c, &mut result);
        let provider = self.provider(c, settings);
        let found = provider.discovery(true);
        for what in [What::User, What::Group] {
            if what == What::Group
                && c.group_mode == "none"
                && self.store.links(&c.identifier, What::Group).is_empty()
            {
                continue;
            }
            match provider.list(&found, what) {
                Ok(there) => {
                    for (id, external) in there {
                        let uuid = external.to_lowercase();
                        if self.queue_theirs(c, what, &id, &uuid, &decided) {
                            result.deprovisioned += 1;
                        }
                    }
                }
                Err(e) => {
                    let why = [&e.why, &e.answer.why]
                        .into_iter()
                        .find(|why| !why.is_empty());
                    result.ok = false;
                    result.why = format!(
                        "{} listing failed: {}",
                        what.as_str(),
                        why.map_or("unknown", String::as_str)
                    );
                }
            }
        }
        self.finish(c, &result);
        result
    }

    // Everybody and every group the definition takes. An administrator is
    // queued too: the delivery is what withdraws one who was sent before.
    fn queue_ours(&self, c: &Client, result: &mut Reconciled) -> Decided {
        let scope = self.scope();
        let mut decided = Decided::default();
        for person in self.directory.people() {
            let uuid = uuid_of(&person);
            if uuid.is_empty() {
                continue;
            }
            let sent = scope.sends(c, &person);
            if sent == Ok(false) {
                continue;
            }
            let name = self.directory.user_name_of(&person);
            self.enqueue(c, What::User, &uuid, &name);
            match sent {
                Ok(_) => {
                    result.users += 1;
                    decided.left_alone.insert((What::User, uuid));
                }
                Err(Kept::NotKnown) => {
                    decided.left_alone.insert((What::User, uuid));
                }
                Err(_) => {
                    decided.administrators.insert(uuid, person);
                }
            }
        }
        let groups = if c.group_mode == "none" {
            Vec::new()
        } else {
            self.directory.groups()
        };
        for group in groups {
            let uuid = uuid_of(&group.entry);
            if uuid.is_empty() {
                continue;
            }
            let (sent, doubt) = scope.sends_group(c, &group);
            let name = group_name(&group);
            if sent {
                result.groups += 1;
            } else if !(doubt || scope.role_of(&group).is_some())
                || !scope.takes_group(c, &group)
            {
                continue;
            }
            self.enqueue(c, What::Group, &uuid, &name);
            if sent || doubt {
                decided.left_alone.insert((What::Group, uuid));
            }
        }
        for row in self.store.all_kept(&c.identifier) {
            let key = (row.what, row.uuid.clone());
            let sent = decided.left_alone.contains(&key);
            if !sent {
                self.enqueue(c, row.what, &row.uuid, &row.name);
            }
        }
        decided
    }

    // One resource the service provider has. Whether it is one of this
    // realm's that should not be there, and so is queued.
    //
    // A resource that no entry and no link here accounts for is somebody
    // else's, and is left alone.
    fn queue_theirs(
        &self,
        c: &Client,
        what: What,
        id: &str,
        uuid: &str,
        decided: &Decided,
    ) -> bool {
        let known = (what, uuid.to_string());
        if !is_uuid(uuid) || decided.left_alone.contains(&known) {
            return false;
        }
        let link = self.store.link(&c.identifier, what, uuid);
        let is_here = || {
            self.directory.person(uuid).is_some()
                || self.directory.group(uuid).is_some()
        };
        if link.is_none() && !is_here() {
            return false;
        }
        let name = link.as_ref().map_or("", |l| l.name.as_str());
        if what == What::Group {
            match self.scope().role_of_row(uuid, "", link.as_ref()) {
                Some(Kept::NotKnown) => {
                    self.enqueue(c, what, uuid, name);
                    return false;
                }
                Some(_) if link.is_none() => return false,
                _ => {}
            }
        }
        if link.is_none() && !id.is_empty() {
            // An administrator's account there: remembered, so that the
            // delivery has something to withdraw.
            if let Some(person) = decided
                .administrators
                .get(uuid)
                .filter(|_| what == What::User)
            {
                let remote = Remote {
                    remote_id: id.to_string(),
                    dn: person.dn.clone(),
                    name: self.directory.user_name_of(person),
                    ..Remote::default()
                };
                let at = &c.identifier;
                self.store.set_link(at, what, uuid, Some(remote));
            }
        }
        let inactive = link.as_ref().is_some_and(|l| l.inactive);
        if inactive && c.deprovision != "delete" {
            return false;
        }
        self.enqueue(c, what, uuid, name);
        true
    }

    fn finish(&self, c: &Client, result: &Reconciled) {
        let id = &c.identifier;
        if !result.ok {
            tracing::warn!(
                "{}scim client \"{id}\": the reconciliation failed part \
                 way: {}",
                tag(codes::STS_SCIMC_0023),
                result.why
            );
        }
        self.store.reconciled(id, self.host.now_ms(), result);
        let problem = if result.ok {
            String::new()
        } else {
            format!("; {}", result.why)
        };
        self.audit.happened(&Event {
            action: "scim-client.reconcile",
            outcome: if result.ok { "success" } else { "failure" },
            code: (!result.ok).then_some(codes::STS_SCIMC_0023),
            target: id.clone(),
            summary: format!(
                "SCIM client {id} reconciled: {} user(s) and {} group(s) in \
                 scope, {} to deprovision{problem}",
                result.users, result.groups, result.deprovisioned
            ),
        });
    }

    /// `reconcileDue()`: the clients whose interval has passed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn due(&self, settings: &Settings) -> Vec<Client> {
        let now = self.host.now_ms();
        let mut all = self.store.clients();
        all.retain(|c| {
            let minutes = js::to_number(&c.reconcile_minutes);
            let since = now - self.store.reconciled_at(&c.identifier);
            c.enabled
                && minutes > 0.0
                && since as f64 >= minutes * 60_000.0
                && problems(c, settings.http_allowed).is_empty()
        });
        all
    }

    /// `observe()`: queues what a change to the directory touches, in the
    /// change's own unit of work.
    #[tracing::instrument(level = "debug", skip_all, fields(dn = change.dn))]
    pub fn observe(&self, change: &Change) {
        let mut clients = self.store.clients();
        clients.retain(|c| c.enabled);
        if clients.is_empty() {
            return;
        }
        let mut uuid = change.uuid.to_lowercase();
        if uuid.is_empty() && !change.deleted {
            uuid = self.directory.id_of_dn(&change.dn).to_lowercase();
        }
        if is_uuid(&uuid) {
            for c in &clients {
                self.enqueue(c, What::User, &uuid, &change.user_name);
            }
        }
        clients.retain(|c| c.group_mode != "none");
        if clients.is_empty() {
            return;
        }
        let mut groups: Vec<String> = change.group.iter().cloned().collect();
        let of = self.directory.groups_of(&change.dn);
        groups.extend(of.into_iter().map(|(dn, _)| dn));
        for c in &clients {
            for dn in &groups {
                self.enqueue_group(c, dn);
            }
        }
    }
}
