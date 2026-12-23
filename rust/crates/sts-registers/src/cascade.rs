// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REGISTERS SAY OF SOMEBODY WHO IS GONE OR RENAMED
//! (`ldap_server.js`'s `forgetOwnerReferences()`, `moveOwnerReferences()`
//! and the registers' half of `noteApplicationRemoved()`): the roles that
//! list them, and the roles and applications they own.
//!
//! **AFTER THE DIRECTORY'S LOCK, NEVER UNDER IT.** The directory finds out
//! while it is being written, and both registers read the same directory.
//! So a door writes through [`Registers::act`], which does the work, lets
//! the directory go and settles what the work owes. `Directory::act` is
//! the only maker of an [`Owed`], and a directory that tells its registers
//! panics, in a debug build, when it is written any other way.
//!
//! **THE TWO ARE ONE CHANGE WHERE THE CALLER MAKES THEM ONE.** Both are
//! writes of the same directory. In a unit of work
//! (`persistence.atomicUnits`) they are stored together or not at all.
//! Without units a process that stops in between can leave a role naming
//! somebody who is gone, as Node can.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde_json::json;
use sts_core::realm::{self, RealmRegistry};
use sts_directory::ports::{Owed, Told};
use sts_directory::shared::SharedDirectory;
use sts_directory::Directory;

use crate::applications::ApplicationRegistry;
use crate::port::{Approvals, Audit};
use crate::roles::{Roles, SelectedRoles};

/// WHO ELSE HOLDS SOMETHING IN A PERSON'S NAME, filled at the start by the
/// families that do: every [`Registers`] of the runtime shares one. A slot
/// nobody filled would hand what a deleted person held to somebody made
/// again under the name, with no sign of it, so [`Forgetters::unfilled`]
/// names each, the start logs them and a test over the assembled runtime
/// holds the list (`forgetPersonHoldings()`).
///
/// With it goes the one question a role register asks outside itself, for
/// the same reason: the dynamic roles a session chose. A register that is
/// not told issues a token without them.
#[derive(Clone, Default)]
pub struct Forgetters(Arc<Slots>);

#[derive(Default)]
struct Slots {
    people: Mutex<BTreeMap<&'static str, ForgetsPerson>>,
    chosen: OnceLock<Arc<dyn SelectedRoles>>,
}

/// Forgets what is held under a name, in the ambient realm. It is asked as
/// [`Approvals::forget_approver`] is, under its two conditions.
pub type ForgetsPerson = Arc<dyn Fn(&str) + Send + Sync>;

const APPROVALS: &str = "GNAP approvals";
/// The enrolments begun and not confirmed.
pub const PENDING: &str = "pending enrolments";
/// The rich authorization details allowed and not used yet.
pub const DETAILS: &str = "authorization details allowed";
/// The row of `/admin/users`.
pub const IDENTITY: &str = "identity register";

/// Every slot there is.
const SLOTS: [&str; 4] = [APPROVALS, PENDING, DETAILS, IDENTITY];

impl SelectedRoles for Forgetters {
    #[tracing::instrument(level = "debug", skip(self))]
    fn selected_for(
        &self,
        username: &str,
        session_id: &str,
        applications: &[String],
    ) -> Vec<String> {
        self.0
            .chosen
            .get()
            .map(|r| r.selected_for(username, session_id, applications))
            .unwrap_or_default()
    }
}

impl Forgetters {
    /// Fills the slot, once: false where it was filled already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn approvals(&self, held: Arc<dyn Approvals>) -> bool {
        self.holding(
            APPROVALS,
            Arc::new(move |name| held.forget_approver(name)),
        )
    }

    /// Fills one of the others, once: false where it was filled already.
    #[tracing::instrument(level = "debug", skip(self, forget))]
    pub fn holding(&self, slot: &'static str, forget: ForgetsPerson) -> bool {
        self.held().insert(slot, forget).is_none()
    }

    fn held(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<&'static str, ForgetsPerson>> {
        self.0.people.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `roles.setSelectionReader()`, for every register of the runtime.
    /// False where it was given already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn chosen(&self, reader: Arc<dyn SelectedRoles>) -> bool {
        self.0.chosen.set(reader).is_ok()
    }

    /// What nobody has filled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unfilled(&self) -> Vec<&'static str> {
        let held = self.held();
        let mut out: Vec<&'static str> = SLOTS
            .into_iter()
            .filter(|slot| !held.contains_key(slot))
            .collect();
        if self.0.chosen.get().is_none() {
            out.push("the roles a session chose");
        }
        out
    }

    fn person_gone(&self, name: &str) {
        // Let go of before any is asked: each takes locks of its own.
        let all: Vec<ForgetsPerson> = self.held().values().cloned().collect();
        for forget in all {
            forget(name);
        }
    }
}

/// The two registers, and where what they did is recorded. Every act is in
/// the ambient realm.
pub struct Registers {
    pub roles: Arc<Roles>,
    pub applications: Arc<ApplicationRegistry>,
    pub audit: Arc<dyn Audit>,
    pub forgetters: Forgetters,
}

impl Registers {
    /// Works on a shared directory, then does to the registers what the
    /// work owes them. The caller holds no lock on it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act<R>(
        &self,
        shared: &SharedDirectory,
        realms: &RealmRegistry,
        work: impl FnOnce(&mut Directory) -> R,
    ) -> R {
        let (out, owed) = Directory::act(shared, work);
        self.settle(owed, realms);
        out
    }

    /// What a write owes, each in its realm, in the order it was told.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn settle(&self, owed: Owed, realms: &RealmRegistry) {
        for told in owed {
            let (Told::Gone { realm: id, .. }
            | Told::Renamed { realm: id, .. }
            | Told::Owner { realm: id, .. }) = &told;
            let Some(one) = realms.get(id) else {
                // The realm went, and its registers with it.
                continue;
            };
            realm::run_sync(one, || match &told {
                Told::Gone {
                    kind: "applications",
                    name,
                    ..
                } => self.application_gone(name, "an LDAP delete"),
                Told::Gone { kind, name, .. } => {
                    self.roles.forget_member(kind, name);
                    if *kind == "users" {
                        self.forgetters.person_gone(name);
                    }
                }
                Told::Renamed { kind, old, new, .. } => {
                    self.roles.rename_member(kind, old, new);
                }
                Told::Owner {
                    old, to, origin, ..
                } => {
                    self.owner_moved(old, to, origin);
                }
            });
        }
    }

    fn row(&self, action: &str, target: &str, xacml: bool, detail: String) {
        let mut row = json!({ "action": action, "actor": "",
            "target": target, "channel": "internal", "detail": detail });
        if xacml {
            row["protocol"] = json!("XACML");
        }
        self.audit.audit(&row);
    }

    /// An owner's DN taken off every role and application (`to` empty), or
    /// moved to the new one. The groups' and the service accounts' are
    /// `Directory::rewrite_owner_references()`'s. Answers how many changed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owner_moved(&self, old: &str, to: &str, origin: &str) -> usize {
        if !to.trim().is_empty() {
            return self.roles.rename_owner(old, to).len()
                + self.applications.rename_owner(old, to).len();
        }
        let why = format!(" (deleted by {origin})");
        let roles = self.roles.forget_owner(old);
        for role in &roles {
            self.row(
                "roles.remove-owner",
                role,
                true,
                format!(
                    "took {old} off the owners of the role \"{role}\"{why}"
                ),
            );
        }
        let applications = self.applications.forget_owner(old);
        for one in &applications {
            self.row(
                "application.remove-owner",
                one,
                false,
                format!("took {old} off the owners of {one}{why}"),
            );
        }
        roles.len() + applications.len()
    }

    /// An application gone: the roles it owned go with it, and no other
    /// role lists it or is conferred by it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn application_gone(&self, identifier: &str, origin: &str) {
        // The owned roles first, so nothing rewrites a role about to go.
        for role in self.roles.forget_application_roles(identifier) {
            self.row(
                "roles.delete",
                &role,
                true,
                format!(
                    "deleted the role \"{role}\": the application \
                     \"{identifier}\" it belonged to was deleted by {origin}"
                ),
            );
        }
        self.roles.forget_member("applications", identifier);
        for role in self.roles.forget_conferrer(identifier) {
            self.row(
                "roles.unconfer",
                identifier,
                true,
                format!(
                    "\"{identifier}\" no longer confers the role \"{role}\": \
                     the application was deleted by {origin}"
                ),
            );
        }
    }
}
