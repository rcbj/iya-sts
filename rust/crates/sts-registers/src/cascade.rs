// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REGISTERS SAY OF SOMEBODY WHO IS GONE OR RENAMED
//! (`ldap_server.js`'s `forgetOwnerReferences()`, `moveOwnerReferences()`
//! and the registers' half of `noteApplicationRemoved()`): the roles that
//! list them, and the roles and applications they own.
//!
//! **AFTER THE DIRECTORY'S LOCK, NEVER UNDER IT.** The directory finds out
//! while it is being written, and both registers read the same directory.
//! So a door that has the directory in its own hands calls [`Registers`]
//! once it has let go, and the directory itself, whose `with_registers()`
//! is asked under the lock, is given [`Deferred`]: it keeps what it was
//! told, and the door runs [`Deferred::apply`] in the same act.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;
use sts_core::realm::{self, RealmRegistry};
use sts_directory::ports::RegisterCascade;

use crate::applications::ApplicationRegistry;
use crate::port::Audit;
use crate::roles::Roles;

/// The two registers, and where what they did is recorded. Every act is in
/// the ambient realm.
pub struct Registers {
    pub roles: Arc<Roles>,
    pub applications: Arc<ApplicationRegistry>,
    pub audit: Arc<dyn Audit>,
}

impl Registers {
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

enum Told {
    Gone {
        kind: String,
        name: String,
    },
    Renamed {
        kind: String,
        old: String,
        new: String,
    },
    Owner {
        old: String,
        to: String,
        origin: String,
    },
}

/// What a directory was told under its lock, for after it.
#[derive(Default)]
pub struct Deferred(Mutex<VecDeque<(String, Told)>>);

impl Deferred {
    fn keep(&self, realm: &str, told: Told) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back((realm.to_string(), told));
    }

    /// Does what was kept, each in its realm, in the order it was told.
    /// Two callers at once share the work; neither does a thing twice.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn apply(&self, registers: &Registers, realms: &RealmRegistry) {
        loop {
            // Let go before the registers write: they are told more.
            let next = self
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front();
            let Some((id, told)) = next else {
                return;
            };
            let Some(one) = realms.get(&id) else {
                // The realm went, and its registers with it.
                continue;
            };
            realm::run_sync(one, || match told {
                Told::Gone { kind, name } => {
                    registers.roles.forget_member(&kind, &name);
                }
                Told::Renamed { kind, old, new } => {
                    registers.roles.rename_member(&kind, &old, &new);
                }
                Told::Owner { old, to, origin } => {
                    registers.owner_moved(&old, &to, &origin);
                }
            });
        }
    }
}

// HOT PATHS, the three below: once per entry of a batch delete, so none
// carries a span.
impl RegisterCascade for Deferred {
    fn forget_member(&self, realm: &str, kind: &str, name: &str) {
        self.keep(
            realm,
            Told::Gone {
                kind: kind.to_string(),
                name: name.to_string(),
            },
        );
    }
    fn rename_member(&self, realm: &str, kind: &str, old: &str, new: &str) {
        self.keep(
            realm,
            Told::Renamed {
                kind: kind.to_string(),
                old: old.to_string(),
                new: new.to_string(),
            },
        );
    }
    fn rewrite_owner(&self, realm: &str, old: &str, to: &str, origin: &str) {
        self.keep(
            realm,
            Told::Owner {
                old: old.to_string(),
                to: to.to_string(),
                origin: origin.to_string(),
            },
        );
    }
}
