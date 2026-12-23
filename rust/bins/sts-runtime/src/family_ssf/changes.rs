// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE REGISTERS AND THE DIRECTORY SAY CHANGED, HEARD (the account
//! signals, `account_events.rs`), and each made the event it is
//! (`observe.rs`).
//!
//! **ONCE KEPT, AND NOT BEFORE.** A change is taken up when the operation
//! that made it has committed; one that is put back is told to nobody.
//! Only the process that made a change says it, so an event is sent once
//! however many nodes run.
//!
//! **IN ORDER, ABOUT ONE ACCOUNT.** An account disabled and enabled again
//! by two requests is two events, and a receiver acts on the last. So the
//! changes of one account wait in a line, and one task at a time works on
//! it; those of different accounts are worked on side by side.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use indexmap::IndexSet;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, Realm};
use sts_core::unit;
use sts_credentials::js::string_or;
use sts_directory::{Directory as Tree, EntryExt as _};
use sts_oauth::grant_signals::EndedGrant;
use sts_pki::fields::certificate_identifiers;
use sts_pki::x509::keys::pem_to_der;
use sts_ssf::account_signals::{
    certificate_changed, credential_change_required, credential_compromised,
    recovery_activated, CertificateNames, Raised,
};
use sts_ssf::register::StoreError;
use sts_ssf::risc::{AccountNotice, ActContext, Write};
use sts_store::live_directory::EntryWrite;
use sts_store::StoredEntry;
use tokio::runtime::Handle;

use super::here::Here;
use super::observe::{Emitted, PoliciesMoved, Withdrawn, Written};
use super::stores::object;
use super::{Json, Ssf};
use crate::account_events::{Change, Listener};

const OF_ITSELF: &str = "an event of an account is the receivers' and not the \
                         operation's that changed it";

/// One event to be worked out.
enum Due {
    Credential(Json),
    Compromised(Json),
    ChangeRequired(Json),
    Recovery(Json),
    Certificate(Json),
    Grant(Box<EndedGrant>),
    ApplicationRemoved { identifier: String, dn: String },
    Withdrawn(Withdrawn),
    Policies(PoliciesMoved),
    Entry(Written),
}

impl Due {
    // Whose line it waits in. A person and an application of one name are
    // two.
    fn about(&self) -> String {
        let of = |change: &Json| {
            let named = |name: &str| string_or(change.get(name), "");
            match named("username") {
                name if name.is_empty() => {
                    format!("a {}{}", named("application"), named("workload"))
                }
                name => format!("p {name}"),
            }
        };
        match self {
            Due::Credential(change)
            | Due::Compromised(change)
            | Due::ChangeRequired(change)
            | Due::Recovery(change)
            | Due::Certificate(change) => of(change),
            Due::ApplicationRemoved { identifier, .. } => {
                format!("a {identifier}")
            }
            Due::Grant(ended) if ended.username.is_empty() => {
                format!("a {}", ended.application)
            }
            Due::Grant(ended) => format!("p {}", ended.username),
            Due::Withdrawn(of) => format!("a {}", of.identifier),
            Due::Policies(of) => format!("a {}", of.application),
            Due::Entry(written) => format!("p {}", written.username),
        }
    }
}

/// The lines, by realm and account. One that is here has a task on it.
#[derive(Default)]
pub(super) struct Lines(
    Mutex<HashMap<String, VecDeque<Due>>>,
    // The grants told of, by realm: the last ones, and a grant told of twice
    // is a duplicate a receiver takes (CAEP section 3.1).
    Mutex<IndexSet<(String, String)>>,
);

/// How many grants a process remembers having told of.
const GRANTS_TOLD: usize = 5000;

impl Lines {
    // Whether this grant of the ambient realm was not told of here before.
    fn first_of(&self, grant: &str) -> bool {
        let mut told = self.1.lock().unwrap_or_else(PoisonError::into_inner);
        let first = told.insert((realm::current_id(), grant.to_string()));
        while told.len() > GRANTS_TOLD {
            told.shift_remove_index(0);
        }
        first
    }
}

impl Lines {
    // Whether the line was empty, and so wants a task.
    fn join(&self, line: &str, due: Due) -> bool {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match all.get_mut(line) {
            Some(waiting) => {
                waiting.push_back(due);
                false
            }
            None => {
                all.insert(line.to_string(), VecDeque::from([due]));
                true
            }
        }
    }

    // The next of a line, which is gone once nothing waits in it.
    fn next(&self, line: &str) -> Option<Due> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let next = all.get_mut(line).and_then(VecDeque::pop_front);
        if next.is_none() {
            all.remove(line);
        }
        next
    }
}

impl Here {
    // Takes a change to its line once the operation is kept, in the realm it
    // was made in.
    fn told(self, due: Due) {
        unit::after_commit(move || {
            let runtime = match Handle::try_current() {
                Ok(runtime) => runtime,
                Err(e) => return failed(&StoreError(e.to_string())),
            };
            let line = format!("{} {}", realm::current_id(), due.about());
            if !self.lines.join(&line, due) {
                return;
            }
            self.after(&runtime, OF_ITSELF, |here| async move {
                while let Some(due) = here.lines.next(&line) {
                    let me = here.clone();
                    let sent =
                        here.apart(move |rt| me.change_event(rt, due)).await;
                    if let Some(Err(e)) = sent {
                        failed(&e);
                    }
                }
            });
        });
    }

    // An act of RISC's, as its own notice says it.
    fn raised(
        &self,
        rt: &Handle,
        raised: &Raised,
    ) -> Result<Emitted, StoreError> {
        let notice = &raised.notice;
        let text = |name: &str| string_or(notice.get(name), "");
        self.account_act(
            rt,
            &AccountNotice {
                act: &text("act"),
                username: &text("username"),
                application: &text("application"),
                values: notice.get("values").cloned().unwrap_or_default(),
                context: ActContext {
                    initiating_entity: &text("initiatingEntity"),
                    reason_admin: &text("reasonAdmin"),
                    ..ActContext::default()
                },
                ..AccountNotice::default()
            },
        )
    }

    fn change_event(
        &self,
        rt: &Handle,
        due: Due,
    ) -> Result<Emitted, StoreError> {
        // The copy may be older than the change.
        self.shared.door.refresh();
        match due {
            Due::Credential(change) => {
                self.credential_event(rt, &object(change))
            }
            Due::Compromised(notice) => {
                self.raised(rt, &credential_compromised(&object(notice)))
            }
            Due::ChangeRequired(notice) => {
                self.raised(rt, &credential_change_required(&object(notice)))
            }
            Due::Recovery(notice) => {
                self.raised(rt, &recovery_activated(&object(notice)))
            }
            Due::Certificate(change) => {
                let change = object(change);
                let names = names_in(&string_or(change.get("pem"), ""));
                let raised = certificate_changed(&change, &names);
                self.credential_event(rt, &raised.notice)
            }
            // One act revokes a grant as several tokens: it is told once.
            Due::Grant(ended) => {
                if !self.lines.first_of(&ended.grant_id) {
                    return Ok(Emitted::default());
                }
                self.oauth_grant_event(rt, &ended)
            }
            // `accountSignals.applicationPurged()`.
            Due::ApplicationRemoved { identifier, dn } => self.account_act(
                rt,
                &AccountNotice {
                    act: "purged",
                    application: &identifier,
                    dn: &dn,
                    ..AccountNotice::default()
                },
            ),
            Due::Withdrawn(of) => self.scope_withdrawn(rt, &of),
            Due::Policies(of) => self.policies_moved(rt, &of),
            Due::Entry(written) => self.entry_written(rt, &written),
        }
    }
}

// `certificateIdentifiers(pem)`: '' all three for what is no certificate.
fn names_in(pem: &str) -> CertificateNames {
    if pem.is_empty() {
        return CertificateNames::default();
    }
    let read = pem_to_der(pem)
        .map_err(|e| e.to_string())
        .and_then(|der| certificate_identifiers(&der));
    match read {
        Ok((issuer, serial, subject)) => CertificateNames {
            issuer,
            serial,
            subject,
        },
        Err(e) => {
            tracing::debug!("ssf: a certificate is not named: {e}");
            CertificateNames::default()
        }
    }
}

fn failed(why: &StoreError) {
    tracing::error!(
        "{}ssf: an event of an account was not sent: {why}",
        tag(codes::STS_SSF_0063)
    );
}

/// The listener. It holds the family weakly: the family holds the
/// registers that speak to it.
struct Hearing(Weak<Ssf>);

// Whether a write changed what makes a person a service account and nothing
// else: `writeServiceAccount()`'s, which is no act upon the account.
fn only_designated(was: &StoredEntry, is: &StoredEntry) -> bool {
    let own = |name: &str| name.starts_with("stsserviceaccount");
    // Its class goes with it, and the time of the write.
    let with_it =
        |name: &str| name == "objectclass" || name == "modifytimestamp";
    let part = |entry: &StoredEntry, wanted: &dyn Fn(&str) -> bool| {
        entry
            .attributes
            .iter()
            .map(|(name, values)| (name.to_lowercase(), values.clone()))
            .filter(|(name, _)| wanted(name))
            .collect::<BTreeMap<_, _>>()
    };
    let rest = |name: &str| !own(name) && !with_it(name);
    part(was, &own) != part(is, &own) && part(was, &rest) == part(is, &rest)
}

impl Hearing {
    // The people among the entries one step wrote. An entry gone and the
    // same one under another name is one account renamed, and nobody's was
    // deleted.
    fn people(
        ssf: &Ssf,
        realm: &Realm,
        writes: Vec<EntryWrite>,
        reason: &str,
    ) -> Vec<Written> {
        let base = ssf.shared.deps.registry.base_dn_of(realm);
        let users = format!(",ou=users,{}", base.to_lowercase());
        let mut writes: Vec<EntryWrite> = writes
            .into_iter()
            .filter(|one| one.key.ends_with(&users))
            .collect();
        let uuid = |one: &EntryWrite| {
            let entry = one.after.as_ref().or(one.before.as_ref());
            entry.map(|e| e.entry_uuid()).unwrap_or_default()
        };
        let mut out = Vec::new();
        while !writes.is_empty() {
            let mut one = writes.remove(0);
            if one.before.is_none() != one.after.is_none() {
                let id = uuid(&one);
                let other = writes.iter().position(|other| {
                    !id.is_empty()
                        && uuid(other) == id
                        && other.before.is_none() == one.after.is_none()
                        && other.after.is_none() == one.before.is_none()
                });
                if let Some(at) = other {
                    let other = writes.remove(at);
                    one.before = one.before.or(other.before);
                    one.after = one.after.or(other.after);
                }
            }
            let write = match (&one.before, &one.after) {
                (None, Some(_)) => Write::Created,
                // `writeServiceAccount()` tells no observer.
                (Some(was), Some(is)) if only_designated(was, is) => continue,
                (Some(_), Some(_)) => Write::Updated,
                (Some(_), None) => Write::Deleted,
                (None, None) => continue,
            };
            let Some(entry) = one.after.as_ref().or(one.before.as_ref()) else {
                continue;
            };
            out.push(Written {
                write,
                username: Tree::person_name_of(entry),
                dn: entry.dn.clone(),
                reason: reason.to_string(),
                before: one.before,
                after: one.after,
            });
        }
        out
    }
}

impl Listener for Hearing {
    // A hot path (every write of the directory), so it carries no span.
    fn changed(&self, change: Change) {
        let Some(ssf) = self.0.upgrade() else {
            return;
        };
        let here = ssf.here("http");
        let on = here.on("ssf.enabled");
        let due = match change {
            Change::Entries {
                realm: id,
                writes,
                reason,
            } => {
                let Some(realm) = ssf.shared.deps.registry.get(&id) else {
                    return;
                };
                let people = Self::people(&ssf, &realm, writes, &reason);
                return realm::run_sync(realm, || {
                    for one in people {
                        // With Shared Signals off, only a name that has a
                        // row may have been taken again.
                        if here.on("ssf.enabled")
                            || here.stores.has_account(&one.username)
                        {
                            here.clone().told(Due::Entry(one));
                        }
                    }
                });
            }
            _ if !on => return,
            Change::Credential(change) => Due::Credential(change),
            Change::Compromised(notice) => Due::Compromised(notice),
            Change::ChangeRequired(notice) => Due::ChangeRequired(notice),
            Change::Recovery(notice) => Due::Recovery(notice),
            Change::Certificate(change) => Due::Certificate(change),
            Change::Grant(ended) => Due::Grant(ended),
            Change::ApplicationRemoved {
                identifier,
                dn,
                via,
            } => {
                tracing::debug!("ssf: {identifier} was removed by {via}");
                Due::ApplicationRemoved { identifier, dn }
            }
            Change::ScopeRemoved {
                identifier,
                attribute,
                scope,
                audience,
            } => Due::Withdrawn(Withdrawn {
                identifier,
                attribute,
                scope,
                audience,
            }),
            Change::PoliciesOfPoint {
                application,
                pep,
                changed,
                sync_token,
            } => Due::Policies(PoliciesMoved {
                application,
                pep,
                changed,
                sync_token,
            }),
        };
        here.told(due);
    }
}

/// Installs it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn listen(ssf: &Arc<Ssf>) {
    let signals = &ssf.shared.deps.signals;
    signals.heard_by(Arc::new(Hearing(Arc::downgrade(ssf))));
}
