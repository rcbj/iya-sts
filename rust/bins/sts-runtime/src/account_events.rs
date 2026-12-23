// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT CHANGED ABOUT AN ACCOUNT, SAID TO WHOEVER TELLS THE RECEIVERS
//! (`ssf/account_signals.ts` and the directory's account observer). The
//! registers and the directory say it through a [`Signals`]; the Shared
//! Signals family fills it, and is the one module that knows what an event
//! is. A runtime without that family says it to nobody, as Node does where
//! `ssf/ssf.ts` is not loaded.
//!
//! It is filled late because the order is so: the registers are made before
//! the families, whose own registers are made of the same parts.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use serde_json::Value as Json;
use sts_oauth::grant_signals::EndedGrant;
use sts_registers::port as rp;
use sts_store::live_directory::{EntryWrite, WriteObserver};

/// One change, as the door that made it says it.
#[derive(Clone, Debug)]
pub(crate) enum Change {
    /// `credentialChanged(change)`.
    Credential(Json),
    /// `credentialCompromised(notice)`.
    Compromised(Json),
    /// `credentialChangeRequired(notice)`.
    ChangeRequired(Json),
    /// `recoveryInformationChanged(notice)`.
    RecoveryInformation(Json),
    /// `recoveryActivated(notice)`.
    Recovery(Json),
    /// `certificateChanged(change)`.
    Certificate(Json),
    /// An OAuth grant that a revocation ended.
    Grant(Box<EndedGrant>),
    /// `noteApplicationRemoved()`: an application's entry is gone.
    ApplicationRemoved {
        identifier: String,
        dn: String,
        via: String,
    },
    /// `announceScopeRemoval()`: a scope tokens may carry is granted no
    /// more. `audience` is '' where the tokens are not told by it.
    ScopeRemoved {
        identifier: String,
        attribute: String,
        scope: String,
        audience: String,
    },
    /// `noteAccountChange()`: entries one step of a realm's directory wrote,
    /// and RISC's reason, or ''.
    Entries {
        realm: String,
        writes: Vec<EntryWrite>,
        reason: String,
    },
}

/// Whoever tells the receivers. It is called where the change is made,
/// perhaps under a lock of the writer's and inside a unit of work that may
/// yet be put back: it keeps what it is told and works on it later.
pub(crate) trait Listener: Send + Sync {
    fn changed(&self, change: Change);
}

// A hot path (asked of every entry written), so it carries no span.
/// The address an entry had, and the one it has now, where they differ. An
/// entry that is gone, or had none, has nobody to tell.
pub(crate) fn former_address(one: &EntryWrite) -> Option<(&str, &str)> {
    fn mail(entry: &sts_store::model::StoredEntry) -> Option<&str> {
        entry.attributes.get("mail")?.first().map(String::as_str)
    }
    let (before, after) = (one.before.as_ref()?, one.after.as_ref()?);
    let was = mail(before).filter(|was| !was.is_empty())?;
    let now = mail(after).unwrap_or("");
    (was.to_lowercase() != now.to_lowercase()).then_some((was, now))
}

/// Who hears it.
#[derive(Default)]
struct Heard {
    /// Shared Signals.
    receivers: OnceLock<Arc<dyn Listener>>,
    /// The mail channel, which tells the person: of the entries written,
    /// only those whose address moved.
    mail: OnceLock<Arc<dyn Listener>>,
}

/// The one place every register and the directory say it.
#[derive(Clone, Default)]
pub struct Signals(Arc<Heard>);

impl Signals {
    /// Installs the listener, at start; the first one stays.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn heard_by(&self, listener: Arc<dyn Listener>) {
        if self.0.receivers.set(listener).is_err() {
            tracing::warn!("the account signals have their listener already");
        }
    }

    /// Installs the mail channel, at start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn mailed_by(&self, listener: Arc<dyn Listener>) {
        if self.0.mail.set(listener).is_err() {
            tracing::warn!("the account signals have their channel already");
        }
    }

    // A hot path (every write of the directory), so it carries no span.
    pub(crate) fn say(&self, change: Change) {
        if let Some(mail) = self.0.mail.get() {
            match &change {
                Change::Entries {
                    realm,
                    writes,
                    reason,
                } => {
                    let moved: Vec<EntryWrite> = writes
                        .iter()
                        .filter(|one| former_address(one).is_some())
                        .cloned()
                        .collect();
                    if !moved.is_empty() {
                        mail.changed(Change::Entries {
                            realm: realm.clone(),
                            writes: moved,
                            reason: reason.clone(),
                        });
                    }
                }
                other => mail.changed(other.clone()),
            }
        }
        if let Some(listener) = self.0.receivers.get() {
            listener.changed(change);
        }
    }
}

thread_local! {
    static REASON: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Gives the reason back that stood before, however the work ends.
struct Before(String);

impl Drop for Before {
    fn drop(&mut self) {
        REASON.set(std::mem::take(&mut self.0));
    }
}

/// Runs a write of the directory with RISC's reason for it
/// (`options.riscReason`): the write goes through the credential module,
/// whose port has no room for one. The work is synchronous, so the thread's
/// is this operation's.
#[tracing::instrument(level = "debug", skip(work))]
pub(crate) fn because<R>(reason: &str, work: impl FnOnce() -> R) -> R {
    let _before = Before(REASON.replace(reason.to_string()));
    work()
}

impl WriteObserver for Signals {
    fn wrote(&self, realm: &str, writes: Vec<EntryWrite>) {
        self.say(Change::Entries {
            realm: realm.to_string(),
            writes,
            reason: REASON.with_borrow(String::clone),
        });
    }
}

/// What a sign-in and the credentials themselves change: the doors that do
/// not go through a register.
impl sts_credentials::ports::AccountSignals for Signals {
    fn credential_change_required(&self, facts: &Json) {
        self.say(Change::ChangeRequired(facts.clone()));
    }
    fn recovery_information_changed(&self, facts: &Json) {
        self.say(Change::RecoveryInformation(facts.clone()));
    }
    fn recovery_activated(&self, facts: &Json) {
        self.say(Change::Recovery(facts.clone()));
    }
    fn credential_changed(&self, facts: &Json) {
        self.say(Change::Credential(facts.clone()));
    }
    fn certificate_changed(&self, facts: &Json) {
        self.say(Change::Certificate(facts.clone()));
    }
    // Whether it was handed over, which is what Node answers with the
    // events switched off too.
    fn credential_compromised(&self, facts: &Json) -> bool {
        self.say(Change::Compromised(facts.clone()));
        self.0.receivers.get().is_some()
    }
    // A hot path (an accessor), so it carries no span.
    fn heard(&self) -> bool {
        self.0.receivers.get().is_some()
    }
}

impl rp::AccountSignals for Signals {
    fn credential_changed(&self, change: &Json) {
        self.say(Change::Credential(change.clone()));
    }
    fn credential_change_required(&self, notice: &Json) {
        self.say(Change::ChangeRequired(notice.clone()));
    }
    fn recovery_information_changed(&self, notice: &Json) {
        self.say(Change::RecoveryInformation(notice.clone()));
    }
    fn recovery_activated(&self, notice: &Json) {
        self.say(Change::Recovery(notice.clone()));
    }
    fn credential_compromised(&self, notice: &Json) {
        self.say(Change::Compromised(notice.clone()));
    }
}
