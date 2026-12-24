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
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use serde_json::Value as Json;
use sts_core::settings::Settings;
use sts_mgmt_api::identity_verifications::LevelChange;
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
    /// `deviceEvent(notice)`: a CAEP event about a registered device.
    Device(Json),
    /// `sessionsRevoked(notice)`: every session of an account on a device.
    SessionsRevoked(Json),
    /// `certificateChanged(change)`.
    Certificate(Json),
    /// `riskAutoEmit(notice)`: a person's risk level moved.
    Risk(Json),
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
    /// `kerberosTicketsInvalidated()`: the key every ticket-granting ticket
    /// of the ambient realm was sealed under is gone.
    TicketsInvalidated {
        kerberos_realm: String,
        kvno: i64,
        reason: &'static str,
    },
    /// `pepPoliciesChanged()`: what a remote enforcement point inside an
    /// application pulls moved.
    PoliciesOfPoint {
        application: String,
        pep: String,
        changed: Vec<String>,
        sync_token: String,
    },
    /// `claimsChanged()` of a person's identity verifications: what a token
    /// could carry of them now, null for nothing.
    Verified { username: String, claims: Json },
    /// `assuranceChanged(notice)`: a person's identity assurance level.
    Assurance {
        username: String,
        level: LevelChange,
    },
    /// The claim sets, or a setting that shapes a claim.
    Reshaped(Reshaped),
    /// `serviceSignals.keyChanged()`: a key a relying party pins has moved,
    /// said in the realm it is of.
    ServiceKey {
        /// `federation`, of an OpenID Federation entity.
        kind: &'static str,
        /// `<unit> <from> -> <to>`, each.
        rotated: Vec<String>,
        /// `scheduled`, `requested` or `emergency`.
        reason: &'static str,
    },
    /// `noteAccountChange()`: entries one step of a realm's directory wrote,
    /// and RISC's reason, or ''.
    Entries {
        realm: String,
        writes: Vec<EntryWrite>,
        reason: String,
    },
}

/// What a configuration put into tokens otherwise than before
/// (`announceClaimsReshaped(change)`).
#[derive(Clone, Debug)]
pub(crate) struct Reshaped {
    /// The claim sets, as a token's record names its kind.
    pub sets: Vec<String>,
    pub names: Vec<String>,
    pub why: String,
}

/// Whoever tells the receivers. It is called where the change is made,
/// perhaps under a lock of the writer's and inside a unit of work that may
/// yet be put back: it keeps what it is told and works on it later.
pub(crate) trait Hears: Send + Sync {
    fn changed(&self, change: Change);
}

/// The family that tells the receivers, and shows a person what it told.
pub(crate) trait Listener: Hears {
    /// The events a surface of this service took in, every one or those about
    /// one person: `received`, and `why`, the reasons nothing more arrives.
    fn inbox_of(&self, surface: &str, person: Option<&Holder<'_>>) -> Json;
    /// Whether RISC events of the account are shared, and the moves its
    /// holder may make; `None` while RISC is off.
    fn participation(&self, username: &str) -> Option<Json>;
    /// `optOutMoved()`: the holder's own move.
    fn move_participation(&self, username: &str, act: &str);
}

/// The person an event may be about.
pub(crate) struct Holder<'a> {
    pub username: &'a str,
    pub sub: &'a str,
    pub mail: &'a str,
}

/// What a follower keeps: the start asks for the ones it cannot do without.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Keeps {
    /// When a verification's evidence is to be deleted.
    EvidenceRetention,
    /// The passkeys counted for the report.
    PasskeyTally,
}

/// Who keeps rows of its own in step with the directory's entries. It is
/// told inside the writer's unit, so what it writes stands or falls with
/// the entry.
pub(crate) trait Follower: Send + Sync {
    fn wrote(&self, realm: &str, writes: &[EntryWrite]);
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
    mail: OnceLock<Arc<dyn Hears>>,
    /// Those that keep rows of their own.
    followers: RwLock<Vec<(Keeps, Arc<dyn Follower>)>>,
    /// Who ends the tokens that carry a scope withdrawn.
    withdrawn: OnceLock<Withdrawals>,
}

/// The one place every register and the directory say it.
#[derive(Clone, Default)]
pub struct Signals(Arc<Heard>);

/// Who ends the tokens that carry a scope an application no longer has. It
/// is told inside the writer's unit, as a [`Follower`] is.
pub(crate) type Withdrawals = Box<dyn Fn(&Change) + Send + Sync>;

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
    pub(crate) fn mailed_by(&self, listener: Arc<dyn Hears>) {
        if self.0.mail.set(listener).is_err() {
            tracing::warn!("the account signals have their channel already");
        }
    }

    /// Adds a follower of the entries, at start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn followed_by(
        &self,
        keeps: Keeps,
        follower: Arc<dyn Follower>,
    ) {
        let followers = &self.0.followers;
        let mut all = followers.write().unwrap_or_else(PoisonError::into_inner);
        all.push((keeps, follower));
    }

    /// Installs who is told of a scope withdrawn, at start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn withdrawn_by(&self, told: Withdrawals) {
        if self.0.withdrawn.set(told).is_err() {
            tracing::warn!("the withdrawn scopes have their listener already");
        }
    }

    /// Whether the follower that keeps this is there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn followed(&self, keeps: Keeps) -> bool {
        let held = &self.0.followers;
        let all = held.read().unwrap_or_else(PoisonError::into_inner);
        all.iter().any(|(one, _)| *one == keeps)
    }

    /// Says which setting shaped a claim otherwise
    /// (`announceClaimShape()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn hear_settings(&self, settings: &Settings) {
        let me = self.clone();
        let tell = move |key: &str, names: Vec<String>| {
            let sets = ["access_token", "id_token", "saml2", "saml11"];
            me.say(Change::Reshaped(Reshaped {
                sets: sets.map(String::from).to_vec(),
                names,
                why: format!("The setting {key} changed"),
            }));
        };
        if !settings.set_claims_shaped(Arc::new(tell)) {
            tracing::warn!("the settings have their claims' listener already");
        }
    }

    // A hot path (every write of the directory), so it carries no span.
    pub(crate) fn say(&self, change: Change) {
        if let (Change::ScopeRemoved { .. }, Some(told)) =
            (&change, self.0.withdrawn.get())
        {
            told(&change);
        }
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

    /// The events the receiver of `surface` took in, for all or for one;
    /// nothing, and nothing said of why, where no family hears.
    #[tracing::instrument(level = "debug", skip(self, person))]
    pub(crate) fn inbox_about(
        &self,
        surface: &str,
        person: Option<&Holder<'_>>,
    ) -> Json {
        let listener = self.0.receivers.get();
        listener.map_or(Json::Null, |l| l.inbox_of(surface, person))
    }

    /// The person's participation in RISC.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn participation(&self, username: &str) -> Option<Json> {
        self.0.receivers.get()?.participation(username)
    }

    /// The person's own move of it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn move_participation(&self, username: &str, act: &str) {
        if let Some(listener) = self.0.receivers.get() {
            listener.move_participation(username, act);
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
        // Not while the list is held: a follower writes stores.
        let followers = {
            let held = &self.0.followers;
            let all = held.read().unwrap_or_else(PoisonError::into_inner);
            all.clone()
        };
        for (_, follower) in followers {
            follower.wrote(realm, &writes);
        }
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
