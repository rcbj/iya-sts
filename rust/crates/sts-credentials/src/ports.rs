// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the credential doors reach outside themselves for, as traits.
//!
//! WHAT REPLACED WHAT. `common/credentials.ts` is handed the directory
//! through `setDirectory()` (an inverted hook filled by
//! `ldap/ldap_server.js`, rule 3e) and reaches `config`, `mode`,
//! `keystore`, the authentication, WebAuthn and password policies and the
//! service-account register through its `CredentialsDeps`. Here each is a
//! trait object handed to the constructor (rust/DESIGN.md section 4.2), and
//! a hook that THROWS in Node is an `Err(message)`: the doors catch it at
//! the same place, with the same code.
//!
//! The production implementations are the directory (`sts-directory`'s
//! credential attributes), `sts-core`'s settings, mode and keystore, and
//! `sts-policy`'s password, authentication and passkey kinds; this crate's
//! tests answer every one of them from a tape Node recorded, so a question
//! Node never asked fails the case.

use serde_json::Value as Json;

/// The process and the request: settings, the mode, the clock, the ambient
/// realm and the random source.
pub trait Environment: Send + Sync {
    /// `config.value(key)`, as the JSON Node's reader answers.
    fn setting(&self, key: &str) -> Json;
    /// A `common/mode.js` predicate, by its name there.
    fn predicate(&self, name: &str) -> bool;
    /// `Date.now()`.
    fn now_ms(&self) -> f64;
    /// `realms.currentId()`.
    fn realm_id(&self) -> String;
    /// `crypto.randomBytes(n)`.
    fn random_bytes(&self, n: usize) -> Vec<u8>;
    /// `crypto.randomInt(min, max)`: `min <= x < max`.
    fn random_int(&self, min: u64, max: u64) -> u64;
    /// `crypto.hashSecret(plaintext)`: scrypt at the settings' cost.
    fn hash_secret(&self, plaintext: &str) -> String;
}

/// A directory hook's answer: `Err` is the message it threw.
pub type Hook<T> = Result<T, String>;

/// The credential attributes of a person's entry: the hooks
/// `ldap/ldap_server.js` hands `setDirectory()` (and `addDirectoryHooks()`).
pub trait CredentialDirectory: Send + Sync {
    /// `entryUuidsOf(name)`: the entry's `entryUUID` first, then the ids it
    /// answered to before; empty where there is no entry to name.
    fn entry_uuids(&self, _name: &str) -> Vec<String> {
        Vec::new()
    }
    /// `readPassword(name)`: the stored `userPassword`, or none.
    fn read_password(&self, name: &str) -> Hook<Option<String>>;
    /// `writePassword(name, hash, { history })`: the new `pwdHistory`
    /// written with it where a password is SET (none at a hash upgrade).
    fn write_password(
        &self,
        name: &str,
        hash: &str,
        history: Option<&[String]>,
    ) -> Hook<bool>;
    /// The stored hash replaced where it is still `seen`: a hash upgrade,
    /// which must never put an old password back over one set meanwhile.
    /// `None` where it is another one now, and nothing is written. A
    /// directory several requests write at once compares and writes in one
    /// step; this default is for one that they do not.
    fn replace_password(
        &self,
        name: &str,
        seen: &str,
        hash: &str,
    ) -> Hook<Option<bool>> {
        if self.read_password(name)?.as_deref().unwrap_or("") != seen {
            return Ok(None);
        }
        self.write_password(name, hash, None).map(Some)
    }
    /// `readPasswordReset(name)`: `pwdReset`.
    fn read_password_reset(&self, name: &str) -> Hook<bool>;
    /// `writePasswordReset(name, required)`: `pwdReset` set, or removed.
    fn write_password_reset(&self, name: &str, required: bool) -> Hook<bool>;
    /// `readPasswordHistory(name)`: the previous hashes, newest first.
    fn read_password_history(&self, name: &str) -> Hook<Vec<String>>;
    /// `clearPassword(name, { history })`, only while the stored password
    /// is still `seen`: `None` where another was written since.
    fn clear_password(
        &self,
        _name: &str,
        _seen: &str,
        _history: &[String],
    ) -> Hook<Option<bool>> {
        Err("a password is not removed here".into())
    }
    /// `writePasswordResetLink(name, hash, expires, source)`: the three
    /// written together, or cleared together.
    fn write_password_reset_link(
        &self,
        _name: &str,
        _link: Option<crate::credentials::ResetLink>,
    ) -> Hook<bool> {
        Err("no password reset link is kept here".into())
    }
    /// `readPasswordResetLink(name)`: the link outstanding.
    fn read_password_reset_link(
        &self,
        name: &str,
    ) -> Hook<Option<crate::credentials::ResetLink>>;
    /// The link whose hash was `seen` cleared; false where the entry holds
    /// another by now, or none.
    fn take_password_reset_link(&self, name: &str, seen: &str) -> Hook<bool>;
    /// When the reset link the person holds runs out, in milliseconds;
    /// `None` where they hold none.
    fn read_password_reset_expiry(&self, _name: &str) -> Hook<Option<i64>> {
        Ok(None)
    }
    /// `readActivation(name)`: the activation link outstanding.
    fn read_activation(
        &self,
        _name: &str,
    ) -> Hook<Option<crate::credentials::ActivationLink>> {
        Ok(None)
    }
    /// `writeActivation(name, hash, expires)`: the two written together, or
    /// cleared together; false where nobody has that name.
    fn write_activation(
        &self,
        _name: &str,
        _link: Option<crate::credentials::ActivationLink>,
    ) -> Hook<bool> {
        Err("no activation link is kept here".into())
    }
    /// `isPerson(name)`.
    fn is_person(&self, name: &str) -> Hook<bool>;
    /// `personExists(name)`.
    fn person_exists(&self, name: &str) -> Hook<bool>;
    /// `readAccountDisabled(name)`: `pwdAccountLockedTime` is set.
    fn read_account_disabled(&self, name: &str) -> Hook<bool>;
    /// `readMfaRequired(name)`: `stsMfaRequired`.
    fn read_mfa_required(&self, name: &str) -> Hook<bool>;
    /// `writeMfaRequired(name, required)`.
    fn write_mfa_required(&self, name: &str, required: bool) -> Hook<bool>;
    /// `readTotp(name)`: `stsTotpSecret`'s JSON.
    fn read_totp(&self, name: &str) -> Hook<Option<String>>;
    /// `writeTotp(name, json)`.
    fn write_totp(&self, name: &str, value: Option<&str>) -> Hook<bool>;
    /// `readHotp(name)`: `stsHotpCredential`'s JSON.
    fn read_hotp(&self, name: &str) -> Hook<Option<String>>;
    /// `writeHotp(name, json)`; `None` removes the attribute.
    fn write_hotp(&self, name: &str, value: Option<&str>) -> Hook<bool>;
    /// `readYubi(name)`: `stsYubiOtpCredential`'s JSON.
    fn read_yubi(&self, name: &str) -> Hook<Option<String>>;
    /// `writeYubi(name, json)`; `None` removes the attribute.
    fn write_yubi(&self, name: &str, value: Option<&str>) -> Hook<bool>;
    /// `readBackupCodes(name)`: `stsBackupCodes`'s JSON.
    fn read_backup_codes(&self, name: &str) -> Hook<Option<String>>;
    /// `writeBackupCodes(name, json)`.
    fn write_backup_codes(&self, name: &str, value: Option<&str>)
        -> Hook<bool>;
    /// The same over the value that was `seen`, `None` where the entry holds
    /// another by now.
    fn replace_backup_codes(
        &self,
        name: &str,
        seen: &str,
        value: &str,
    ) -> Hook<Option<bool>>;
    /// `readAppPasswords(name)`: `stsAppPassword`'s JSON.
    fn read_app_passwords(&self, name: &str) -> Hook<Option<String>>;
    /// `writeAppPasswords(name, json)`; `None` removes the attribute.
    fn write_app_passwords(
        &self,
        name: &str,
        value: Option<&str>,
    ) -> Hook<bool>;
    /// `readWebauthn(name)`: the `stsWebauthnCredential` values.
    fn read_webauthn(&self, name: &str) -> Hook<Vec<Json>>;
    /// `replaceWebauthn(name, values)`: every key, rewritten.
    fn replace_webauthn(&self, name: &str, values: &[String]) -> Hook<Json>;
    /// Every key, as `change` makes them of the ones held: `None` where it
    /// asks for no write. A directory several requests write reads and
    /// writes in one step, or a key written in between is lost.
    fn change_webauthn(
        &self,
        name: &str,
        change: &mut dyn FnMut(&[String]) -> Option<Vec<String>>,
    ) -> Hook<Option<Json>> {
        let held: Vec<String> = self
            .read_webauthn(name)?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        match change(&held) {
            Some(rows) => self.replace_webauthn(name, &rows).map(Some),
            None => Ok(None),
        }
    }
    /// `readRecoveryPending(name)`: `stsRecoveryPending`, `<door> <iso>`.
    fn read_recovery_pending(&self, name: &str) -> Hook<Option<String>>;
    /// `writeRecoveryPending(name, value)`; empty clears it.
    fn write_recovery_pending(&self, name: &str, value: &str) -> Hook<bool>;
    /// `writeAccountDisabled(name, disabled)`: `pwdAccountLockedTime`, the
    /// administrative lock (`000001010000Z`) or none. `None` where the
    /// directory offers no such hook — Node's `typeof … !== 'function'`.
    fn write_account_disabled(
        &self,
        name: &str,
        disabled: bool,
    ) -> Option<Hook<bool>> {
        let _ = (name, disabled);
        None
    }
}

/// `ssf/account_signals.ts`: what a credential's change or compromise is
/// said to. ONE PORT for every door that changes one, so that a door cannot
/// be told apart from the others by who hears it. Said once the change is
/// written, perhaps inside a unit of work that may still be put back: the
/// listener keeps it until the unit is committed.
pub trait AccountSignals: Send + Sync {
    /// `credentialChanged(facts)`: CAEP's credential-change.
    fn credential_changed(&self, _facts: &Json) {}
    /// `certificateChanged(facts)`: the same of a certificate. `pem` is the
    /// certificate, which whoever sends the event names by its issuer and
    /// serial, and does not send.
    fn certificate_changed(&self, _facts: &Json) {}
    /// `credentialCompromised(facts)`: RISC's credential-compromise, and
    /// whether anybody was there to be told.
    fn credential_compromised(&self, _facts: &Json) -> bool {
        false
    }
    /// RISC's recovery-information-changed: a set of recovery codes made,
    /// spent from or cleared.
    fn recovery_information_changed(&self, facts: &Json);
    /// RISC's recovery-activated: a recovery used.
    fn recovery_activated(&self, facts: &Json);
    /// `credentialChangeRequired(facts)`: RISC's
    /// account-credential-change-required.
    fn credential_change_required(&self, facts: &Json);
    /// Whether anybody listens. [`NoSignals`] alone says no.
    fn heard(&self) -> bool {
        true
    }
}

/// A runtime without Shared Signals: it is said to nobody.
pub struct NoSignals;

impl AccountSignals for NoSignals {
    fn recovery_information_changed(&self, _: &Json) {}
    fn credential_change_required(&self, _: &Json) {}
    fn recovery_activated(&self, _: &Json) {}
    fn heard(&self) -> bool {
        false
    }
}

/// What the passkey policy and its neighbours decide at a session's start
/// (`passkey_policy.ts`'s issuance questions, which the XACML engine
/// answers; `webauthn_ceremonies.ts`'s rows; `ssf/account_signals.ts`;
/// the audit log).
pub trait PasskeyRules: AccountSignals {
    /// `passkeyPolicy.refusalFor(at, facts)`: `{ code, why, reason }` or
    /// none.
    fn refusal_for(&self, at: &str, facts: &Json) -> Option<Json>;
    /// `passkeyPolicy.recoveryRefusal(ask)`: `{ code, why, reason }` or none.
    fn recovery_refusal(&self, ask: &Json) -> Option<Json>;
    /// `passkeyPolicy.requiresPostQuantum(at)`.
    fn requires_post_quantum(&self, at: &str) -> bool;
    /// `webauthnCeremonies.algorithmMismatch(row)`: may throw.
    fn algorithm_mismatch(&self, row: &Json) -> Hook<()>;
    /// `audit.audit(row)`.
    fn audit(&self, row: &Json);
}

/// `common/keystore.js`: sealing under the key-encryption key.
pub trait Keystore: Send + Sync {
    /// `keystore.persists()`: whether a key outlives the process.
    fn persists(&self) -> bool;
    /// `keystore.seal(plain, label, scope)`; none when it could not.
    fn seal(&self, plain: &str, label: &str, scope: &str) -> Option<String>;
    /// `keystore.open(sealed, label)`; none when it will not open.
    fn open(&self, sealed: &str, label: &str) -> Option<String>;
    /// `keystore.seal()` with `{ binding }`: a person's secret bound to the
    /// person's entry and the kind of secret. A keystore that binds nothing
    /// seals it unbound, which every reader still opens.
    fn seal_bound(
        &self,
        plain: &str,
        label: &str,
        scope: &str,
        _binding: Option<&str>,
    ) -> Option<String> {
        self.seal(plain, label, scope)
    }
    /// `keystore.open()` with `{ binding, realm }`: only a value bound to
    /// one of these records, or bound to none, sealed in this realm.
    fn open_bound(
        &self,
        sealed: &str,
        label: &str,
        _bindings: &[String],
    ) -> Option<String> {
        self.open(sealed, label)
    }
}

/// The policies a door asks: the authentication policy (`authn_policy.ts`),
/// the WebAuthn policy's uses (`webauthn_policy.ts`) and the password
/// policy (`password_policy.ts`), as `sts-policy` answers them.
pub trait Policies: Send + Sync {
    /// `authnPolicy.allows(mechanism, role)`.
    fn allows(&self, mechanism: &str, role: &str) -> bool;
    /// `authnPolicy.requireSecondFactor()`.
    fn require_second_factor(&self) -> String;
    /// `authnPolicy.configuredSecondFactor()`.
    fn configured_second_factor(&self) -> String;
    /// `authnPolicy.requireSecondFactorForAdministrators()`.
    fn require_second_factor_for_administrators(&self) -> String;
    /// `webauthnPolicy.useAllowed(use).ok`.
    fn key_use_allowed(&self, key_use: &str) -> bool;
    /// `passwordPolicy.profileFor(name, application)`.
    fn password_profile_for(&self, name: &str, application: &str) -> Json;
    /// `passwordPolicy.hashSpec(profile)`: the spec a new hash is made at.
    fn password_hash_spec(&self, profile: &Json) -> Json;
    /// `passwordPolicy.problemsWith(password, profile)`.
    fn password_problems(&self, password: &str, profile: &Json) -> Vec<String>;
    /// `passwordPolicy.generate(profile)`: a password the profile accepts,
    /// or why none could be made (STS-AUTHN-0111, already logged).
    fn generate_password(&self, profile: &Json) -> Result<String, String>;
    /// `passwordPolicy.historyValue(hash)`: a `pwdHistory` value stamped
    /// now (RFC draft-behera-ldap-password-policy's form).
    fn password_history_value(&self, hash: &str) -> String;
    /// `breached_passwords.enabled()`: whether a new password is screened
    /// against Pwned Passwords.
    fn breach_screening(&self) -> bool;
    /// `breachVerdictOf(password)`: what the door's screen said.
    fn breach_verdict(&self, password: &str) -> Breach;
}

/// What is known about a password and the data breaches (#3040).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Breach {
    /// On the bundled list, or the range API knows it.
    Breached,
    /// The range API was asked and does not know it.
    Clean,
    /// The range API could not be asked: refused under
    /// `risk.breachCheckFailClosed`, and set otherwise.
    Unanswered,
    /// The door did not screen it: a door's mistake, logged.
    Unscreened,
}

/// The service-account register and its policy (`service_accounts.ts`,
/// `service_account_policy.ts`).
pub trait ServiceAccounts: Send + Sync {
    /// `serviceAccounts.isServiceAccountName(name)`.
    fn is_service_account_name(&self, name: &str) -> bool;
    /// `!serviceAccountPolicy.allowsDoor(door, profileFor(name))`.
    fn refuses_door(&self, name: &str, door: &str) -> bool;
    /// `exemptFromSecondFactor(profileFor(name))`.
    fn exempt_from_second_factor(&self, name: &str) -> bool;
    /// `rotatesThroughDestination(name)`: a service account whose password
    /// rotates through its push destination, never set by hand.
    fn rotates_through_destination(&self, name: &str) -> bool;
    /// `previousPassword(name).hash`: inside a rotation's overlap.
    fn previous_password_hash(&self, name: &str) -> Hook<Option<String>>;
}

/// Who holds a console role, and the realm's built-in administrator.
pub trait People: Send + Sync {
    /// `consoleRolesOf(name)`: (read, write).
    fn console_roles_of(&self, name: &str) -> (bool, bool);
    /// `bootstrap_name.current()`.
    fn bootstrap_name(&self) -> String;
}

/// What a door tells others and does not wait on: the password observer
/// (`setPasswordObserver()`, the account-state and history writers) and
/// `risk/risk_failures.recordFailure()`.
pub trait Observers: Send + Sync {
    /// `passwordObserver(name, password, { event, hash, retainPreviousMs,
    /// previousHash, initiatingEntity, atMs })`.
    fn password(&self, name: &str, password: &str, facts: &Json);
    /// `recordFailure(username, via, code)`.
    fn failure(&self, username: &str, via: &str, code: &str);
    /// A hash this crate made of a password, for a caller that keeps a
    /// record of what it stored; production observes nothing.
    fn hashed(&self, _hash: &str, _plaintext: &str) {}
}
