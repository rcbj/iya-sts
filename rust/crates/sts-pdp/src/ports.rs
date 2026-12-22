// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a decision reaches outside itself for (#444 phase 4), as the
//! smallest traits that say it. The directory, the registers, the session
//! core, risk and devices are other crates, some of them being written
//! beside this one, and the wiring fills these from them.
//!
//! In Node each of these is a `require` made inside a function, or a slot.
//! Every method takes the realm it asks about, which Node reads ambiently.
//!
//! **A METHOD THAT CANNOT ANSWER SAYS SO** ([`Fault`]) and never answers
//! "nothing" in its place: what a fault then does is this crate's to decide,
//! point by point, and it cannot decide what it was not told.

use serde_json::Value;

use crate::js::Object;

/// The default realm's id, as `realms.currentId()` answers in it.
pub const DEFAULT_REALM: &str = "default";

/// Why a port could not answer: Node's thrown error, as its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault(pub String);

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}

/// What a port answers.
pub type Asked<T> = Result<T, Fault>;

/// The realm's settings and the mode's predicates (`common/config.js`,
/// `common/mode.js`).
pub trait Environment: Send + Sync {
    /// `config.value(key)` in the realm: a string, a number, a boolean or a
    /// list; `Null` for a key nobody declared.
    fn value(&self, realm: &str, key: &str) -> Value;

    /// `mode.current()`.
    fn mode(&self, realm: &str) -> String;

    /// `mode.failsOpenOnPolicyFault()`: development answers true.
    fn fails_open_on_policy_fault(&self, realm: &str) -> bool;

    /// `mode.issuesThroughUndeclaredProtocols()`: development answers true.
    fn issues_through_undeclared_protocols(&self, realm: &str) -> bool;
}

/// One entry of `ou=policies`.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPolicy {
    pub name: String,
    pub dn: String,
    /// The entry's attributes, a value or a list of them each.
    pub attributes: Object,
}

/// The realm's `ou=policies` (`ldap/ldap_server.js`'s policy hooks).
pub trait PolicyDirectory: Send + Sync {
    /// `allPolicies()`: every entry, in the directory's order. **It must be
    /// one consistent read**: a decision is made from what it answers, and
    /// half of a change would be a repository nobody ever had.
    fn all(&self, realm: &str) -> Asked<Vec<StoredPolicy>>;

    /// `policyGeneration()`: a value that moves on with every change to the
    /// container. `None` where the directory keeps none, and then nothing
    /// is kept between decisions.
    fn generation(&self, realm: &str) -> Asked<Option<String>>;

    /// `writePolicy()`: false where the directory refused the entry.
    fn write(
        &self,
        realm: &str,
        name: &str,
        attributes: &Object,
    ) -> Asked<bool>;

    /// `deletePolicy()`: whether there was one.
    fn delete(&self, realm: &str, name: &str) -> Asked<bool>;
}

/// The application and role registers, as a decision asks them.
pub trait Registers: Send + Sync {
    /// `applications.requiredRolesOf()`: never empty, `EVERYBODY` where the
    /// application names none.
    fn required_roles_of(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<Vec<String>>;

    /// `applications.requiresNarrowedRoles()`.
    fn requires_narrowed_roles(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<bool>;

    /// `roles.rolesOf()`: every role the subject holds, the computed
    /// built-ins with them. The subject is Node's object.
    fn roles_of(&self, realm: &str, subject: &Object) -> Asked<Vec<String>>;

    /// `roles.rolesInClaims()`.
    fn roles_in_claims(&self, realm: &str, claims: &Value) -> Vec<String>;

    /// `role_permissions.configuredRolesOf()`, for the PIP.
    fn configured_roles_of(
        &self,
        realm: &str,
        subject: &Object,
    ) -> Asked<Vec<String>>;
}

/// An administered object, as `common/ownership.js`'s `objectOf()` has it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OwnedObject {
    pub owners: Vec<String>,
    pub protected: bool,
}

/// What the PIP reads out of the directory.
pub trait Information: Send + Sync {
    /// `directory.locateEntry(subject).stored.attributes`; `None` where
    /// there is no entry.
    fn entry_of(&self, realm: &str, subject: &str) -> Asked<Option<Object>>;

    /// `ownership.objectOf(kind, id)`, where it was found.
    fn object_of(
        &self,
        realm: &str,
        kind: &str,
        id: &str,
    ) -> Asked<Option<OwnedObject>>;

    /// `ownership.identityOf(person).keys`.
    fn owner_identity_of(
        &self,
        realm: &str,
        person: &str,
    ) -> Asked<Vec<String>>;
}

/// What the person and the application's sign-in rules say.
pub trait SignInFacts: Send + Sync {
    /// `heldFactors(username)`: `security-key` and `second-factor`, as the
    /// person's mechanisms make them.
    fn held_factors(&self, realm: &str, username: &str) -> Asked<Vec<String>>;

    /// `deviceBoundRequired` of the passkey profile selected for the
    /// application.
    fn device_bound_required(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<bool>;
}

/// The two writes a decision makes: an audit row and a count.
pub trait Journal: Send + Sync {
    /// `audit.audit(row)`: the row is Node's object, `errorCode` with it.
    fn audit(&self, realm: &str, row: Object);

    /// `monitor.record(asker, { decision, allowed })`.
    fn record(&self, realm: &str, asker: &str, decision: &str, allowed: bool);
}
