// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the resources are kept in, and what decides about them: the traits
//! the runtime fills.
//!
//! **Every one of them is for one realm**, the request's own.
//!
//! **A WRITE NAMES THE ENTRY IT WAS WORKED OUT FROM.** [`Directory`]'s
//! writes take the entry as it was read and answer
//! [`WriteRefused::Changed`] where that is not what is stored any more; the
//! comparison and the write are ONE act. A PATCH is then worked out again
//! from what is there, so two at once are two changes and never one. Under
//! D17 the comparison may be the store's own check at the end of the unit
//! of work, and nothing here takes a write to be visible before that.

use sts_core::errors::ErrorCode;
use sts_directory::{Attributes, Entry};

use crate::auth::Caller;

/// A refusal the directory gives a reason and perhaps a code for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reason {
    pub code: Option<ErrorCode>,
    /// What went wrong, as the client may read it.
    pub why: String,
}

/// A person to be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPerson<'a> {
    pub user_name: &'a str,
    /// `scim.inventOnCreate`: whether a value nobody sent is made up.
    pub invent: bool,
    /// Who asked. `None` where a HOBA registration makes the account.
    pub by: Option<&'a Caller>,
}

/// Why a person was not made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotCreated {
    pub code: Option<ErrorCode>,
    /// Whether somebody has the name already.
    pub existing: bool,
    pub errors: Vec<String>,
}

/// Why a write did not happen. In every case nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteRefused {
    /// The entry is not the one the change was worked out from.
    Changed,
    /// The change reaches a field only an administrator may change
    /// (`common/protected_fields.ts`).
    Protected(String),
    /// It would leave the realm without a Security Administrator, or the
    /// roster could not be claimed for it.
    Roster(Reason),
    /// `ldap.maxEntries`.
    Full(Option<ErrorCode>),
    /// Members that name nothing.
    Dangling(Option<ErrorCode>, Vec<String>),
    /// Anything else, `why` the directory's own word for it.
    Other(Reason),
}

/// Why an entry was not deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteRefused {
    /// The entry is not the one that was looked at.
    Changed,
    /// The realm's last Security Administrator.
    LastSecurityAdministrator(String),
    /// The realm's bootstrap administrator.
    Bootstrap(Option<ErrorCode>),
    NotLeaf(Option<ErrorCode>),
    Absent(Option<ErrorCode>),
}

/// How a person is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Writing<'a> {
    /// Who asked. `None` where this service writes: it completes an entry it
    /// has just made, or adds a HOBA key, and neither reaches a field
    /// anybody protects.
    pub by: Option<&'a Caller>,
    /// The write is the second half of a create.
    pub completes_create: bool,
    /// The common name was derived rather than sent.
    pub derived_name: bool,
}

/// Whether what allowed a write allows it still. **Asked in the act that
/// writes, before it writes**: a caller loses a role between the look and
/// the write as an entry changes between them, and two Security
/// Administrators who delete or lock each other must not both succeed. A
/// caller whose own account was disabled since is refused whatever it
/// writes. Where it
/// answers false nothing is written, and the store answers `Changed`; the
/// service knows its own refusal. It reads the directory, so it is asked
/// with no lock of the directory held.
pub type Still<'a> = &'a dyn Fn() -> bool;

/// A member of a group, as the group's entry names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Member {
    pub dn: String,
    pub is_group: bool,
    pub present: bool,
}

/// A group's entry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GroupEntry {
    pub entry: Entry,
    /// Its members, from `member`, `uniqueMember` and `memberUid` alike.
    pub members: Vec<Member>,
}

/// What a name is held for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Create<'a> {
    /// A person, by `userName` as it was sent.
    Person(&'a str),
    /// Somebody's new `userName`. **Node holds none here**, so two nodes can
    /// give one name to two people; this service holds it as a create's.
    Rename(&'a str),
    /// A group, by `displayName`.
    Group(&'a str),
    /// A HOBA key, by its key id.
    HobaKey(&'a str),
}

/// Why a name could not be held for a create
/// (`ldap/directory_create_claims.ts`), `why` its own sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotHeld {
    /// Longer than a claim may be.
    Name(String),
    /// The store that holds the claims could not be asked.
    Store(String),
    /// Somebody else is making it now.
    Taken(String),
}

/// A name held for a create. Dropped without [`Held::settle`], the create
/// is taken to have failed.
pub trait Held: Send {
    /// Says how the create ended.
    fn settle(self: Box<Self>, succeeded: bool);
}

/// The realm's directory.
pub trait Directory: Send + Sync {
    fn users_dn(&self) -> String;
    fn max_entries(&self) -> u64;

    /// `readPerson()`: a person by SCIM id, or by DN.
    fn person(&self, id: &str) -> Option<Entry>;
    fn people(&self) -> Vec<Entry>;
    /// Whether [`Directory::people`] is a window onto a larger store, so a
    /// lookup by name should use the name.
    fn is_windowed(&self) -> bool;
    /// `existingUserEntry()`: who has this name, at any door.
    fn person_named(&self, user_name: &str) -> Option<Entry>;
    /// The people with a value in an attribute.
    fn people_holding(&self, attribute: &str) -> Vec<Entry>;
    /// The directory's own name for a person.
    fn user_name_of(&self, entry: &Entry) -> String;
    /// The groups a person is in: their DNs and names.
    fn groups_of(&self, dn: &str) -> Vec<(String, String)>;
    /// `/Me`: the DN of who a principal is.
    fn find_principal(&self, principal: &str) -> Option<String>;
    fn create_person(
        &self,
        person: &NewPerson<'_>,
        still: Still<'_>,
    ) -> Result<String, NotCreated>;
    /// Runs one write, however many steps it has: where it answers false,
    /// nothing of it stays, if the directory can take it back whole. One
    /// that cannot runs it as it is, and the write undoes what it must.
    fn whole(&self, write: &mut dyn FnMut() -> bool) {
        write();
    }
    /// Takes back a person made by the create that is being refused.
    fn undo_create(&self, dn: &str) -> Result<(), String>;
    /// `populateVcAttributesAt()`: makes up what `scim.inventOnCreate`
    /// makes up.
    fn invent(&self, dn: &str);
    /// Writes a person's attributes: one compare-and-set.
    fn write_person(
        &self,
        read: &Entry,
        attributes: &Attributes,
        writing: Writing<'_>,
        still: Still<'_>,
    ) -> Result<(), WriteRefused>;
    /// Deletes a person; `read` is what was looked at, where there was one.
    fn delete_person(
        &self,
        id: &str,
        read: Option<&Entry>,
        still: Still<'_>,
    ) -> Result<(), DeleteRefused>;

    /// A group by SCIM id, or by DN.
    fn group(&self, id: &str) -> Option<GroupEntry>;
    fn groups(&self) -> Vec<GroupEntry>;
    /// `nameUsableInDn()`.
    fn name_usable_in_dn(&self, name: &str) -> bool;
    /// `groupDnFor()`.
    fn group_dn_for(&self, name: &str) -> String;
    /// Writes a group: one compare-and-set. With no `read` the group must
    /// not be there. Answers whether it was made.
    fn write_group(
        &self,
        dn: &str,
        read: Option<&Entry>,
        attributes: &Attributes,
        by: &Caller,
        still: Still<'_>,
    ) -> Result<bool, WriteRefused>;
    fn delete_group(
        &self,
        id: &str,
        read: Option<&Entry>,
        still: Still<'_>,
    ) -> Result<(), DeleteRefused>;

    /// `resourceIdOfDn()`: the id of what is at a DN, or the DN.
    fn id_of_dn(&self, dn: &str) -> String;
    /// `dnForResourceId()`: the DN an id names, or the id.
    fn dn_of_id(&self, id: &str) -> Result<String, String>;
    /// Whether two DNs are the same one.
    fn same_dn(&self, a: &str, b: &str) -> bool;

    /// `claimCreate()`: holds a name across every node while it is made.
    fn hold(&self, what: Create<'_>) -> Result<Box<dyn Held>, NotHeld>;
}

/// Runs a write by [`Directory::whole`]: an `Err` keeps nothing.
// A hot path: one operation of a Bulk, inside its span.
pub(crate) fn as_one<T, E>(
    directory: &dyn Directory,
    mut write: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    let mut out = None;
    directory.whole(&mut || out.insert(write()).is_ok());
    out.unwrap_or_else(write)
}

/// `common/attribute_policy.ts`, as a create and an edit ask it.
pub trait PersonPolicy: Send + Sync {
    /// Derives `cn` where the policy does; says whether it did.
    fn derive_common_name(&self, attributes: &mut Attributes) -> bool;
    /// Why a new person would be incomplete.
    fn create_refusal(
        &self,
        user_name: &str,
        attributes: &Attributes,
    ) -> Option<String>;
    /// Why a change would take away what a person must have.
    fn edit_refusal(
        &self,
        user_name: &str,
        before: &Attributes,
        after: &Attributes,
    ) -> Option<String>;
}

/// A link to a federation partner's subject.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub relationship: String,
    pub issuer: String,
    pub subject: String,
}

/// `federation/federation_links.ts`.
pub trait FederationLinks: Send + Sync {
    /// The stored value of a link that was asked for; the members as they
    /// were sent.
    fn resolve(
        &self,
        relationship: Option<&serde_json::Value>,
        issuer: Option<&serde_json::Value>,
        subject: Option<&serde_json::Value>,
    ) -> Result<String, Reason>;
    /// Who carries a link: their DNs and names.
    fn holders(&self, value: &str) -> Vec<(String, String)>;
    fn parse(&self, value: &str) -> Option<Link>;
}

/// Who holds which of this service's own roles. A question that cannot be
/// answered is an `Err`, and is taken as the answer that refuses.
pub trait Authority: Send + Sync {
    /// Whether a person holds SECURITY_ADMIN.
    fn holds_security(&self, user_name: &str) -> Result<bool, String>;
    /// Whether an application is a member of the role.
    fn application_holds_security(&self, name: &str) -> Result<bool, String>;
    /// Whether a person's account is disabled (`accountState.isDisabled()`).
    fn is_disabled(&self, user_name: &str) -> Result<bool, String>;
    /// Whether a person administers anything in this realm.
    fn administers(&self, user_name: &str) -> Result<bool, String>;
    /// Whether a group of this name or DN confers a role.
    fn confers_role(&self, group: &str) -> Result<bool, String>;
}

/// What was done, for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done<'a> {
    /// `user.update`, `group.create` and the like.
    pub action: &'static str,
    pub by: &'a Caller,
    pub target: &'a str,
    /// The names of the attributes written, sorted, and no value.
    pub attributes: String,
}

/// `common/audit.js`.
pub trait Audit: Send + Sync {
    fn done(&self, what: &Done<'_>);
}

/// What the realm is configured to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `scim.enabled`.
    pub enabled: bool,
    /// `scim.inventOnCreate`.
    pub invent_on_create: bool,
    /// `scim.maxResults`.
    pub max_results: i64,
    /// `scim.bulkMaxOperations`.
    pub bulk_max_operations: usize,
    /// `scim.bulkMaxPayloadSize`.
    pub bulk_max_payload_size: usize,
    /// `scim.protectAdministrators`.
    pub protect_administrators: bool,
    /// The name of the Security Administrators' group.
    pub security_group: String,
}

/// Where the settings come from, read once per request.
pub trait Configuration: Send + Sync {
    fn settings(&self) -> Settings;
}
