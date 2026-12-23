// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The embedded directory's model and operations (#444, phase 4): what
//! `ldap/ldap_server.js` and `common/domain_map.ts` do, without the socket
//! (`sts-ldap` is the wire) and without a store driver (`sts-store`'s,
//! reached through [`ports::DirectoryJournal`]).
//!
//! | Module | Node it ports |
//! |---|---|
//! | [`model`] | the generated tables (`ModelTables`), `learnName()`, `canonicalName()`, `SECRET_ATTRIBUTES` |
//! | [`entry`] | one stored entry |
//! | [`directory`] | the per-realm trees, `putEntry()`, the add, modify, delete, modify DN, compare and search handlers, and the group and owner rewrites they cause |
//! | `directory::back_links` | `ldap/back_links.ts`: `memberOf` and `stsMemberOfRole` kept with every group and role write |
//! | [`account_lock`] | `accountDisabledState()`: a lock, no lock, or a directory that could not say (#2865) |
//! | [`entries`] | a realm's entries and the index they are looked up by: names, UUIDs, mail, memberships |
//! | [`live_index`] | that index kept over the runtime's live directory, following its change log |
//! | [`matching`] | `ldap/ldap_matching.ts` over `@ldapjs/filter`'s leaves |
//! | [`read_policy`] | `ldap/directory_read_policy.ts` |
//! | [`uuid`] | `entryUUID`: `nameBasedUuid()`, `backfilledEntryUuid()` |
//! | [`domain_map`] | `common/domain_map.ts` |
//! | [`ports`] | what the directory asks of the rest of the service |
//! | [`protected`] | `common/protected_fields.ts`: what an existing entry's write may change only with Admin Write |
//! | [`error`] | a refusal: the ldapjs class, its result code, the sentence and the STS code |
//! | [`funnel`] | the identity funnel's pure half: `identityOf()`, `personaFor()`'s names, `namePlan()`, `applyAuthenticationFactors()` |
//!
//! Proved against Node by `tests/node_vectors.rs` over `directory-node.json`
//! (`tests/tools/directory-vectors.js`), and the other way by
//! `tests/rust_crypto_vectors.js` over `directory-rust.json`.

#![forbid(unsafe_code)]

pub mod account_lock;
pub mod directory;
pub mod domain_map;
pub mod entries;
pub mod entry;
pub mod error;
pub mod funnel;
pub mod identity_values;
pub mod live_index;
pub mod matching;
pub mod model;
mod person_edit;
pub mod ports;
pub mod protected;
pub mod read_policy;
pub mod roster;
pub mod shared;
pub mod uuid;

pub use account_lock::AccountLock;
pub use directory::{
    Change, Directory, GroupRow, LinksRepaired, Operation, Outcome,
    PersonGroups, Request, SearchEntry,
};
pub use domain_map::{DomainMap, FromOptions};
pub use entries::{Entries, Field, Index};
pub use entry::{Attributes, Entry, EntryExt};
pub use error::LdapError;
pub use live_index::LiveIndex;
pub use model::DirectoryModel;
pub use protected::{Filling, Grant, ProtectedFields, WritePrincipal, Writing};
pub use roster::{RosterClaim, RosterRefusal};
