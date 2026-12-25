// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SCIM 2.0 IN THE RUNTIME (`scim/scim.ts`, `scim/scim_auth.ts`, and the
//! directory writes `ldap/ldap_server.js` makes for them): the routes, and
//! `sts-scim`'s ports over the runtime's directory, registers, settings,
//! audit log, sessions and authorization server.
//!
//! **A REQUEST RUNS ON THE BLOCKING POOL** and not on a request thread: the
//! library is synchronous, a write waits for the directory's one writer,
//! and what is asynchronous under it (the token's check, a claim, a
//! password's hash) is waited for there. Its realm, its call-log row and
//! its address go with it.
//!
//! **A WRITE IS DECIDED BEFORE IT IS MADE.** Each is one [`Door::act`]: the
//! entry compared with the one the change was worked out from, every
//! refusal, and only then the writes.
//!
//! NOT CONNECTED, and what is answered meanwhile:
//!
//! * the outbound client (`scim_client.ts`): its queue is the delivery
//!   queue Shared Signals owns, which is not ported;
//! * a delete's consequences in registers that are not here: the devices,
//!   the certificates a person holds, the RISC event, the profile photo;
//! * Digest nonces and HOBA challenges are this process's: another node
//!   refuses the credential and sends a challenge of its own. What was spent
//!   is spent for every node.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::Request as HttpRequest;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::protected::{Grant, ProtectedFields, WritePrincipal};
use sts_directory::{
    Attributes, Directory as Tree, Entry, EntryExt, RosterClaim,
};
use sts_ldap::service_dn::normalize_dn;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_registers::outcome::Outcome;
use sts_registers::roles::{Roles, Who, NATIVE_ROLES};
use sts_registers::security_roster::{write_with_claim, NEEDS_CLAIM};
use sts_scim::auth::{
    self as scim_auth, Access, Ask, AuthDeps, Caller, Certificate, Connection,
    DigestHashes, Host, Need, Password, Passwords, Presented, Records,
    Registered, Registration, Session, Sessions, Token, TokenRefused, Tokens,
    Turnstile,
};
use sts_scim::bulk::{Came, Step};
use sts_scim::challenges::{Bounds, Challenges, Kind, Ledger, Spent};
use sts_scim::endpoint::{
    Answer, Begun, Bulking, Call, Endpoint, OneCell, BASE,
};
use sts_scim::error::{ScimError, ScimType};
use sts_scim::monitor::{Monitor, Seen};
use sts_scim::realm_schema::{Definition, RealmAttributes};
use sts_scim::schemes::{AuthSettings, Scheme};
use sts_scim::service::{Deps, Method, Request};
use sts_scim::store::{
    Audit, Authority, Configuration, Create, DeleteRefused, Directory, Done,
    FederationLinks, GroupEntry, Held, Link, Member, NewPerson, NotCreated,
    NotHeld, PersonPolicy, Reason, Settings, Still, WriteRefused, Writing,
};
use tokio::runtime::Handle;

use crate::admin_api::remote_peps::Designator;
use crate::admin_api::{groups, LiveDir, PersonWriter};
use crate::family::{prefers_json, Door, Family, Shared};
use crate::family_certificate::Entries;
use crate::family_policy::PersonAttributes;
use crate::trust::sign_in::Holder;

type Object = Map<String, Json>;

const HOBA_REGISTER_PATH: &str = "/.well-known/hoba/register";
const SCIM_TYPE: &str = "application/scim+json; charset=utf-8";
const JSON_TYPE: &str = "application/json; charset=utf-8";
/// The door guesses at a password are counted at.
const BASIC_DOOR: &str = "scim-basic";
/// `federation_links.ts`'s `LINK_MAX`.
const LINK_MAX: usize = 2048;

// The password policy's lock on an entry: the account is disabled.
const LOCK: &str = "pwdAccountLockedTime";

fn text_of(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn first<'a>(held: &'a Attributes, name: &str) -> &'a str {
    held.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .map_or("", String::as_str)
}

fn object_of(held: &Attributes) -> Object {
    held.iter().map(|(k, v)| (k.clone(), json!(v))).collect()
}

fn pairs_of(held: &Attributes) -> Vec<(String, Vec<String>)> {
    held.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn dn_key(dn: &str) -> String {
    normalize_dn(Some(dn))
}

// ---------------------------------------------------------------------------
// THE DIRECTORY
// ---------------------------------------------------------------------------

/// One realm's directory, the realm being the ambient one.
struct People {
    shared: Arc<Shared>,
    attributes: Arc<PersonAttributes>,
    runtime: Handle,
    names: Arc<OwnNames>,
}

impl People {
    fn door(&self) -> &Door {
        &self.shared.door
    }

    fn setting(&self, key: &str) -> sts_core::settings::SettingValue {
        self.shared.deps.settings.value_of(key)
    }

    fn rbac(&self) -> sts_registers::rbac::Rbac {
        self.shared.registers.roster.rbac(&realm::current_id())
    }

    fn roles(&self) -> &Roles {
        &self.shared.registers.roles
    }

    fn read<R: Default>(&self, f: impl FnOnce(&Tree, usize) -> R) -> R {
        self.door().read(f).unwrap_or_default()
    }

    // `writePrincipal()`: who is writing, as the protected fields ask it.
    // A client holds ADMIN_WRITE by a role, a person by the console's
    // roster, and never through a roster nobody is in yet.
    fn principal(&self, by: &Caller) -> WritePrincipal {
        let who = by.principal().to_string();
        let admin_write = if by.is_client() {
            let asked = Who::subject(true, &who, true);
            self.roles()
                .roles_of(&asked)
                .iter()
                .any(|r| r == "ADMIN_WRITE")
        } else {
            let held = self.rbac().roles_of(&who);
            held["write"] == json!(true) && held["open"] != json!(true)
        };
        WritePrincipal {
            who,
            admin_write,
            grants: Vec::new(),
        }
    }

    // Whether somebody else has been given, since the caller looked, the
    // name or the federated subject this write gives: the look and the
    // write are one act only here. The caller looks again and says whose
    // it is.
    fn belongs_to_another(
        tree: &Tree,
        r: usize,
        stored: &Entry,
        attributes: &Attributes,
    ) -> bool {
        let given = |name: &str| -> Vec<&String> {
            attributes
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                .flat_map(|(_, v)| v)
                .filter(|v| !stored.values(name).contains(v))
                .collect()
        };
        let names = given("uid").into_iter().any(|name| {
            tree.existing_user_entry(r, name)
                .is_some_and(|e| dn_key(&e.dn) != dn_key(&stored.dn))
        });
        let links = given("federationlink");
        names
            || links.into_iter().any(|link| {
                tree.people_linked(r, link)
                    .iter()
                    .any(|e| dn_key(&e.dn) != dn_key(&stored.dn))
            })
    }

    // `removePersonEntry()` and a group's delete, in one act: the entry,
    // its memberships, its roles and its ownerships.
    fn remove(
        &self,
        id: &str,
        read: Option<&Entry>,
        kind: Create<'_>,
        still: Still<'_>,
    ) -> Result<Entry, DeleteRefused> {
        let person = matches!(kind, Create::Person(_));
        let via = if person {
            "a SCIM DELETE"
        } else {
            "a group delete"
        };
        let absent = || DeleteRefused::Absent(Some(codes::STS_LDAP_0013));
        let (stored, rows) = self.door().act(
            |_| {
                if !still() {
                    return Err(DeleteRefused::Changed);
                }
                let (gone, rows) = self.shared.registers.act(via, |tree| {
                    let r = LiveDir::realm_index(tree, &realm::current_id())
                        .ok_or_else(absent)?;
                    let stored = located(tree, r, id, person)
                        .cloned()
                        .ok_or_else(absent)?;
                    if read.is_some_and(|one| {
                        one.dn != stored.dn
                            || one.attributes != stored.attributes
                    }) {
                        return Err(DeleteRefused::Changed);
                    }
                    // Every refusal, the entry, its memberships, and the
                    // groups and service accounts it owned
                    // (`Directory::delete()`), as the directory's own act.
                    let _own = ProtectedFields::enter_directory();
                    let out = tree.perform(&sts_directory::Request {
                        dn: stored.dn.clone(),
                        bound_dn: String::new(),
                        encrypted: true,
                        operation: sts_directory::Operation::Delete,
                    });
                    match out.error {
                        Some(e) => Err(delete_refusal(&stored.dn, e)),
                        None => Ok(stored),
                    }
                });
                Ok((gone?, rows))
            },
            || DeleteRefused::Changed,
        )?;
        for row in rows {
            self.shared.deps.audit.audit(&row);
        }
        Ok(stored)
    }

    // Who makes a member of the remote PEPs' group a service account.
    fn remote_peps(&self) -> Designator {
        let deps = &self.shared.deps;
        Designator {
            dir: self.shared.door.dir().clone(),
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            secrets: deps.persistence.cluster_secrets(),
            credentials: deps.credentials.clone(),
            logout: deps.logout.clone(),
            audit: deps.audit.clone(),
        }
    }

    // `accountState.endEverything()`: what somebody holds, ended.
    fn end_everything(&self, name: &str, by: &str) -> usize {
        let options = sts_logout::TerminateOptions {
            by: by.to_string(),
            channel: "internal".to_string(),
            initiating_entity: "admin".to_string(),
            no_provider_command: true,
            ..Default::default()
        };
        match self.shared.deps.logout.terminate(name, &[], &options) {
            Ok(done) => done["terminated"].as_array().map_or(0, Vec::len),
            Err(e) => {
                tracing::error!(
                    "scim: what {name} holds could not all be ended: {e}"
                );
                0
            }
        }
    }

    // `accountState.directoryChanged()`: a lock written or taken off by a
    // directory write. A disable ends what the account holds, before the
    // request that made it is answered.
    fn lock_changed(&self, name: &str, disabled: bool) {
        let ended = disabled.then(|| {
            self.end_everything(
                name,
                "an administrator disabling the account through the \
                 directory (modify)",
            )
        });
        let (word, set) = if disabled {
            ("DISABLED", "set")
        } else {
            ("enabled", "cleared")
        };
        let tail = ended.map_or(String::new(), |n| {
            format!("; {n} live item(s) were ended")
        });
        self.shared.deps.audit.audit(&json!({
            "action":
                if disabled { "account.disable" } else { "account.enable" },
            "actor": "", "channel": "internal", "protocol": "Directory",
            "target": name,
            "summary": format!(
                "{name}'s account was {word} by a directory write \
                 (pwdAccountLockedTime {set}){tail}"),
            "detail": {
                "username": name, "attribute": "pwdAccountLockedTime",
                "write": "modify",
                "ended": ended.map_or(String::new(), |n| n.to_string()),
            },
        }));
    }

    // `claimCreate()`: one scope and value, waited for while another
    // request of this process has it, and claimed from every other node.
    // Node asks the store again for five seconds; here a name another node
    // is making is refused at once. `None` for one this operation has
    // already.
    fn claim_name(
        &self,
        scope: &str,
        value: &str,
        what: &str,
    ) -> Result<Option<(String, Json)>, NotHeld> {
        use sts_cluster::scheduler::ClaimRefused;
        if value.len() > 1024 {
            let head: String = what.chars().take(48).collect();
            return Err(NotHeld::Name(format!(
                "\"{head}…\" is longer than this service can coordinate a \
                 create of. Choose a shorter name."
            )));
        }
        let taken = || {
            NotHeld::Taken(format!(
                "\"{what}\" is being created by another request at this \
                 moment. One entry per name: it was not created twice."
            ))
        };
        let realm_id = realm::current_id();
        let name = format!("{realm_id}\n{scope}\n{value}");
        if self.names.has(&name) {
            return Ok(None);
        }
        let names = &self.shared.names;
        if !names.take(&name, std::time::Duration::from_secs(5)) {
            return Err(taken());
        }
        let asked = self
            .shared
            .deps
            .claims
            .claim(scope, value, &realm_id, 120_000.0);
        self.runtime
            .block_on(asked)
            .map(|claim| Some((name.clone(), claim.handle)))
            .map_err(|why| {
                names.give_back(&name);
                match why {
                    ClaimRefused::Held => taken(),
                    ClaimRefused::Store(e) => {
                        tracing::error!(
                            "{}ldap: a create's claim could not be asked \
                             for: {e}",
                            tag(codes::STS_LDAP_0093)
                        );
                        NotHeld::Store(format!(
                            "This service could not confirm that \"{what}\" \
                             is not being created by another request at \
                             this moment, so it was not created. Try again."
                        ))
                    }
                }
            })
    }
}

// A group's members by DN, with whether each is a `memberUid`.
fn member_dns(tree: &Tree, r: usize, held: &Attributes) -> Vec<(String, bool)> {
    let users = tree.users_dn(r);
    let of = |name: &str| {
        held.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    let mut out: Vec<(String, bool)> = of("member")
        .into_iter()
        .chain(of("uniqueMember"))
        .map(|dn| (dn, false))
        .collect();
    out.extend(
        of("memberUid")
            .into_iter()
            .map(|uid| (format!("uid={uid},{users}"), true)),
    );
    out
}

// `dnForResourceId()` and what is there: a person, or a group.
fn located<'t>(
    tree: &'t Tree,
    r: usize,
    id: &str,
    person: bool,
) -> Option<&'t Entry> {
    let entry = tree.entry_by_uuid(r, id).or_else(|| tree.get(r, id))?;
    let wanted = if person {
        tree.is_person_dn(r, &entry.dn)
    } else {
        !tree.group_rule(r, &entry.dn, &entry.attributes).is_empty()
    };
    wanted.then_some(entry)
}

fn group_entry(tree: &Tree, r: usize, entry: &Entry) -> GroupEntry {
    let members = member_dns(tree, r, &entry.attributes)
        .into_iter()
        .map(|(dn, _)| {
            let there = tree.get(r, &dn);
            Member {
                is_group: there.is_some_and(|e| {
                    !tree.group_rule(r, &e.dn, &e.attributes).is_empty()
                }),
                present: there.is_some(),
                dn,
            }
        })
        .collect();
    GroupEntry {
        entry: entry.clone(),
        members,
    }
}

// A write by the directory's own hand, stamped as the door says: the entry
// as `put_entry()` left it, with these instants. The write was journalled.
fn stamp(tree: &mut Tree, r: usize, dn: &str, created: &str, modified: &str) {
    let Some(mut entry) = tree.get(r, dn).cloned() else {
        return;
    };
    entry.created_at = Some(created.to_string());
    entry.modified_at = Some(modified.to_string());
    for (name, at) in
        [("createtimestamp", created), ("modifytimestamp", modified)]
    {
        entry
            .attributes
            .insert(name.to_string(), vec![at.to_string()]);
    }
    let id = tree.realms()[r].id.clone();
    tree.restore(&id, vec![entry]);
}

// What an entry holds apart from the instants.
fn without_instants(held: &Attributes) -> Attributes {
    held.iter()
        .filter(|(k, _)| {
            !matches!(k.as_str(), "createtimestamp" | "modifytimestamp")
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Names being made, each with its claim's handle.
type Claimed = Vec<(String, Json)>;

/// THE NAMES AN OPERATION HAS MADE, which are its own until its unit of
/// work has ended: until then nobody can read them, or they are never made
/// at all. A later write of the same operation (a Bulk that deletes a
/// person and makes them again) has them already.
struct OwnNames {
    shared: Arc<Shared>,
    runtime: Handle,
    kept: Mutex<Claimed>,
}

impl OwnNames {
    fn kept(&self) -> std::sync::MutexGuard<'_, Claimed> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn has(&self, name: &str) -> bool {
        self.kept().iter().any(|(one, _)| one == name)
    }

    // Kept to the operation's end; or, where there is no operation, given
    // back once what was made is written down, when any node can read it.
    // Where the store refused it the claim runs out by itself.
    fn keep(self: Arc<Self>, made: Claimed) {
        if sts_core::unit::inside() {
            self.kept().extend(made);
            let of = Arc::as_ptr(&self) as usize;
            sts_core::unit::hold_once(of, || OnEnd(self));
            return;
        }
        let shared = self.shared.clone();
        let _in = self.runtime.enter();
        sts_core::unit::background("names of what was written", async move {
            let written = shared.deps.persistence.settle_writes().await;
            if let Err(e) = &written {
                tracing::debug!("ldap: a create's claim runs out: {e}");
            }
            Self::give_back(&shared, made, written.is_ok()).await;
        });
    }

    async fn give_back(shared: &Shared, names: Claimed, released: bool) {
        for (name, handle) in names {
            if released {
                shared.deps.claims.release(&handle).await;
            }
            shared.names.give_back(&name);
        }
    }
}

struct OnEnd(Arc<OwnNames>);

impl Drop for OnEnd {
    fn drop(&mut self) {
        let names = std::mem::take(&mut *self.0.kept());
        let shared = self.0.shared.clone();
        let _in = self.0.runtime.enter();
        sts_core::unit::background("an operation's names", async move {
            OwnNames::give_back(&shared, names, true).await;
        });
    }
}

/// The names of a create, held across every node until it is settled.
struct HeldNames {
    of: Arc<OwnNames>,
    // Each by its name in this process and its claim's handle.
    handles: Claimed,
}

impl HeldNames {
    fn release(&mut self) {
        for (name, handle) in std::mem::take(&mut self.handles) {
            let shared = &self.of.shared;
            self.of
                .runtime
                .block_on(shared.deps.claims.release(&handle));
            shared.names.give_back(&name);
        }
    }
}

impl Held for HeldNames {
    // A name that was not made is given back now.
    fn settle(mut self: Box<Self>, succeeded: bool) {
        if succeeded {
            self.of.clone().keep(std::mem::take(&mut self.handles));
        } else {
            self.release();
        }
    }
}

impl Drop for HeldNames {
    fn drop(&mut self) {
        self.release();
    }
}

impl Directory for People {
    fn users_dn(&self) -> String {
        self.read(|t, r| t.users_dn(r))
    }
    fn max_entries(&self) -> u64 {
        self.setting("ldap.maxEntries")
            .as_int()
            .max(0)
            .unsigned_abs()
    }
    fn person(&self, id: &str) -> Option<Entry> {
        self.read(|t, r| located(t, r, id, true).cloned())
    }
    fn people(&self) -> Vec<Entry> {
        self.read(|t, r| {
            t.realms()[r]
                .entries
                .values()
                .filter(|e| t.is_person_dn(r, &e.dn))
                .cloned()
                .collect()
        })
    }
    fn is_windowed(&self) -> bool {
        false
    }
    fn person_named(&self, user_name: &str) -> Option<Entry> {
        self.read(|t, r| t.existing_user_entry(r, user_name).cloned())
    }
    fn people_holding(&self, attribute: &str) -> Vec<Entry> {
        let name = attribute.to_lowercase();
        self.read(|t, r| {
            t.realms()[r]
                .entries
                .values()
                .filter(|e| !e.values(&name).is_empty())
                .filter(|e| t.is_person_dn(r, &e.dn))
                .cloned()
                .collect()
        })
    }
    fn user_name_of(&self, entry: &Entry) -> String {
        Tree::person_name_of(entry)
    }
    fn groups_of(&self, dn: &str) -> Vec<(String, String)> {
        self.read(|t, r| {
            t.groups_of_person(r, dn)
                .groups
                .into_iter()
                .map(|g| (g.dn, g.cn))
                .collect()
        })
    }
    fn find_principal(&self, principal: &str) -> Option<String> {
        let folded = sts_registers::persona::plain_identity_key(principal);
        self.read(|t, r| {
            t.locate(r, principal)
                .or_else(|| t.locate(r, &folded))
                .filter(|e| t.is_person_dn(r, &e.dn))
                .map(|e| e.dn.clone())
        })
    }

    fn create_person(
        &self,
        person: &NewPerson<'_>,
        still: Still<'_>,
    ) -> Result<String, NotCreated> {
        let mut options = json!({ "invent": person.invent });
        match person.by {
            Some(by) => {
                options["origin"] = json!("scim");
                options["requiredExempt"] = json!("scim");
                // Only an OAuth caller has one; its locale policy gives the
                // person a language where the resource names none.
                options["application"] = json!(by.client_id());
                options["note"] = json!(format!(
                    "provisioned over SCIM 2.0 ({})",
                    by.scheme().facts().id
                ));
            }
            None => {
                options["origin"] = json!("hoba");
                options["note"] = json!("created by a HOBA key registration");
            }
        }
        let refused = |code: ErrorCode, why: String| NotCreated {
            code: Some(code),
            existing: false,
            errors: vec![why],
        };
        self.door().act(
            |dir| {
                if !still() {
                    // The service has its own words for it.
                    return Err(refused(codes::STS_AUTHN_0200, String::new()));
                }
                let made = PersonWriter {
                    dir: dir.clone(),
                    mode: self.shared.deps.mode.clone(),
                    selected: self.shared.deps.selected.clone(),
                }
                .create(person.user_name, &options);
                match made.value["dn"].as_str() {
                    Some(dn) if made.code.is_none() => Ok(dn.to_string()),
                    _ => Err(NotCreated {
                        code: made.code,
                        existing: made.value.get("existing").is_some(),
                        errors: made.value["errors"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|e| text_of(Some(e)))
                            .collect(),
                    }),
                }
            },
            || {
                refused(
                    codes::STS_LDAP_0092,
                    "The directory was being written by others all the \
                     while. Try again."
                        .to_string(),
                )
            },
        )
    }

    fn whole(&self, write: &mut dyn FnMut() -> bool) {
        let kept = sts_core::unit::savepoint_blocking(&self.runtime, || {
            write().then_some(()).ok_or(())
        });
        if kept.is_err() && sts_core::unit::inside() {
            // The copy still shows what was taken back.
            self.door().refresh();
        }
    }

    fn undo_create(&self, dn: &str) -> Result<(), String> {
        if sts_core::unit::inside() {
            // `whole()` takes it back, with everything written since.
            return Ok(());
        }
        match self.remove(dn, None, Create::Person(dn), &|| true) {
            Ok(_) => Ok(()),
            Err(why) => Err(format!("{why:?}")),
        }
    }

    // `populateVcAttributesAt()`: only what is absent, and only in a mode
    // that makes values up.
    fn invent(&self, dn: &str) {
        let mode = &self.shared.deps.mode;
        if mode.predicate("inventsClaimValues") != Some(true) {
            return;
        }
        let done = self.door().act(
            |dir| {
                let mut tree =
                    dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(r) = LiveDir::realm_index(&tree, &realm::current_id())
                else {
                    return Ok(());
                };
                let Some(stored) = located(&tree, r, dn, true).cloned() else {
                    return Ok(());
                };
                let key = sts_registers::persona::plain_identity_key(
                    &Tree::person_name_of(&stored),
                );
                let mut held = stored.attributes.clone();
                for (name, value) in
                    sts_registers::persona::Persona::generated_for(
                        &key,
                        &self.shared.deps.selected.names(),
                    )
                {
                    if held.get(&name).is_none_or(Vec::is_empty) {
                        held.insert(name, vec![value]);
                    }
                }
                if held == stored.attributes {
                    return Ok(());
                }
                let _own = ProtectedFields::enter_directory();
                tree.put_entry(
                    r,
                    &stored.dn,
                    &pairs_of(&held),
                    stored.origin.as_deref(),
                    None,
                )
                .map_err(|e| e.message)?;
                let at = stored.created_at.clone().unwrap_or_default();
                stamp(&mut tree, r, &stored.dn, &at, &at);
                Ok(())
            },
            || "the directory never held still".to_string(),
        );
        if let Err(why) = done {
            tracing::warn!("scim: nothing was made up for {dn}: {why}");
        }
    }

    fn write_person(
        &self,
        read: &Entry,
        attributes: &Attributes,
        writing: Writing<'_>,
        still: Still<'_>,
    ) -> Result<(), WriteRefused> {
        let writer = || match writing.by {
            Some(by) if !writing.completes_create => {
                let mut one = self.principal(by);
                if writing.derived_name {
                    // `filling(['cn'])`: a name the policy derived is not
                    // one the caller asked to change.
                    one.grants.push(Grant::new(&read.dn, &["cn"]));
                }
                Some(one)
            }
            _ => None,
        };
        let verified = self.door().act(
            |dir| {
                if !still() {
                    return Err(WriteRefused::Changed);
                }
                let principal = writer();
                let mut tree =
                    dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
                let r = LiveDir::realm_index(&tree, &realm::current_id())
                    .ok_or(WriteRefused::Changed)?;
                let stored = tree
                    .get(r, &read.dn)
                    .cloned()
                    .ok_or(WriteRefused::Changed)?;
                if stored.attributes != read.attributes {
                    return Err(WriteRefused::Changed);
                }
                if !tree.is_person_dn(r, &stored.dn) {
                    return Err(WriteRefused::Other(Reason {
                        code: Some(codes::STS_LDAP_0048),
                        why: "notAPerson".to_string(),
                    }));
                }
                if Self::belongs_to_another(&tree, r, &stored, attributes) {
                    return Err(WriteRefused::Changed);
                }
                let mut held = attributes.clone();
                // `verifyWrittenMail()`: an address a trusted source wrote.
                let mail = first(attributes, "mail").to_string();
                let was = first(&stored.attributes, "mail");
                let verified =
                    !mail.is_empty() && !mail.eq_ignore_ascii_case(was);
                if verified {
                    held.retain(|k, _| {
                        !k.eq_ignore_ascii_case("stsMailVerified")
                    });
                    held.insert("stsmailverified".to_string(), vec![mail]);
                }
                let _who = match &principal {
                    Some(p) => ProtectedFields::enter(p.clone()),
                    None => ProtectedFields::enter_directory(),
                };
                let origin = stored.origin.as_deref().unwrap_or("scim");
                tree.put_entry(
                    r,
                    &stored.dn,
                    &pairs_of(&held),
                    Some(origin),
                    None,
                )
                .map_err(|e| match e.code {
                    Some(c) if c == codes::STS_LDAP_0308 => {
                        WriteRefused::Protected(e.message)
                    }
                    code => WriteRefused::Other(Reason {
                        code,
                        why: e.message,
                    }),
                })?;
                let created = stored.created_at.clone().unwrap_or_default();
                let modified = stored.modified_at.clone().unwrap_or_default();
                let now = tree.get(r, &stored.dn).cloned();
                let same = now.as_ref().is_some_and(|e| {
                    without_instants(&e.attributes)
                        == without_instants(&stored.attributes)
                });
                let at = if same
                    || (writing.completes_create && modified == created)
                {
                    modified
                } else {
                    now.and_then(|e| e.modified_at).unwrap_or_default()
                };
                stamp(&mut tree, r, &stored.dn, &created, &at);
                Ok(verified && !same)
            },
            || WriteRefused::Changed,
        )?;
        if verified {
            self.shared.deps.audit.audit(&json!({
                "action": "mail.verified", "actor": "", "protocol": "LDAP",
                "channel": "internal", "target": read.dn,
                "summary": format!(
                    "the address of {} is verified: it was written by a \
                     trusted source (scim)", read.dn),
                "detail": { "source": "scim" },
            }));
        }
        let was = !first(&read.attributes, LOCK).is_empty();
        let now = !first(attributes, LOCK).is_empty();
        if was != now {
            self.lock_changed(&Tree::person_name_of(read), now);
        }
        Ok(())
    }

    fn delete_person(
        &self,
        id: &str,
        read: Option<&Entry>,
        still: Still<'_>,
    ) -> Result<(), DeleteRefused> {
        let gone = self.remove(id, read, Create::Person(id), still)?;
        let name = Tree::person_name_of(&gone);
        self.end_everything(&name, "a SCIM DELETE");
        Ok(())
    }

    fn group(&self, id: &str) -> Option<GroupEntry> {
        self.read(|t, r| located(t, r, id, false).map(|e| group_entry(t, r, e)))
    }
    fn groups(&self) -> Vec<GroupEntry> {
        self.read(|t, r| {
            t.realms()[r]
                .entries
                .values()
                .filter(|e| !t.group_rule(r, &e.dn, &e.attributes).is_empty())
                .map(|e| group_entry(t, r, e))
                .collect()
        })
    }
    fn name_usable_in_dn(&self, name: &str) -> bool {
        !name.is_empty()
            && !name.contains([',', '=', '+', '<', '>', '#', ';', '"', '\\'])
    }
    fn group_dn_for(&self, name: &str) -> String {
        self.read(|t, r| groups::Groups { tree: t, r }.group_dn_for(name))
    }

    fn write_group(
        &self,
        dn: &str,
        read: Option<&Entry>,
        attributes: &Attributes,
        by: &Caller,
        still: Still<'_>,
    ) -> Result<bool, WriteRefused> {
        let peps = self.remote_peps();
        let designated = RefCell::new(Vec::new());
        let write = |claimed: &str| {
            self.door().act(
                |dir| {
                    if !still() {
                        return Err(NotWritten::Refused(WriteRefused::Changed));
                    }
                    let principal = self.principal(by);
                    let mut tree =
                        dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
                    let r = LiveDir::realm_index(&tree, &realm::current_id())
                        .ok_or(NotWritten::Refused(
                        WriteRefused::Changed,
                    ))?;
                    let stored = tree.get(r, dn);
                    if stored.map(|e| &e.attributes)
                        != read.map(|e| &e.attributes)
                    {
                        return Err(NotWritten::Refused(WriteRefused::Changed));
                    }
                    let made = stored.is_none();
                    let _who = ProtectedFields::enter(principal);
                    let _claim = (!claimed.is_empty())
                        .then(|| RosterClaim::hold(claimed));
                    let before = peps.before(&tree, r, dn);
                    groups::write_group(
                        &self.shared.deps.settings,
                        &mut tree,
                        r,
                        dn,
                        pairs_of(attributes),
                        "scim",
                    )
                    .map_err(group_refusal)?;
                    *designated.borrow_mut() =
                        peps.joined(&mut tree, r, dn, &before);
                    Ok(made)
                },
                || NotWritten::Refused(WriteRefused::Changed),
            )
        };
        // The register's own way with a claim, told what it asks of an
        // answer; the answer itself is kept beside it.
        let last = RefCell::new(None);
        let claims = self.shared.registers.roster.claims(&realm::current_id());
        let told = write_with_claim(claims.as_ref(), |claimed| {
            let done = write(claimed);
            let answer = match &done {
                Ok(_) => json!({ "ok": true }),
                Err(NotWritten::NeedsClaim(key)) => json!({ "ok": false,
                    "reason": NEEDS_CLAIM, "claimKey": key }),
                Err(NotWritten::Refused(_)) => json!({ "ok": false }),
            };
            *last.borrow_mut() = Some(done);
            Outcome::ok(answer)
        });
        match last.into_inner() {
            Some(Ok(made)) => {
                peps.told(designated.into_inner());
                Ok(made)
            }
            Some(Err(NotWritten::Refused(why))) => Err(why),
            Some(Err(NotWritten::NeedsClaim(_))) | None => {
                Err(WriteRefused::Roster(Reason {
                    code: told.code,
                    why: text_of(told.answer["errors"].get(0)),
                }))
            }
        }
    }

    fn delete_group(
        &self,
        id: &str,
        read: Option<&Entry>,
        still: Still<'_>,
    ) -> Result<(), DeleteRefused> {
        self.remove(id, read, Create::Group(id), still).map(|_| ())
    }

    fn id_of_dn(&self, dn: &str) -> String {
        self.read(|t, r| t.get(r, dn).map(Entry::entry_uuid))
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| dn.to_string())
    }
    fn dn_of_id(&self, id: &str) -> Result<String, String> {
        self.door()
            .read(|t, r| {
                t.entry_by_uuid(r, id)
                    .map_or_else(|| id.to_string(), |e| e.dn.clone())
            })
            .ok_or_else(|| "This realm has no directory.".to_string())
    }
    fn same_dn(&self, a: &str, b: &str) -> bool {
        dn_key(a) == dn_key(b)
    }

    fn hold(&self, what: Create<'_>) -> Result<Box<dyn Held>, NotHeld> {
        let wanted: Vec<(&str, String, &str)> = match what {
            Create::Person(name) | Create::Rename(name) => {
                let mut all =
                    vec![("directory.username", name.to_lowercase(), name)];
                if self.name_usable_in_dn(name) {
                    let dn = format!("uid={name},{}", self.users_dn());
                    all.insert(0, ("directory.dn", dn_key(&dn), name));
                }
                all
            }
            Create::Group(name) => {
                let dn = self.group_dn_for(name);
                vec![("directory.dn", dn_key(&dn), name)]
            }
            Create::HobaKey(kid) => {
                vec![("scim.hoba-kid", kid.to_string(), kid)]
            }
        };
        if sts_core::unit::inside() {
            // An operation writes to its end, and whoever is to wait for it
            // waits here, with no name taken.
            self.door().turn();
        }
        // What is held is given back where a later one is not had.
        let mut held = Box::new(HeldNames {
            of: self.names.clone(),
            handles: Vec::new(),
        });
        for (scope, value, name) in wanted {
            held.handles.extend(self.claim_name(scope, &value, name)?);
        }
        Ok(held)
    }
}

/// Why a group was not written.
enum NotWritten {
    /// The roster's claim on this state is all that is missing.
    NeedsClaim(String),
    Refused(WriteRefused),
}

// `writeGroupEntry()`'s refusals, as SCIM reads them.
fn group_refusal(why: groups::WriteRefusal) -> NotWritten {
    let other = |code, why: &str| {
        WriteRefused::Other(Reason {
            code: Some(code),
            why: why.to_string(),
        })
    };
    NotWritten::Refused(match why {
        groups::WriteRefusal::NotAGroup => {
            other(codes::STS_LDAP_0048, "notAGroup")
        }
        groups::WriteRefusal::Full(_) => {
            WriteRefused::Full(Some(codes::STS_LDAP_0007))
        }
        groups::WriteRefusal::NoParent(_) => {
            other(codes::STS_LDAP_0006, "noParent")
        }
        groups::WriteRefusal::Dangling(missing) => {
            WriteRefused::Dangling(Some(codes::STS_LDAP_0212), missing)
        }
        groups::WriteRefusal::Roster(refused) => match refused.claim_key {
            Some(key) => return NotWritten::NeedsClaim(key),
            None => WriteRefused::Roster(Reason {
                code: Some(refused.code),
                why: refused.sentence,
            }),
        },
        groups::WriteRefusal::Stored(e)
            if e.code == Some(codes::STS_LDAP_0308) =>
        {
            WriteRefused::Protected(e.message)
        }
        groups::WriteRefusal::Stored(e) => WriteRefused::Other(Reason {
            code: e.code,
            why: e.message,
        }),
    })
}

// The directory's refusals of a delete, as SCIM reads them.
fn delete_refusal(dn: &str, why: sts_directory::LdapError) -> DeleteRefused {
    let code = why.code;
    let is = |one: ErrorCode| code == Some(one);
    if is(codes::STS_LDAP_0077) {
        tracing::warn!(
            "{}ldap: refused to delete {dn}: it is the realm's bootstrap \
             administrator.",
            tag(codes::STS_LDAP_0077)
        );
        DeleteRefused::Bootstrap(code)
    } else if is(codes::STS_LDAP_0014) {
        DeleteRefused::NotLeaf(code)
    } else if is(codes::STS_ADMIN_1135) {
        DeleteRefused::LastSecurityAdministrator(why.message)
    } else {
        tracing::error!("ldap: {dn} was not deleted: {}", why.message);
        DeleteRefused::Absent(code)
    }
}

// ---------------------------------------------------------------------------
// THE POLICIES AND THE REGISTERS
// ---------------------------------------------------------------------------

impl PersonPolicy for People {
    fn derive_common_name(&self, attributes: &mut Attributes) -> bool {
        use sts_policy::kinds::attributes::AttributePolicy;
        let mut held = object_of(attributes);
        let derived = AttributePolicy::derive_common_name(&mut held);
        if derived {
            *attributes = held
                .into_iter()
                .map(|(k, v)| {
                    let values = match v {
                        Json::Array(all) => {
                            all.iter().map(|v| text_of(Some(v))).collect()
                        }
                        one => vec![text_of(Some(&one))],
                    };
                    (k, values)
                })
                .collect();
        }
        derived
    }
    fn create_refusal(
        &self,
        user_name: &str,
        attributes: &Attributes,
    ) -> Option<String> {
        self.attributes
            .create_refusal(user_name, &object_of(attributes))
    }
    fn edit_refusal(
        &self,
        user_name: &str,
        before: &Attributes,
        after: &Attributes,
    ) -> Option<String> {
        self.attributes.edit_refusal(
            user_name,
            &object_of(before),
            &object_of(after),
        )
    }
}

impl RealmAttributes for People {
    fn definitions(&self) -> Vec<Definition> {
        self.attributes
            .definitions()
            .into_iter()
            .map(|d| Definition {
                name: d.name,
                label: d.label,
                syntax: d.syntax,
                multi: d.multi,
                description: d.description,
            })
            .collect()
    }
    fn required(&self) -> Option<Vec<String>> {
        self.attributes.required()
    }
    fn check_values(
        &self,
        name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        self.attributes.check_values(name, values)
    }
}

impl FederationLinks for People {
    // `FederationLinks.resolveRequest()`.
    fn resolve(
        &self,
        relationship: Option<&Json>,
        issuer: Option<&Json>,
        subject: Option<&Json>,
    ) -> Result<String, Reason> {
        let refused = |code, why: String| {
            Err(Reason {
                code: Some(code),
                why,
            })
        };
        let id = text_of(relationship).trim().to_string();
        let record = self
            .shared
            .door
            .dir()
            .container(&realm::current_id(), "federations")
            .and_then(|(_, rows)| {
                rows.iter()
                    .find(|e| !id.is_empty() && e.first("cn") == Some(&id))
                    .cloned()
            })
            .filter(|e| e.first("fedrole") == Some("service-provider"));
        let Some(record) = record else {
            return refused(
                codes::STS_FED_0105,
                if id.is_empty() {
                    "Name the relationship the link is through.".to_string()
                } else {
                    format!(
                        "There is no service-provider-side relationship \
                         called \"{id}\" in this realm; a link is to a \
                         partner this service consumes from."
                    )
                },
            );
        };
        let peer = record.first("fedpeer").unwrap_or("").trim().to_string();
        let asked = text_of(issuer);
        let issuer = if asked.is_empty() {
            &peer
        } else {
            asked.trim()
        };
        if !peer.is_empty()
            && issuer != peer
            && record.first("fedprotocol") != Some("ssf")
        {
            return refused(
                codes::STS_FED_0106,
                format!(
                    "The relationship \"{id}\" verifies responses from \
                     \"{peer}\", so a link through it names that issuer; \
                     \"{issuer}\" could never match."
                ),
            );
        }
        let subject = text_of(subject).trim().to_string();
        match link_problem(&id, issuer, &subject) {
            "" => Ok(format!("{id} {issuer} {subject}")),
            why => refused(
                codes::STS_FED_0106,
                format!("That link cannot be written: {why}."),
            ),
        }
    }
    fn holders(&self, value: &str) -> Vec<(String, String)> {
        self.read(|t, r| {
            t.people_linked(r, value)
                .into_iter()
                .map(|e| (e.dn.clone(), Tree::person_name_of(e)))
                .collect()
        })
    }
    fn parse(&self, value: &str) -> Option<Link> {
        let (relationship, rest) = value.split_once(' ')?;
        let (issuer, subject) = rest.split_once(' ')?;
        let part = |s: &str| (!s.is_empty()).then(|| s.to_string());
        Some(Link {
            relationship: part(relationship)?,
            issuer: part(issuer)?,
            subject: part(subject)?,
        })
    }
}

// `FederationLinks.linkProblem()`.
fn link_problem(id: &str, issuer: &str, subject: &str) -> &'static str {
    let blank = |s: &str| s.is_empty() || s.contains(char::is_whitespace);
    let units = |s: &str| s.encode_utf16().count();
    if blank(id) {
        "the relationship id is empty or contains white space"
    } else if blank(issuer) {
        "the issuer is empty or contains white space — it is the partner's \
         entity ID or `iss`, which never does"
    } else if subject.trim().is_empty() {
        "the subject is empty"
    } else if subject.contains(['\r', '\n']) {
        "the subject contains a line break"
    } else if units(id) + units(issuer) + units(subject) + 2 > LINK_MAX {
        "the link would be longer than 2048 characters"
    } else {
        ""
    }
}

impl Authority for People {
    fn holds_security(&self, user_name: &str) -> Result<bool, String> {
        let held = self.rbac().roles_of(user_name);
        if held["available"] != json!(true) {
            return Err("the console's roster could not be read".to_string());
        }
        Ok(held["security"] == json!(true) && held["open"] != json!(true))
    }
    fn application_holds_security(&self, name: &str) -> Result<bool, String> {
        let who = Who::subject(true, name, true);
        Ok(self
            .roles()
            .roles_of(&who)
            .iter()
            .any(|r| r == "SECURITY_ADMIN"))
    }
    // By the name given and by the key it is filed under. The directory
    // answers for a lock somebody else committed since, and for one that
    // comes before the operation ends.
    fn is_disabled(&self, user_name: &str) -> Result<bool, String> {
        let raw = user_name.trim();
        let key = sts_registers::persona::plain_identity_key(raw);
        let live = &self.shared.deps.live;
        Ok([raw, &key].iter().any(|name| {
            self.person_named(name).is_some_and(|e| {
                let at = normalize_dn(Some(&e.dn));
                live.stops(&realm::current_id(), &at, "lock", |e| {
                    e.is_none_or(|e| !first(&e.attributes, LOCK).is_empty())
                })
            })
        }))
    }
    // `adminRbac.administers()`: a console role by a group, or the realm's
    // bootstrap administrator.
    fn administers(&self, user_name: &str) -> Result<bool, String> {
        let rbac = self.rbac();
        let held = rbac.roles_of(user_name);
        if held["available"] != json!(true) {
            return Err("the console's roster could not be read".to_string());
        }
        let by_group = held["groups"].as_array().is_some_and(|g| !g.is_empty());
        let boot = rbac.bootstrap_state();
        let same = |a: &str| {
            let name = boot["username"].as_str().unwrap_or("");
            !name.is_empty() && a.trim().eq_ignore_ascii_case(name)
        };
        let named = same(user_name)
            || boot["dn"].as_str().is_some_and(|dn| {
                !dn.is_empty() && dn_key(dn) == dn_key(user_name)
            });
        Ok(by_group || (boot["seeded"] == json!(true) && named))
    }
    // `roles.roleGroupOf()`: a group that confers one of this service's own
    // roles is kept out of SCIM (#2733).
    fn confers_role(&self, group: &str) -> Result<bool, String> {
        let wanted = match group.trim().split_once('=') {
            Some((_, rest)) => rest.split(',').next().unwrap_or(""),
            None => group,
        };
        let wanted = wanted.trim();
        if wanted.is_empty() {
            return Ok(false);
        }
        let named = |g: &str| g.trim().eq_ignore_ascii_case(wanted);
        // The groups the group-held built-in roles are held through.
        let held_through = [
            "roles.remotePepGroup",
            "roles.xacmlUserGroup",
            "roles.authzenPepGroup",
            "roles.pivKeyRecoveryGroup",
        ];
        if held_through
            .iter()
            .any(|key| named(self.setting(key).as_str()))
        {
            return Ok(true);
        }
        let native = |row: &sts_registers::roles::NativeRole| {
            self.roles()
                .console_role_groups(row)
                .iter()
                .any(|g| named(g))
                || row.seed_groups.iter().any(|g| named(g))
        };
        Ok(NATIVE_ROLES.iter().any(native)
            || self.roles().all().iter().any(|role| {
                role.native && role.groups.iter().any(|g| named(g))
            }))
    }
}

impl Audit for People {
    // `auditScim()`.
    fn done(&self, what: &Done<'_>) {
        let verb = match what.action.rsplit('.').next().unwrap_or("") {
            "create" => "created",
            "delete" => "deleted",
            _ => "updated",
        };
        self.shared.deps.audit.audit(&json!({
            "action": what.action, "actor": what.by.principal(),
            "protocol": "SCIM", "channel": "http", "target": what.target,
            "summary": format!("SCIM {verb} {}", what.target),
            "detail": { "attributes": what.attributes },
        }));
    }
}

impl Configuration for People {
    fn settings(&self) -> Settings {
        settings_of(&self.shared.deps.settings)
    }
}

fn settings_of(settings: &sts_core::settings::Settings) -> Settings {
    let on = |key: &str| settings.value_of(key).as_bool();
    let int = |key: &str| settings.value_of(key).as_int();
    let count = |key: &str| usize::try_from(int(key)).unwrap_or(0);
    Settings {
        enabled: on("scim.enabled"),
        invent_on_create: on("scim.inventOnCreate"),
        max_results: int("scim.maxResults"),
        bulk_max_operations: count("scim.bulkMaxOperations"),
        bulk_max_payload_size: count("scim.bulkMaxPayloadSize"),
        protect_administrators: on("scim.protectAdministrators"),
        security_group: settings
            .value_of("admin.securityGroup")
            .as_str()
            .to_string(),
    }
}

// ---------------------------------------------------------------------------
// WHO IS ASKING
// ---------------------------------------------------------------------------

/// What this process keeps of a realm. It goes with the realm.
#[derive(Default)]
struct Kept {
    challenges: Arc<Challenges>,
    monitor: Arc<Monitor>,
}

type ByRealm = Arc<Mutex<HashMap<String, Kept>>>;

/// The authorization server, the sessions, the passwords and the policy.
struct Credentials {
    shared: Arc<Shared>,
    people: Arc<People>,
    runtime: Handle,
}

impl Tokens for Credentials {
    // `dpop.presentedAccessToken(req, res, 'the SCIM endpoints')`.
    fn present(&self, sent: &Presented<'_>) -> Result<Token, TokenRefused> {
        let target = sent.target.split('?').next().unwrap_or("");
        let in_query = sent.target.split_once('?').is_some_and(|(_, q)| {
            sts_oauth::js::form_decode(q)
                .iter()
                .any(|(k, _)| k == "access_token" || k == "token")
        });
        let ask = sts_oauth::userinfo::UserinfoAsk {
            any_audience: false,
            query: String::new(),
            base: sent.base.to_string(),
            method: sent.method.to_string(),
            htu: format!("{}{target}", sent.base),
            authorization: sent.authorization.unwrap_or("").to_string(),
            dpop: sent.dpop.map(str::to_string),
            content_type: String::new(),
            body: String::new(),
            token_in_query: in_query,
            peer_der: sent
                .connection
                .presented_certificate()
                .map(<[u8]>::to_vec),
        };
        let userinfo = &self.shared.deps.oauth.userinfo;
        match self
            .runtime
            .block_on(userinfo.presented(&ask, "the SCIM endpoints"))
        {
            Ok(t) if t.verified => Ok(Token::Verified {
                dpop: t.scheme == "dpop",
                claims: t.claims,
                jkt: (!t.jkt.is_empty()).then_some(t.jkt),
            }),
            Ok(_) => Ok(Token::Unverified),
            Err(a) => Err(TokenRefused {
                status: Some(a.status),
                code: a.code,
                detail: described(&a),
                headers: a
                    .headers
                    .iter()
                    .filter(|(k, _)| {
                        k.eq_ignore_ascii_case("www-authenticate")
                            || k.eq_ignore_ascii_case("dpop-nonce")
                    })
                    .cloned()
                    .collect(),
            }),
        }
    }
    fn is_revoked(&self, jti: &str) -> bool {
        self.shared.deps.oauth.tokens.register.is_revoked(jti)
    }
    fn name_of(&self, subject: &str) -> Option<String> {
        if !subject.to_lowercase().starts_with("urn:uuid:") {
            return None;
        }
        self.people
            .read(|t, _| t.name_for_subject(&realm::current_id(), subject))
            .pipe_some()
    }
}

/// A name that is one.
trait PipeSome {
    fn pipe_some(self) -> Option<String>;
}

impl PipeSome for String {
    fn pipe_some(self) -> Option<String> {
        (!self.is_empty()).then_some(self)
    }
}

// `capturedDescription()`: the refusal's own sentence.
fn described(answer: &sts_oauth::answer::Answer) -> Option<String> {
    let sts_oauth::answer::Body::Json(body) = &answer.body else {
        return None;
    };
    text_of(body.get("error_description")).pipe_some()
}

impl Passwords for Credentials {
    // `websecurity.doorBlocked()`: guesses are counted where a password is
    // checked at all.
    fn is_blocked(&self, sent: &Presented<'_>, name: &str) -> bool {
        self.verifies()
            && self
                .shared
                .deps
                .limits
                .blocked(
                    BASIC_DOOR,
                    sent.address.unwrap_or(""),
                    name,
                    &limit(sent),
                )
                .is_some()
    }
    fn verify(&self, name: &str, password: &str) -> Password {
        let credentials = self.shared.deps.credentials.clone();
        let (who, secret) = (name.to_string(), password.to_string());
        let options = sts_credentials::credentials::VerifyOptions {
            via: Some("SCIM HTTP Basic".to_string()),
            door: Some("scim".to_string()),
            ..Default::default()
        };
        // scrypt belongs on a crypto thread.
        let work = self
            .shared
            .deps
            .threads
            .crypto
            .run(move || credentials.verify(&who, &secret, &options));
        let verdict = match self.runtime.block_on(work) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("scim: a password was not checked: {e}");
                return Password::Refused(None);
            }
        };
        let reason = verdict.value["reason"].as_str().unwrap_or("");
        if verdict.value["ok"] != json!(true) {
            return if reason == "reserved-refusal" {
                Password::Reserved(verdict.code)
            } else {
                Password::Refused(verdict.code)
            };
        }
        match verdict.value["appPassword"]["name"].as_str() {
            Some(app) if reason == "app-password" => {
                Password::App(app.to_string())
            }
            _ => Password::Accepted,
        }
    }
    fn failed(&self, sent: &Presented<'_>, name: &str) {
        if self.verifies() {
            let counted = self.shared.deps.limits.attempt(
                BASIC_DOOR,
                sent.address.unwrap_or(""),
                name,
                &limit(sent),
            );
            tracing::debug!(ok = %counted.value["ok"], "scim: a guess counted");
        }
    }
    fn succeeded(&self, sent: &Presented<'_>, name: &str) {
        if self.verifies() {
            self.shared.deps.limits.succeeded(
                BASIC_DOOR,
                sent.address.unwrap_or(""),
                name,
                true,
            );
        }
    }
    fn shared_digest_password(&self) -> String {
        let settings = &self.shared.deps.settings;
        settings
            .value_of("scim.digestPassword")
            .as_str()
            .to_string()
    }
}

// By the name alone where there is no address (`IDENTITY_ONLY`).
fn limit(sent: &Presented<'_>) -> sts_credentials::limits::Limit {
    use sts_credentials::limits::Limit;
    if sent.address.is_none_or(str::is_empty) {
        return Limit::IDENTITY_ONLY;
    }
    Limit {
        identity: None,
        address: None,
    }
}

impl Credentials {
    // A mode that cannot be told is the one that checks.
    fn verifies(&self) -> bool {
        self.shared
            .deps
            .mode
            .predicate("verifiesCredentials")
            .unwrap_or(true)
    }
}

fn session_of(held: &Json) -> Session {
    Session {
        id: text_of(held.get("id")),
        user_name: text_of(held["user"].get("username")),
        acr: text_of(held.get("acr")),
        authenticated: held.get("authenticated") != Some(&Json::Bool(false)),
    }
}

impl Sessions for Credentials {
    fn of(&self, sent: &Presented<'_>) -> Option<Session> {
        let request = sts_authn::ports::Request {
            cookie: sent.cookie?.to_string(),
            address: sent.address.unwrap_or("").to_string(),
            url: sent.target.to_string(),
            ..Default::default()
        };
        self.shared
            .deps
            .sessions
            .session_of(&request, false)
            .map(|s| session_of(&s))
    }
    // `sessionFor()`: a record that a credential was accepted, one for each
    // caller, and nothing that can be presented.
    fn record(&self, caller: &Caller, key: &str) -> Result<Session, String> {
        let who = caller.principal();
        let mut detail = Object::new();
        for (name, value) in [
            ("key", json!(key)),
            ("cookie", json!(false)),
            ("application", json!(caller.client_id())),
            // Node reads this off its identity register, which the token
            // endpoint told: a client is nobody to make a person of.
            ("isClient", json!(caller.is_client())),
            (
                "summary",
                json!(format!(
                    "{who} authenticated at /scim/v2 over {}; session created",
                    caller.scheme().facts().id
                )),
            ),
            (
                "note",
                json!(
                    "A SCIM credential was presented and accepted. This \
                     session is a RECORD that it was, not a thing that can \
                     be presented in its place: every SCIM request \
                     authenticates again."
                ),
            ),
        ] {
            detail.insert(name.to_string(), value);
        }
        let mut response = sts_authn::ports::Response::default();
        let started = self.shared.deps.sessions.start_session(
            &mut response,
            who,
            &["pwd".to_string()],
            "1",
            "SCIM",
            &mut detail,
            None,
        );
        // Whoever signed in for the first time has an entry now.
        self.shared.door.refresh();
        started.map(|s| session_of(&s)).ok_or_else(|| {
            format!("refused ({})", text_of(detail.get("refusedWith")))
        })
    }
}

impl Access for Credentials {
    // `scopePolicy.declares()`.
    fn declares(&self, application: &str, scope: &str) -> bool {
        self.shared.declares(application, scope)
    }
    fn console_groups(&self, name: &str) -> Vec<String> {
        self.people.rbac().roles_of(name)["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|g| text_of(g.get("cn")))
            .collect()
    }
    fn check(&self, ask: &Ask<'_>) -> Result<(), (Option<ErrorCode>, String)> {
        let mut asked = json!({
            "resource": "scim",
            "action": if ask.need == Some(Need::Write) { "write" }
                      else { "read" },
            "subject": {
                "name": ask.name,
                // A `Caller` is somebody whose credential was verified.
                "authenticated": true,
                "sessionId": ask.session,
            },
            "context": {
                "method": ask.method,
                "path": ask.target,
                "scheme": ask.caller.scheme().facts().id,
            },
        });
        if let Some(roles) = ask.roles {
            asked["requiredRoles"] = json!(roles);
        }
        if let Some(groups) = &ask.groups {
            asked["subject"]["groups"] = json!(groups);
        }
        let answer = self.shared.access.check(&asked);
        if answer.allowed {
            Ok(())
        } else {
            Err((answer.code, answer.why.text().to_string()))
        }
    }
}

/// The hashes, the clock and the randomness.
struct Machine;

impl DigestHashes for Machine {
    fn hex(&self, hash: &str, text: &str) -> Option<String> {
        sts_crypto::content_hash::http_digest_hash(hash, text)
    }
}

impl Host for Machine {
    fn now_ms(&self) -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
    // A challenge nobody could predict, or no answer.
    fn random(&self, bytes: usize) -> Vec<u8> {
        sts_crypto::random::or_stop(sts_crypto::random::random_bytes(bytes))
    }
}

impl Records for Credentials {
    // `recordAuthentication()`: what the scheme really checked, and nothing
    // where it checked nothing.
    fn signed_in(&self, caller: &Caller) -> Result<(), String> {
        let facts = caller.scheme().facts();
        let amr: &[&str] = match caller.scheme() {
            Scheme::Digest => &["pwd"],
            Scheme::Hoba => &["sig"],
            _ => &[],
        };
        self.shared.deps.records.record_authentication(
            &json!({
                "presented": caller.principal(), "protocol": "SCIM",
                "method": facts.name, "amr": amr, "note": caller.note(),
            }),
            None,
        );
        Ok(())
    }
    fn not_taken(&self, code: ErrorCode, target: &str, why: &str) {
        self.shared.deps.audit.failure(
            code.as_str(),
            &json!({
                "protocol": "SCIM", "channel": "http", "target": target,
                "summary": why, "outcome": "refused",
            }),
        );
    }
    fn key_registered(&self, key: &Registered) {
        self.shared.deps.audit.audit(&json!({
            "action": "user.update", "actor": key.username,
            "protocol": "SCIM", "channel": "http", "target": key.dn,
            "summary": format!(
                "a HOBA public key was registered for {}", key.username),
            "detail": {
                "attributes": text_of(key.body.get("attribute")),
                "kid": key.kid,
            },
        }));
    }
}

/// One realm's challenges, and a claim every node sees on what is spent.
struct Spending {
    here: Arc<Challenges>,
    shared: Arc<Shared>,
    runtime: Handle,
}

impl Ledger for Spending {
    fn issued(&self, kind: Kind, key: &str, now: i64, bounds: &Bounds) {
        self.here.issued(kind, key, now, bounds);
    }
    fn issued_at(&self, kind: Kind, key: &str) -> Option<i64> {
        self.here.issued_at(kind, key)
    }
    fn forget(&self, kind: Kind, key: &str) {
        self.here.forget(kind, key);
    }
    fn is_spent(&self, kind: Kind, key: &str, value: &str) -> bool {
        self.here.is_spent(kind, key, value)
    }
    fn spend(
        &self,
        kind: Kind,
        key: &str,
        value: &str,
        now: i64,
        bounds: &Bounds,
    ) -> Spent {
        use sts_cluster::scheduler::ClaimRefused;
        let issued = self.here.issued_at(kind, key).unwrap_or(now);
        let spent = self.here.spend(kind, key, value, now, bounds);
        if spent != Spent::First {
            return spent;
        }
        let scope = match kind {
            Kind::Digest => "scim.digest-nonce-count",
            Kind::Hoba => "scim.hoba-signature",
        };
        let left = (bounds.lifetime_ms - (now - issued)).max(1000);
        let claimed = self.runtime.block_on(self.shared.deps.claims.claim(
            scope,
            &format!("{key}\n{value}"),
            &realm::current_id(),
            left as f64,
        ));
        match claimed {
            Ok(_) => Spent::First,
            Err(ClaimRefused::Held) => Spent::Elsewhere,
            Err(ClaimRefused::Store(e)) => Spent::Unknown(e),
        }
    }
}

/// The certificate on the connection: what it says of its holder, and its
/// DER, which a token may be bound to.
struct Shown {
    is: Certificate,
    der: Option<Vec<u8>>,
}

impl Connection for Shown {
    fn certificate(&self) -> Certificate {
        self.is.clone()
    }
    fn presented_certificate(&self) -> Option<&[u8]> {
        self.der.as_deref()
    }
}

// ---------------------------------------------------------------------------
// THE ROUTES
// ---------------------------------------------------------------------------

/// A request as it arrived, taken off the wire.
struct Arrived {
    method: String,
    path: String,
    /// The realm's segment, taken off before the routes are matched.
    prefix: String,
    query: String,
    base: String,
    headers: HeaderMap,
    address: String,
    body: String,
    /// The connection's client certificate.
    certificate: Shown,
}

/// A request of `/scim/v2/*` under way.
struct Taken {
    arrived: Arrived,
    call: Call,
    request: Request,
    began: std::time::Instant,
}

/// How often one operation of a BulkRequest is done, where another request
/// changes the same entry first every time.
const TRIES: usize = 5;

// An operation whose unit was refused: nothing of it was kept. 409 and not
// 503: RFC 7644 section 3.12 has no 503 for an operation's error.
fn lost(step: Step, why: &sts_core::unit::Refusal) -> Came {
    let (status, detail) = match why.conflict {
        Some(_) => (
            409,
            "Another request changed the same resource at the same time, \
             and nothing of this operation was kept. Send it again.",
        ),
        None => (
            500,
            "This operation could not be stored, and nothing of it was kept.",
        ),
    };
    tracing::warn!("{}scim: {}", tag(why.code), why.why);
    let error = sts_scim::error::ScimError::new(status, None, detail);
    Came::refused(step, error.coded(why.code))
}

impl Arrived {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    // `req.originalUrl`: as the client sent it, its realm in front.
    fn target(&self) -> String {
        let sent = format!("{}{}", self.prefix, self.path);
        if self.query.is_empty() {
            sent
        } else {
            format!("{sent}?{}", self.query)
        }
    }
}

/// SCIM.
pub struct Scim {
    shared: Arc<Shared>,
    attributes: Arc<PersonAttributes>,
    kept: ByRealm,
    /// When the counting started, which is when the process did.
    since_ms: i64,
}

impl Scim {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let attributes = Arc::new(PersonAttributes::new(
            shared.door.dir().clone(),
            shared.deps.settings.clone(),
            shared.deps.mode.clone(),
        ));
        let kept = ByRealm::default();
        let gone = kept.clone();
        shared.deps.lifecycle.on_remove(Arc::new(move |id: &str| {
            gone.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(id);
        }));
        Arc::new(Scim {
            shared,
            attributes,
            kept,
            since_ms: Machine.now_ms(),
        })
    }

    // The realm's settings and its mode, as the turnstile reads them.
    fn auth_settings(&self) -> AuthSettings {
        let d = &self.shared.deps;
        let on = |key: &str| d.settings.value_of(key).as_bool();
        let text = |key: &str| d.settings.value_of(key).as_str().to_string();
        let int = |key: &str| d.settings.value_of(key).as_int();
        let most = |key: &str| usize::try_from(int(key)).unwrap_or(0);
        // A predicate that cannot be told is answered as product's is.
        let is = |name: &str, product: bool| {
            d.mode.predicate(name).unwrap_or(product)
        };
        AuthSettings {
            enabled: on("scim.enabled"),
            bearer: on("scim.authBearer"),
            basic: on("scim.authBasic"),
            digest: on("scim.authDigest"),
            hoba: on("scim.authHoba"),
            cookie: on("scim.authCookie"),
            client_cert: on("scim.authClientCert"),
            discovery: on("scim.authDiscovery"),
            realm: text("scim.authRealm"),
            scope_read: text("scim.scopeRead"),
            scope_write: text("scim.scopeWrite"),
            digest_md5: d.mode.value_in_force("scim.digestMd5").as_bool(),
            digest_nonce_seconds: int("scim.digestNonceSeconds"),
            max_digest_nonces: most("scim.maxDigestNonces"),
            hoba_max_age_seconds: int("scim.hobaMaxAgeSeconds"),
            max_hoba_challenges: most("scim.maxHobaChallenges"),
            max_hoba_seen: most("scim.maxHobaSeen"),
            verifies_credentials: is("verifiesCredentials", true),
            opens_test_controls: is("opensTestControls", false),
            auto_creates: is("autoCreates", false),
            restricts_unscoped_people: is("restrictsUnscopedPeople", true),
        }
    }

    fn of_realm<T>(&self, f: impl FnOnce(&Kept) -> T) -> T {
        let mut all = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        f(all.entry(realm::current_id()).or_default())
    }

    // The library over this realm.
    fn endpoint(&self, runtime: &Handle) -> Endpoint {
        let people = Arc::new(People {
            shared: self.shared.clone(),
            attributes: self.attributes.clone(),
            runtime: runtime.clone(),
            names: Arc::new(OwnNames {
                shared: self.shared.clone(),
                runtime: runtime.clone(),
                kept: Mutex::default(),
            }),
        });
        let door = Arc::new(Credentials {
            shared: self.shared.clone(),
            people: people.clone(),
            runtime: runtime.clone(),
        });
        let here = self.of_realm(|kept| kept.challenges.clone());
        Endpoint {
            service: Deps {
                directory: people.clone(),
                attributes: people.clone(),
                policy: people.clone(),
                links: people.clone(),
                authority: people.clone(),
                audit: people.clone(),
                configuration: people.clone(),
            },
            auth: AuthDeps {
                tokens: door.clone(),
                passwords: door.clone(),
                sessions: door.clone(),
                access: door.clone(),
                ledger: Arc::new(Spending {
                    here,
                    shared: self.shared.clone(),
                    runtime: runtime.clone(),
                }),
                hashes: Arc::new(Machine),
                host: Arc::new(Machine),
                records: door,
                directory: people,
            },
            cells: Arc::new(OneCell),
        }
    }

    // Takes a request off the wire and answers it on the blocking pool.
    async fn serve(
        self: Arc<Self>,
        request: HttpRequest,
        work: fn(&Scim, &Handle, &Arrived) -> Response,
    ) -> Response {
        let d = &self.shared.deps;
        d.oauth.reload_directory();
        d.oauth.ensure_keys().await;
        let is = self.shown(request.headers(), request.extensions()).await;
        let arrived = self.arrived(&request, is);
        let runtime = Handle::current();
        let me = self.clone();
        self.shared
            .waiting(arrived.address.clone(), move || {
                work(&me, &runtime, &arrived)
            })
            .await
            .unwrap_or_else(|why| broken(&why))
    }

    // `/scim/v2/*`. A BulkRequest's operations are driven from here, the
    // request's own task, each in a unit of its own: it stands when the
    // others fail, and is done again where somebody else was faster.
    async fn serve_scim(self: Arc<Self>, request: HttpRequest) -> Response {
        let d = &self.shared.deps;
        d.oauth.reload_directory();
        d.oauth.ensure_keys().await;
        let is = self.shown(request.headers(), request.extensions()).await;
        let mut taken = Taken {
            arrived: self.arrived(&request, is),
            call: Call::Unknown(String::new()),
            request: Request {
                method: Method::Get,
                base: String::new(),
                query: Vec::new(),
                body: String::new(),
            },
            began: std::time::Instant::now(),
        };
        let address = taken.arrived.address.clone();
        let (me, runtime) = (self.clone(), Handle::current());
        let first = self
            .shared
            .waiting(address.clone(), move || {
                let begun = me.begin(&runtime, &mut taken);
                (begun, taken)
            })
            .await;
        let (begun, taken) = match first {
            Ok((Some(begun), taken)) => (begun, taken),
            Ok((None, _)) => return undecodable(),
            Err(why) => return broken(&why),
        };
        let answer = match begun {
            Begun::Answered(answer) => *answer,
            Begun::Bulk(run) => {
                let taken = Arc::new(taken);
                return match self.operations(run, &taken, &address).await {
                    Ok(answer) => self.counted(&taken, answer),
                    Err(why) => broken(&why),
                };
            }
        };
        self.counted(&taken, answer)
    }

    // Does the operations of a BulkRequest, one after another.
    async fn operations(
        self: &Arc<Self>,
        run: Box<Bulking>,
        taken: &Arc<Taken>,
        address: &str,
    ) -> Result<Answer, String> {
        // What letting the caller in wrote is not the first item's.
        if let Err(why) = sts_core::unit::step().await {
            return Err(why.why);
        }
        let mut run = Arc::new(*run);
        while let Some(step) = Arc::make_mut(&mut run).begin() {
            let each = || {
                let me = self.clone();
                let (taken, run) = (taken.clone(), run.clone());
                let (step, runtime) = (step.clone(), Handle::current());
                self.shared.waiting(address.to_string(), move || {
                    me.endpoint(&runtime).operation(&run, &taken.request, step)
                })
            };
            let came = match sts_core::unit::item(TRIES, each).await {
                Ok(came) => came?,
                Err(why) => lost(step, &why),
            };
            Arc::make_mut(&mut run).keep(came);
        }
        Ok(Arc::unwrap_or_clone(run).answer())
    }

    // Counts an answer and puts it on the wire.
    fn counted(&self, taken: &Taken, answer: Answer) -> Response {
        let took = taken.began.elapsed().as_millis();
        self.of_realm(|kept| kept.monitor.clone()).answered(
            &taken.call,
            taken.request.method,
            &answer,
            &Seen {
                method: &taken.arrived.method,
                path: &taken.arrived.path,
                at_ms: Machine.now_ms(),
                took_ms: i64::try_from(took).unwrap_or(i64::MAX),
            },
        );
        respond(answer)
    }

    /// `attemptClientCertificate()`'s questions: revocation, and whom the
    /// gate says it names. A request with an `Authorization` header is not
    /// asked them, and neither is a certificate that did not verify.
    async fn shown(
        &self,
        headers: &HeaderMap,
        found: &axum::http::Extensions,
    ) -> Certificate {
        if headers.contains_key("authorization") {
            return Certificate::None;
        }
        let trust = &self.shared.deps.trust;
        let tls = found
            .get::<sts_tls::ConnectionFacts>()
            .and_then(|one| one.tls.as_ref());
        let Some(peer) = tls.and_then(|one| trust.verified_peer(one)) else {
            return Certificate::None;
        };
        let verdict = trust.revocation_of(&peer).await;
        if let Some(refused) = verdict.filter(|one| one.refused) {
            return Certificate::Revoked(Some(refused.code_of()), refused.why);
        }
        let fingerprint = Some(peer.fingerprint.clone());
        let subject = peer.subject.clone();
        let held =
            match trust.holder_of(&peer, &Entries(&self.shared.deps.people)) {
                Holder::One(held) => held,
                Holder::NotOne { why, .. } => return Certificate::Refused(why),
                Holder::NotStored { twice: true, why } => {
                    return Certificate::StoredTwice(why)
                }
                Holder::NotStored { twice: false, why } => {
                    return Certificate::NotStored(why)
                }
            };
        // A realm's authority vouches for that realm's own, and nobody
        // else's.
        let here = realm::current_id();
        if held.realm != here {
            return Certificate::Refused(format!(
                "the certificate is a TLS client certificate issued in the \
                 \"{}\" realm and this request is in \"{here}\"",
                held.realm
            ));
        }
        match (held.kind, held.stored_on) {
            ("application", _) => Certificate::Application {
                name: held.name,
                subject,
                fingerprint,
            },
            (_, Some(dn)) => Certificate::Stored {
                person: held.name,
                dn,
                subject,
                fingerprint,
            },
            _ => Certificate::Subject {
                dn: subject,
                fingerprint,
            },
        }
    }

    fn arrived(&self, request: &HttpRequest, is: Certificate) -> Arrived {
        let http = &self.shared.deps.http;
        let found = request.extensions();
        let over_tls = found.get::<sts_http::cookie_wire::OverTls>().is_some();
        let peer = found.get::<sts_http::client_address::Peer>().copied();
        let headers = request.headers().clone();
        let body = found
            .get::<sts_http::body::ParsedBody>()
            .and_then(|b| b.text.clone())
            .unwrap_or_default();
        Arrived {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            prefix: http.registry().current_prefix(),
            query: request.uri().query().unwrap_or("").to_string(),
            base: sts_authn_api::router::base_of(
                &self.shared.deps.settings,
                &headers,
                over_tls,
                &http.registry().current_prefix(),
            ),
            address: http.client_address_of(&headers, peer.as_ref()),
            headers,
            body,
            certificate: Shown {
                is,
                der: crate::family::presented_certificate(found),
            },
        }
    }

    // Lets a request in and answers it, a BulkRequest's operations aside.
    // `None` for a path that cannot be decoded.
    fn begin(&self, runtime: &Handle, taken: &mut Taken) -> Option<Begun> {
        let arrived = &taken.arrived;
        let method = match arrived.method.as_str() {
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "PATCH" => Method::Patch,
            "DELETE" => Method::Delete,
            // A HEAD is answered as the GET it is of.
            _ => Method::Get,
        };
        let rest = arrived.path.strip_prefix(BASE).unwrap_or("");
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let decoded: Option<Vec<String>> = rest
            .split('/')
            .map(sts_http::cors::percent_decode_strict)
            .collect();
        let decoded = decoded?;
        let all: Vec<&str> = decoded.iter().map(String::as_str).collect();
        let call = Call::of(method, &all);
        let target = arrived.target();
        let sent = Presented {
            method: &arrived.method,
            target: &target,
            base: &arrived.base,
            authorization: arrived.header("authorization"),
            cookie: arrived.header("cookie"),
            dpop: arrived.header("dpop"),
            address: Some(&arrived.address),
            connection: &arrived.certificate,
        };
        let request = Request {
            method,
            base: arrived.base.clone(),
            query: sts_oauth::js::form_decode(&arrived.query)
                .into_iter()
                .collect(),
            body: arrived.body.clone(),
        };
        taken.began = std::time::Instant::now();
        let begun = self.endpoint(runtime).begin(
            &self.auth_settings(),
            &sent,
            arrived.header("if-match"),
            &call,
            &request,
        );
        taken.call = call;
        taken.request = request;
        Some(begun)
    }

    // `description()`: what this surface is, with its counters.
    fn description(&self, base: &str) -> Json {
        let most = self.shared.deps.settings.value_of("ldap.maxEntries");
        let store = self
            .shared
            .door
            .read(|t, r| {
                let users = t.users_dn(r);
                let alice = format!("uid=alice,{users}");
                let held = &t.realms()[r].entries;
                sts_scim::surface::Store {
                    people: held
                        .values()
                        .filter(|e| t.is_person_dn(r, &e.dn))
                        .count(),
                    groups: held
                        .values()
                        .filter(|e| {
                            !t.group_rule(r, &e.dn, &e.attributes).is_empty()
                        })
                        .count(),
                    entries: held.len(),
                    max_entries: most.as_int().max(0).unsigned_abs(),
                    example_id: t
                        .get(r, &alice)
                        .map(Entry::entry_uuid)
                        .filter(|id| !id.is_empty())
                        .unwrap_or(alice),
                    groups_dn: t.groups_dn(r),
                    base_dn: t.realms()[r].base.clone(),
                    users_dn: users,
                }
            })
            .unwrap_or_default();
        let settings = settings_of(&self.shared.deps.settings);
        let auth = self.auth_settings();
        let mut out =
            sts_scim::surface::describe(base, &auth, &settings, &store);
        out["counters"] = self.of_realm(|kept| kept.monitor.snapshot());
        out["console"] = json!(format!("{base}/admin/scim"));
        out["managementApi"] = json!(format!("{base}/admin-api/scim"));
        out
    }

    // `GET /scim`: the description page, or the document it draws.
    fn describe(&self, _: &Handle, arrived: &Arrived) -> Response {
        let info = self.description(&arrived.base);
        let format = sts_oauth::js::form_decode(&arrived.query)
            .into_iter()
            .find(|(name, _)| name == "format")
            .map(|(_, value)| value)
            .filter(|value| !value.is_empty());
        let as_json = match format {
            Some(format) => format.eq_ignore_ascii_case("json"),
            None => prefers_json(arrived.header("accept").unwrap_or("")),
        };
        if as_json {
            return document(200, &info);
        }
        let view = json!({
            "kind": "scim", "document": info, "base": BASE,
            "verifiesCredentials": self.auth_settings().verifies_credentials,
        });
        let shells = self.shared.deps.surfaces.shells();
        let shell = shells.description(
            &arrived.headers,
            "",
            "/scim",
            "SCIM 2.0",
            &view,
        );
        let options = sts_http::shell::ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..Default::default()
        };
        sts_http::shell::serve(&arrived.headers, shell, &options)
    }

    // `scimJson()`. The outbound clients are `null`, as in a Node process
    // that never loaded them.
    fn console_view(&self, asked: &Asked<'_>) -> Json {
        let mut out = self.description(asked.base);
        if let Some(held) = out.as_object_mut() {
            held.remove("console");
            held.remove("managementApi");
        }
        out["mapping"] = sts_scim::surface::mapping();
        out["installed"] = json!(true);
        out["settings"] = asked
            .setup
            .map_or(Json::Null, |s| s.page_settings("/admin/scim"));
        out["scimClients"] = Json::Null;
        out["protocolEndpoints"] =
            sts_scim::surface::protocol_endpoints(asked.base);
        out
    }

    // `scimMonitorJson()`.
    fn metrics_view(&self, asked: &Asked<'_>) -> Json {
        let said = self.description(asked.base);
        let here = realm::current();
        let named = json!({ "id": here.id, "name": here.name });
        json!({
            "installed": true,
            "enabled": said["enabled"],
            "baseUrl": said["baseUrl"],
            "schemes": said["authentication"]["schemes"],
            "authRequired": said["authentication"]["required"],
            "store": said["store"],
            "counters": self.of_realm(
                |kept| kept.monitor.metrics(&named, self.since_ms)),
        })
    }

    // `POST /.well-known/hoba/register` (RFC 7486 section 7).
    fn register_key(&self, runtime: &Handle, arrived: &Arrived) -> Response {
        let form: HashMap<String, String> =
            sts_oauth::js::form_decode(&arrived.body)
                .into_iter()
                // The first of a name is the one `URLSearchParams.get()`
                // reads.
                .rev()
                .collect();
        let of = |name: &str| form.get(name).cloned().unwrap_or_default();
        let target = arrived.target();
        let sent = Presented {
            method: &arrived.method,
            target: &target,
            base: &arrived.base,
            authorization: arrived.header("authorization"),
            cookie: arrived.header("cookie"),
            dpop: None,
            address: Some(&arrived.address),
            connection: &arrived.certificate,
        };
        let endpoint = self.endpoint(runtime);
        let settings = self.auth_settings();
        let turnstile = Turnstile {
            deps: &endpoint.auth,
            settings: &settings,
        };
        let asked = Registration {
            public_key: of("pub"),
            kid: of("kid"),
            username: of("username"),
        };
        match turnstile.register_hoba_key(&sent, &asked) {
            Ok(done) => {
                let mut out = document(201, &done.body);
                out.headers_mut().insert(
                    HeaderName::from_static("hobareg"),
                    HeaderValue::from_static("regok"),
                );
                out
            }
            Err(why) => sts_http::mark(
                document(why.status, &json!({ "error": why.detail })),
                why.code,
            ),
        }
    }

    // `GET /.well-known/hoba/register`: what a registration is.
    fn describe_registration(&self, _: &Handle, arrived: &Arrived) -> Response {
        let users = self
            .shared
            .door
            .read(|t, r| t.users_dn(r))
            .unwrap_or_default();
        let base = &arrived.base;
        document(
            200,
            &json!({
                "what": "Client public key registration for HOBA (RFC 7486 \
                         section 7), which is one of the authentication \
                         schemes the SCIM endpoints here accept.",
                "enabled": self.auth_settings().offers(Scheme::Hoba),
                "method": "POST",
                "contentType": "application/x-www-form-urlencoded",
                "parameters": {
                    "pub": "REQUIRED. A PEM SubjectPublicKeyInfo block — an \
                            RSA public key. RFC 7486 registers algorithm 0 \
                            (RSA-SHA256) and 1 (RSA-SHA1); this service \
                            accepts 0.",
                    "username": "REQUIRED unless the request carries a \
                                 browser session cookie. Who the key is for. \
                                 This parameter is this service's own: RFC \
                                 7486 registers a key inside an \
                                 already-authenticated context and there is \
                                 rarely one here.",
                    "kid": "Optional. The key id you will send in the \
                            credential. Defaults to a hash of the key \
                            itself, so that two keys cannot claim one id.",
                },
                "answers": "On success, 201 with the header Hobareg: regok \
                            (RFC 7486 section 7) and a JSON body naming the \
                            kid, the username and the directory entry the \
                            key went on.",
                "thenAuthenticateWith":
                    "Authorization: HOBA result=\"kid.challenge.nonce.sig\"",
                "theChallengeIsOn": format!(
                    "any 401 from {BASE}, in a WWW-Authenticate header"),
                "nothingIsCheckedAboutTheRegistration":
                    "Anybody may register any key for any name, and the name \
                     is created in the directory if it is new. The SIGNATURE \
                     is then really verified, which is the half that makes \
                     this worth having — a signature check that passed \
                     anything would not be the scheme.",
                "storedAs": format!(
                    "{} on the person's entry under {users}, as \"<kid> \
                     <base64 DER>\". An ldapsearch and /admin/users show it.",
                    scim_auth::HOBA_ATTRIBUTE),
                "console": format!("{base}/admin/scim"),
                "surface": format!("{base}/scim"),
            }),
        )
    }
}

// Something of the service's own failed. It is said in SCIM's words and
// carries nothing of what it was.
fn broken(why: &str) -> Response {
    tracing::error!(
        "{}scim: a request could not be answered: {why}",
        tag(codes::STS_SCIM_0020)
    );
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
        "status": "500",
        "detail": "The request could not be answered.",
    });
    let out = made(500, SCIM_TYPE, format!("{body:#}"));
    sts_http::mark(out, codes::STS_SCIM_0020)
}

fn made(status: u16, kind: &'static str, body: String) -> Response {
    let has_body = !body.is_empty();
    let mut out = Response::new(axum::body::Body::from(body));
    *out.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = out.headers_mut();
    if has_body {
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static(kind),
        );
    }
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    out
}

// A document `res.send()` sent, so one with an ETag.
fn document(status: u16, body: &Json) -> Response {
    sent(status, JSON_TYPE, body)
}

fn sent(status: u16, kind: &'static str, body: &Json) -> Response {
    let text = format!("{body:#}");
    let (parts, _) = made(status, kind, text.clone()).into_parts();
    sts_http::express::send(parts.status, parts.headers, text, true)
}

// `surface_refusals`: a path the router could not decode never reaches a
// handler, and is answered in SCIM's shape.
fn undecodable() -> Response {
    let body = ScimError::new(
        400,
        Some(ScimType::InvalidSyntax),
        "The request body could not be read.",
    )
    .body();
    let mut out = sent(400, SCIM_TYPE, &body);
    out.extensions_mut().insert(sts_http::BeforeCors);
    sts_http::mark(out, codes::STS_HTTP_0014)
}

fn respond(answer: Answer) -> Response {
    let mut out = made(answer.status, SCIM_TYPE, answer.body);
    for (name, value) in &answer.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) else {
            tracing::warn!("scim: a header {name} could not be sent.");
            continue;
        };
        let set = [
            axum::http::header::CONTENT_TYPE,
            axum::http::header::CACHE_CONTROL,
        ];
        if set.contains(&name) {
            out.headers_mut().insert(name, value);
        } else {
            // One header for each challenge.
            out.headers_mut().append(name, value);
        }
    }
    match answer.code {
        Some(code) => sts_http::mark(out, code),
        None => out,
    }
}

impl Family for Scim {
    fn name(&self) -> &'static str {
        "scim"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        use axum::routing::{get, MethodRouter};
        type Work = fn(&Scim, &Handle, &Arrived) -> Response;
        let me = &self;
        let at = |work: Work| {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve(request, work)
        };
        let all = || {
            let me = me.clone();
            move |request: HttpRequest| me.clone().serve_scim(request)
        };
        let scim: MethodRouter = get(all())
            .post(all())
            .put(all())
            .patch(all())
            .delete(all())
            .fallback(crate::oauth::unrouted);
        axum::Router::new()
            .route(
                "/scim",
                get(at(Scim::describe)).fallback(crate::oauth::unrouted),
            )
            .route("/scim/v2/{*rest}", scim)
            .route(
                HOBA_REGISTER_PATH,
                get(at(Scim::describe_registration))
                    .post(at(Scim::register_key))
                    .fallback(crate::oauth::unrouted),
            )
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.shared.door.refresh();
        let body = match asked.operation_id {
            "getScim" => self.console_view(asked),
            "getScimMonitor" => self.metrics_view(asked),
            _ => return None,
        };
        Some(Answered {
            status: 200,
            body,
            code: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_answered_only_where_it_is_preferred() {
        assert!(prefers_json("application/json"));
        assert!(prefers_json("application/json, text/html;q=0.5"));
        assert!(!prefers_json("text/html, application/json;q=0.9"));
        assert!(!prefers_json("*/*"));
        assert!(!prefers_json(""));
    }

    // Two requests looked before either wrote: the second write finds it.
    #[test]
    fn a_name_or_a_subject_somebody_has_is_not_written_twice() {
        let _own = ProtectedFields::enter_directory();
        let mut tree = Tree::new("dc=example,dc=com");
        let users = tree.users_dn(0);
        let of = |uid: &str, link: &str| -> Attributes {
            [
                ("uid", uid),
                ("cn", uid),
                ("sn", uid),
                ("federationlink", link),
            ]
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
            .collect()
        };
        for (name, link) in [("ann", "partner - s1"), ("bob", "")] {
            let dn = format!("uid={name},{users}");
            tree.put_entry(0, &dn, &pairs_of(&of(name, link)), None, None)
                .unwrap();
        }
        let bob = tree.get(0, &format!("uid=bob,{users}")).unwrap().clone();
        let taken = |held: &Attributes| {
            People::belongs_to_another(&tree, 0, &bob, held)
        };
        assert!(taken(&of("ann", "")));
        assert!(taken(&of("bob", "partner - s1")));
        assert!(!taken(&of("bob", "partner - s2")));
        assert!(!taken(&of("robert", "")));
    }
}
