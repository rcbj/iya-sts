// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A TOKEN DOES NOT OUTLIVE THE AUTHORIZATION IT CARRIES
//! (`oauth-oidc/authorization_revocation.ts` and `token_redecision.ts`,
//! ASVS 5.0.0 8.3.2; `oauth2.revokeOnAuthorizationChange`, which product
//! mode turns on). A role, a group, a permission or a scope taken away ends
//! the outstanding tokens that carry it, and a policy that changed is asked
//! again about the tokens it governs.
//!
//! **THE DIRECTORY IS LISTENED TO, AND NO DOOR IS ASKED TO SAY IT**
//! ([`taken`]): a group, a role, a policy and a person are entries, so
//! whichever door wrote one is heard. An application's scope is told by the
//! register, which knows whether it was still granted another way.
//!
//! **THE CHANGE IS WRITTEN DOWN IN THE WRITER'S OWN UNIT**, so it stands or
//! falls with the write, and what is still to be done survives the process.
//! Then the work is done twice:
//!
//!   * at once, on the node that made the change, for the first
//!     [`SLICE`] subjects;
//!   * by the job, on one node, for every subject and at the earliest
//!     [`SETTLE_MS`] later. A token another node issued just before the
//!     change reaches the others within that time. Whoever did the first
//!     part, or stopped in the middle of it, does not matter.
//!
//! Doing it twice ends nothing more: a token is ended for what it carries
//! and by when its claims were read, and one already revoked is passed over.
//!
//! **THE TOKENS ARE FOUND BY THE REGISTER'S INDEX** (`token_index.rs`) and
//! never by a walk, whichever node issued them. The one exception is a
//! policy of the whole realm, which governs every token: those are read a
//! page at a time by the job, one walk for as many such changes as wait.
//!
//! The rows are Node's, under its handles, so a change one runtime wrote
//! down is worked on by the other. A unit that names a group, a permission
//! or an application's types is this runtime's own, and Node finds nothing
//! by it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Scope};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, RealmView, StoreSpec};
use sts_core::unit;
use sts_directory::EntryExt as _;
use sts_ldap::service_dn::normalize_dn;
use sts_oauth::grant_signals::Act;
use sts_oauth::token_index::type_key;
use sts_registers::applications::record::values_of;
use sts_store::live_directory::{EntryWrite, WriteObserver};

use crate::account_events::Change as Signal;
use crate::family::{Family, Shared};

mod redecide;
mod taken;
mod units;

use taken::{taken, Taken};
use units::{is_older, Carried, Holds, Memo, Unit, MARGIN_MS};

/// Node's handles.
const ROWS: &str = "oauth2.authorizationRevocations";
const CHUNKS: &str = "oauth2.authorizationRevocationChunks";
const JOB: &str = "oauth2.authorization-revocation";
const SWITCH: &str = "oauth2.revokeOnAuthorizationChange";

/// How many subjects are worked on at once (`SLICE`).
const SLICE: usize = 100;
/// `DRAIN_EVERY_MS`.
const EVERY_MS: i64 = 5_000;
/// How long the job leaves a change alone.
const SETTLE_MS: i64 = 10_000;
/// How many slices, and pages of a realm's tokens, one run works on: the
/// rest wait for the next.
const SLICES_PER_RUN: usize = 50;
const PAGES_PER_RUN: usize = 20;
const PAGE: usize = 500;
/// `ORPHAN_AGE_MS`.
const ORPHAN_AGE_MS: i64 = 120_000;
/// How long what the policies read of a person is taken to be so.
const READ_FOR: Duration = Duration::from_secs(5);

const AT_ONCE: &str = "the tokens that carry an authorization taken away: \
                       the write that took it stands whatever becomes of them";

/// A change that is not finished (`PendingRow`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Pending {
    id: String,
    change: String,
    target: String,
    why: String,
    actor: String,
    created_at: i64,
    subjects: usize,
    chunks: usize,
    cursor: usize,
    revoked: usize,
    failed: String,
    /// Every token of the realm is asked about, and how far that is.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    scan: bool,
    after: String,
    tested: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    covers: Vec<String>,
    covered_at: i64,
    /// The groups whose roles go with them, until they are known.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    through: Vec<String>,
    /// What those roles are.
    gained: Carried,
    /// The attributes of a person that changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attributes: Vec<String>,
    /// How many it was audited with; `None` while it was not.
    #[serde(skip_serializing_if = "Option::is_none")]
    said: Option<usize>,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// What the policies of a realm read of a person, and since when.
type Read = HashMap<String, (Instant, HashSet<String>)>;

pub struct Authorizations {
    me: Weak<Authorizations>,
    shared: Arc<Shared>,
    rows: RealmMap<Json>,
    chunks: RealmMap<Json>,
    read: Mutex<Read>,
}

/// The directory's writes. It holds the family weakly: the family holds the
/// directory.
struct Heard(Weak<Authorizations>);

impl WriteObserver for Heard {
    // A hot path (every write of the directory), so it carries no span.
    fn wrote(&self, realm: &str, writes: Vec<EntryWrite>) {
        let Some(me) = self.0.upgrade() else {
            return;
        };
        let deps = &me.shared.deps;
        let Some(one) = deps.registry.get(realm) else {
            return;
        };
        realm::run_sync(one.clone(), || {
            if !me.is_on() {
                return;
            }
            let base = deps.registry.base_dn_of(&one);
            let access = deps.settings.value_of("xacml.accessPolicy");
            let access = Some(access.as_str()).filter(|name| !name.is_empty());
            let access = access.unwrap_or("access-control");
            for change in taken(&writes, &base, access) {
                me.write_down(change);
            }
        });
    }
}

impl Authorizations {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let store = |handle: &str| {
            let spec = StoreSpec {
                tombstone: true,
                ..StoreSpec::persisted(handle)
            };
            let deps = &shared.deps;
            RealmMap::new(&deps.lifecycle, &deps.handles, spec)
        };
        let me = Arc::new_cyclic(|me| Authorizations {
            me: me.clone(),
            rows: store(ROWS),
            chunks: store(CHUNKS),
            read: Mutex::default(),
            shared: shared.clone(),
        });
        let heard = Heard(Arc::downgrade(&me));
        shared.deps.live.observed_by(Arc::new(heard));
        let told = Arc::downgrade(&me);
        shared.deps.signals.withdrawn_by(Box::new(move |change| {
            if let Some(me) = told.upgrade() {
                me.scope_withdrawn(change);
            }
        }));
        me
    }

    /// `enabled()`, of the ambient realm.
    // A hot path (every write of the directory): no span.
    fn is_on(&self) -> bool {
        let deps = &self.shared.deps;
        match deps.settings.value_of(SWITCH).as_str() {
            "on" => true,
            "off" => false,
            _ => deps.mode.revokes_tokens_on_authorization_change(),
        }
    }

    /// `announceScopeRemoval()`: the clients of a scope or a permission that
    /// an application's entry grants no more.
    fn scope_withdrawn(&self, change: &Signal) {
        let Signal::ScopeRemoved {
            identifier,
            attribute,
            scope,
            audience,
        } = change
        else {
            return;
        };
        if !self.is_on() {
            return;
        }
        let permission = format!("{audience}{scope}");
        let mut scopes = vec![scope.clone()];
        if !audience.is_empty() {
            scopes.push(permission.clone());
        }
        let carried = Carried {
            scopes,
            audience: audience.clone(),
            ..Carried::default()
        };
        let unit = if attribute == "oauthPermission" {
            Unit {
                grantees: permission,
                carried,
                ..Unit::default()
            }
        } else {
            Unit::of_client(identifier, Holds::Any, &carried)
        };
        let mut kept = Taken {
            change: "scope",
            target: identifier.clone(),
            why: format!(
                "\"{scope}\" is no longer granted through {attribute} on \
                 \"{identifier}\""
            ),
            units: vec![unit],
            ..Taken::default()
        };
        kept.change = match attribute.as_str() {
            "oauthPermission" => "oauthPermission remove",
            "oauthDelegatedPermission" => "oauthDelegatedPermission remove",
            _ => "oauthAllowedScope remove",
        };
        self.write_down(kept);
    }

    /// Whether a policy may read one of the attributes: yes where it is not
    /// known, and then it is asked again before anything is done.
    fn may_matter(&self, attributes: &[String]) -> bool {
        let read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        let held = read
            .get(&realm::current_id())
            .filter(|(at, _)| at.elapsed() < READ_FOR);
        held.is_none_or(|(_, names)| {
            attributes.iter().any(|one| names.contains(one))
        })
    }

    fn matters(&self, attributes: &[String]) -> bool {
        let names = redecide::attributes_read(&self.shared);
        let matters = attributes.iter().any(|one| names.contains(one));
        let held = (Instant::now(), names);
        self.read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(realm::current_id(), held);
        matters
    }

    /// `start()`: the change and its subjects, in the ambient realm and in
    /// the writer's unit, and the first slice once that is kept.
    fn write_down(&self, change: Taken) {
        if change.change == "attribute-changed"
            && !self.may_matter(&change.attributes)
        {
            return;
        }
        let id = match sts_crypto::random::random_uuid() {
            Ok(id) => id,
            Err(e) => return self.not_written(&change, &e.to_string()),
        };
        let here = realm::current_id();
        let (rows, chunks) =
            (self.rows.in_realm(&here), self.chunks.in_realm(&here));
        let now = now_ms();
        let slices = change.units.chunks(SLICE).enumerate();
        for (at, units) in slices {
            let row = json!({ "id": id, "createdAt": now, "units": units });
            chunks.set(&format!("{id}#{at}"), row);
        }
        let row = Pending {
            id: id.clone(),
            change: change.change.to_string(),
            subjects: change.units.len(),
            chunks: change.units.len().div_ceil(SLICE),
            created_at: now,
            scan: change.everybody,
            through: change.through,
            attributes: change.attributes,
            target: change.target,
            why: change.why,
            ..Pending::default()
        };
        rows.set(&id, json!(row));
        if row.scan {
            // The job's alone.
            return;
        }
        let me = self.me.clone();
        unit::after_commit(move || {
            // At the start there are no tokens this could be in time for.
            if tokio::runtime::Handle::try_current().is_err() {
                return;
            }
            let work = async move {
                let Some(me) = me.upgrade() else {
                    return;
                };
                let shared = me.shared.clone();
                let work = move || me.at_once(&id);
                if let Err(why) = shared.waiting(String::new(), work).await {
                    tracing::error!(
                        "{}oauth2: the tokens an authorization change ended \
                         are left to its job: {why}",
                        tag(codes::STS_OAUTH_1022)
                    );
                }
            };
            let work = realm::run(realm::current(), work);
            drop(unit::background(AT_ONCE, work));
        });
    }

    fn not_written(&self, change: &Taken, why: &str) {
        let code = codes::STS_OAUTH_1025;
        tracing::error!(
            "{}oauth2: after {}, the tokens to revoke could not be written \
             down, so they stand until they expire: {why}",
            tag(code),
            change.why
        );
        let row = Pending {
            change: change.change.to_string(),
            target: change.target.clone(),
            why: change.why.clone(),
            subjects: change.units.len(),
            ..Pending::default()
        };
        self.say(&row, 0, Some(code));
    }

    /// The first slice, on the node that made the change. A change of one
    /// slice is audited here with what it ended.
    fn at_once(&self, id: &str) {
        let rows = self.rows.in_realm(&realm::current_id());
        let Some(mut row) = read_row(&rows, id) else {
            return;
        };
        if !row.attributes.is_empty() && !self.matters(&row.attributes) {
            self.forget(&row);
            return;
        }
        self.gain(&mut row);
        let (ended, whole) = match self.units_of(&row, 0) {
            Some(units) => self.work(&row, &units, Some(SLICE)),
            None => (0, false),
        };
        row.revoked = ended;
        if whole && row.chunks <= 1 {
            row.said = Some(ended);
            self.say(&row, ended, None);
        }
        // The job may have taken it up where this was very late.
        rows.update(id, |held| {
            held["revoked"] = json!(row.revoked);
            held["gained"] = json!(row.gained);
            if let Some(members) = held.as_object_mut() {
                members.remove("through");
                if let Some(said) = row.said {
                    members.insert("said".into(), json!(said));
                }
            }
        });
    }

    fn units_of(&self, row: &Pending, at: usize) -> Option<Vec<Unit>> {
        let chunks = self.chunks.in_realm(&realm::current_id());
        let mut chunk = chunks.get(&format!("{}#{at}", row.id))?;
        serde_json::from_value(chunk["units"].take())
            .inspect_err(|e| tracing::debug!("a chunk cannot be read: {e}"))
            .ok()
    }

    fn forget(&self, row: &Pending) {
        let here = realm::current_id();
        let chunks = self.chunks.in_realm(&here);
        for at in 0..row.chunks {
            chunks.delete(&format!("{}#{at}", row.id));
        }
        self.rows.in_realm(&here).delete(&row.id);
    }

    /// `rolesConferredBy()`: the roles that name a group a person left, and
    /// what those permit.
    fn gain(&self, row: &mut Pending) {
        if row.through.is_empty() {
            return;
        }
        let names: HashSet<String> =
            row.through.iter().map(|one| one.to_lowercase()).collect();
        let found = self.shared.door.read(|tree, r| {
            let mut out = Carried::default();
            for role in tree.in_container(r, "roles") {
                let groups = role.values("rolemembergroup");
                if groups
                    .iter()
                    .any(|one| names.contains(&one.trim().to_lowercase()))
                {
                    out.roles.extend(role.first("cn").map(str::to_string));
                    let permits = role.values("rolepermission").iter();
                    out.scopes.extend(permits.map(|p| p.trim().to_string()));
                }
            }
            out
        });
        row.gained = found.unwrap_or_default();
        row.through.clear();
    }

    /// Revokes for each of the units, and for the first so many subjects
    /// they stand for where that is limited: how many tokens, and whether
    /// every subject was reached.
    fn work(
        &self,
        row: &Pending,
        units: &[Unit],
        most: Option<usize>,
    ) -> (usize, bool) {
        let shared = &self.shared;
        let here = realm::current_id();
        let why = if row.why.is_empty() {
            &row.change
        } else {
            &row.why
        };
        // At once, no token was issued since, but where a clock is ahead.
        // The job comes later, and by then the authorization may have been
        // given back and a token issued that rightly carries it: it takes
        // the time a directory may be behind, and no more.
        let margin = most.map_or(SETTLE_MS, |_| MARGIN_MS);
        let until = row.created_at + margin;
        let mut memo = Memo::new();
        let (mut ended, mut left) = (0, most.unwrap_or(usize::MAX));
        for unit in units {
            for one in self.subjects(unit, &row.gained) {
                if left == 0 {
                    return (ended, false);
                }
                left -= 1;
                let keys = one.keys();
                if keys.is_empty() {
                    continue;
                }
                let via = if one.redecide {
                    format!("a policy that now refuses it ({why})")
                } else {
                    format!("an authorization taken away ({why})")
                };
                let by = if one.redecide { "policy" } else { "admin" };
                let memo = std::cell::RefCell::new(&mut memo);
                ended += shared.deps.oauth.tokens.register.revoke_filed_under(
                    &here,
                    &keys,
                    &|record| {
                        one.takes(record, until, &mut |record| {
                            let mut memo = memo.borrow_mut();
                            redecide::refused(shared, record, &mut memo)
                        })
                    },
                    &via,
                    Act::by(by),
                    now_ms(),
                );
            }
        }
        (ended, true)
    }

    /// Who a unit stands for: a person by the name their tokens carry, the
    /// members of a group, the clients of an application.
    fn subjects(&self, unit: &Unit, gained: &Carried) -> Vec<Unit> {
        let carried = if unit.redecide {
            Carried::default()
        } else {
            unit.carried.and(gained)
        };
        let as_person = |person: String| Unit {
            person,
            redecide: unit.redecide,
            carried: carried.clone(),
            ..Unit::default()
        };
        if !unit.index.is_empty() {
            return vec![unit.clone()];
        }
        if !unit.group.is_empty() {
            let people = self.members_of(&unit.group);
            return people.into_iter().map(as_person).collect();
        }
        if !unit.dn.is_empty() || !unit.person.is_empty() {
            let mut names = self.names_of(&unit.dn);
            let given = unit.person.clone();
            if !given.is_empty() && !names.contains(&given) {
                names.push(given);
            }
            return names.into_iter().map(as_person).collect();
        }
        let apps = &self.shared.registers.apps;
        if !unit.declares.is_empty() {
            let declared = apps
                .get(&unit.declares)
                .or_else(|| apps.for_client_id(&unit.declares));
            let types = apps.access_types();
            let index: Vec<String> = types
                .iter()
                .filter(|(_, one)| {
                    declared.as_ref().is_some_and(|app| {
                        one["identifier"] == app["identifier"]
                    })
                })
                .map(|(name, _)| type_key(name))
                .collect();
            return if index.is_empty() {
                Vec::new()
            } else {
                vec![Unit::filed(index)]
            };
        }
        let mut clients = Vec::new();
        if !unit.grantees.is_empty() {
            for item in apps.listing() {
                let fields = &item.record.fields;
                let held = values_of(fields.get("oauthDelegatedPermission"));
                if held.iter().any(|one| one.trim() == unit.grantees) {
                    clients.push(item.record.identifier.clone());
                    clients.extend(values_of(fields.get("oauthClientId")));
                }
            }
        } else if !unit.client.is_empty() {
            clients.push(unit.client.clone());
            if let Some(app) = apps.get(&unit.client) {
                let ids = values_of(app["fields"].get("oauthClientId"));
                clients.extend(ids);
            }
        }
        let mut seen = HashSet::new();
        clients.retain(|one| seen.insert(one.clone()));
        let holder = unit.holder.unwrap_or_default();
        clients
            .iter()
            .map(|one| Unit::of_client(one, holder, &carried))
            .collect()
    }

    /// The names of whoever a DN or a role's value is, where they are there.
    fn names_of(&self, key: &str) -> Vec<String> {
        if key.is_empty() {
            return Vec::new();
        }
        let found = self.shared.door.read(|tree, r| {
            let entry = tree.locate(r, key)?;
            Some(sts_directory::Directory::person_name_of(entry))
        });
        match found.flatten() {
            Some(name) => vec![name],
            // Gone: by the name its DN had.
            None if key.contains('=') => {
                vec![sts_directory::Directory::username_of_dn(key)]
            }
            None => Vec::new(),
        }
    }

    /// The people of a group. One that was deleted in the same operation is
    /// not there to be asked: its own change names them.
    fn members_of(&self, group: &str) -> Vec<String> {
        let wanted = group.trim().to_lowercase();
        let keys = self.shared.door.read(|tree, r| {
            let base = &tree.realms()[r].base;
            let users = normalize_dn(Some(&format!("ou=users,{base}")));
            let is_it = |entry: &sts_directory::Entry| {
                let mut all = entry.values("cn").iter();
                all.any(|cn| cn.trim().to_lowercase() == wanted)
            };
            let entry = tree
                .get(r, &format!("cn={wanted},ou=groups,{base}"))
                .filter(|entry| is_it(entry))
                .or_else(|| {
                    let all = tree.in_container(r, "groups");
                    all.into_iter().find(|entry| is_it(entry))
                })?;
            Some(taken::members(Some(entry), &users))
        });
        let mut keys = match keys.flatten() {
            Some(keys) => keys,
            None => self.members_that_left(&wanted),
        };
        let mut seen = HashSet::new();
        keys.retain(|key| seen.insert(key.clone()));
        keys.iter().flat_map(|key| self.names_of(key)).collect()
    }

    fn members_that_left(&self, group: &str) -> Vec<String> {
        let rows = self.rows.in_realm(&realm::current_id()).entries();
        let mut out = Vec::new();
        for (id, _) in rows.iter().filter(|(_, row)| row["change"] == "group") {
            let Some(row) = read_row(&self.here(), id) else {
                continue;
            };
            for unit in (0..row.chunks)
                .filter_map(|at| self.units_of(&row, at))
                .flatten()
            {
                if unit.carried.groups.iter().any(|one| one == group) {
                    out.push(unit.dn);
                }
            }
        }
        out
    }

    // A hot path, an accessor: no span.
    fn here(&self) -> RealmView<Json> {
        self.rows.in_realm(&realm::current_id())
    }

    /// `record()`.
    fn say(&self, row: &Pending, ended: usize, code: Option<ErrorCode>) {
        if row.change == "attribute-changed" && ended == 0 && code.is_none() {
            return;
        }
        let why = if row.why.is_empty() {
            &row.change
        } else {
            &row.why
        };
        let mut detail = json!({ "change": row.change,
            "subjects": row.subjects, "revoked": ended });
        let of = if row.scan {
            detail["tested"] = json!(row.tested);
            format!("{} token record(s) decided again", row.tested)
        } else {
            format!("{} subject(s)", row.subjects)
        };
        let summary = format!("{ended} token(s) revoked: {why} ({of})");
        tracing::info!("oauth2: {summary}.");
        let mut said = json!({
            "action": "oauth2.authorization-change-revoked",
            "category": "admin", "actor": row.actor, "target": row.target,
            "protocol": "OAuth 2.0", "channel": "internal",
            "outcome": if code.is_some() { "error" } else { "success" },
            "summary": summary, "detail": detail,
        });
        if let Some(code) = code {
            said["errorCode"] = json!(code.as_str());
        }
        if self.shared.deps.audit.audit(&said).is_none() {
            tracing::debug!("a revocation's audit row was not kept.");
        }
    }

    /// `drain()`: every change that has settled, a slice at a time.
    fn drain(&self, ctx: &RunContext) -> Json {
        let rows = self.here();
        let settled = now_ms() - SETTLE_MS;
        let mut waiting: Vec<Pending> = rows
            .entries()
            .into_iter()
            .filter_map(|(id, row)| parsed(&id, row))
            .collect();
        waiting
            .sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        let mut slices = 0;
        let (mut revoked, mut finished) = self.walk(ctx, &waiting, settled);
        for mut row in waiting.into_iter().filter(|row| !row.scan) {
            if row.created_at > settled {
                continue;
            }
            if !row.attributes.is_empty() && !self.matters(&row.attributes) {
                self.forget(&row);
                finished += 1;
                continue;
            }
            self.gain(&mut row);
            while row.cursor < row.chunks {
                if slices >= SLICES_PER_RUN || !(ctx.still_owner)() {
                    rows.set(&row.id, json!(row));
                    return self.done(revoked, slices, finished);
                }
                slices += 1;
                match self.units_of(&row, row.cursor) {
                    Some(units) => {
                        let (ended, _) = self.work(&row, &units, None);
                        revoked += ended;
                        row.revoked += ended;
                    }
                    None => {
                        let code = codes::STS_OAUTH_1026;
                        tracing::error!(
                            "{}oauth2: slice {} of the tokens to revoke \
                             after {} is missing; its subjects keep their \
                             tokens until they expire.",
                            tag(code),
                            row.cursor,
                            row.why
                        );
                        row.failed = code.as_str().to_string();
                    }
                }
                row.cursor += 1;
                rows.set(&row.id, json!(row));
            }
            self.forget(&row);
            finished += 1;
            let code =
                (!row.failed.is_empty()).then_some(codes::STS_OAUTH_1026);
            match row.said {
                None => self.say(&row, row.revoked, code),
                Some(said) if row.revoked > said || code.is_some() => {
                    self.say(&row, row.revoked - said, code)
                }
                Some(_) => {}
            }
        }
        self.sweep();
        self.done(revoked, slices, finished)
    }

    fn done(&self, revoked: usize, slices: usize, finished: usize) -> Json {
        let waiting = self.here().entries().len();
        json!({ "ok": true, "revoked": revoked, "slices": slices,
                "finished": finished, "waiting": waiting })
    }

    /// `drainScans()`: the realm's tokens decided again, a page at a time.
    /// One walk is for every such change there was when it began; a later one
    /// is walked for by the next.
    fn walk(
        &self,
        ctx: &RunContext,
        waiting: &[Pending],
        settled: i64,
    ) -> (usize, usize) {
        let scans: Vec<&Pending> = waiting
            .iter()
            .filter(|row| row.scan && row.created_at <= settled)
            .collect();
        let begun = scans.iter().find(|row| !row.after.is_empty());
        let Some(first) = begun.or(scans.first()) else {
            return (0, 0);
        };
        let mut row = Pending::clone(first);
        if row.after.is_empty() {
            row.covers = scans.iter().map(|one| one.id.clone()).collect();
            let latest = scans.iter().map(|one| one.created_at).max();
            row.covered_at = latest.unwrap_or(row.created_at);
        }
        let (rows, here) = (self.here(), realm::current_id());
        let tokens = &self.shared.deps.oauth.tokens.register;
        let via = format!("a policy that now refuses it ({})", row.why);
        let before = row.revoked;
        for _ in 0..PAGES_PER_RUN {
            if !(ctx.still_owner)() {
                break;
            }
            let (page, next) = tokens.page(&here, &row.after, PAGE);
            let mut memo = Memo::new();
            for one in &page {
                let is = |name: &str| one[name] == json!(true);
                if !is("revocable")
                    || is("revoked")
                    || !is_older(one, row.covered_at + MARGIN_MS)
                {
                    continue;
                }
                row.tested += 1;
                if !redecide::refused(&self.shared, one, &mut memo) {
                    continue;
                }
                let jti = one["jti"].as_str().unwrap_or("");
                let by = Act::by("policy");
                if tokens.revoke(&here, jti, &via, by, now_ms()) {
                    row.revoked += 1;
                }
            }
            row.after = next;
            if row.after.is_empty() {
                for id in &row.covers {
                    rows.delete(id);
                }
                self.say(&row, row.revoked, None);
                return (row.revoked - before, row.covers.len());
            }
            rows.set(&row.id, json!(row));
        }
        (row.revoked - before, 0)
    }

    /// `sweepOrphans()`: the slices of a change that is gone.
    fn sweep(&self) {
        let rows = self.here();
        let chunks = self.chunks.in_realm(&realm::current_id());
        let now = now_ms();
        chunks.retain(|_, chunk| {
            let made = chunk["createdAt"].as_i64().unwrap_or(0);
            let id = chunk["id"].as_str().unwrap_or("");
            now - made < ORPHAN_AGE_MS || rows.get(id).is_some()
        });
    }
}

fn parsed(id: &str, row: Json) -> Option<Pending> {
    serde_json::from_value(row)
        .inspect_err(|e| {
            tracing::error!(
                "{}oauth2: the revocation {id} cannot be read: {e}",
                tag(codes::STS_OAUTH_1022)
            );
        })
        .ok()
}

fn read_row(rows: &RealmView<Json>, id: &str) -> Option<Pending> {
    parsed(id, rows.get(id)?)
}

impl Family for Authorizations {
    fn name(&self) -> &'static str {
        "authorization-revocation"
    }

    fn jobs(self: Arc<Self>) -> Vec<JobSpec> {
        let mut job = JobSpec::new(
            JOB,
            "Token revocation after an authorization change",
            "Revokes the outstanding tokens of the people and clients an \
             authorization change took something from, a slice at a time, \
             after the write revoked the first slice itself \
             (oauth2.revokeOnAuthorizationChange). A change a node did not \
             finish is finished by the next run on any node. Off in a realm \
             with nothing waiting.",
            "oauth-oidc/authorization_revocation.ts",
            Schedule::Every(Arc::new(|| EVERY_MS as f64)),
        );
        job.scope = Scope::Realm;
        let asked = self.clone();
        job.off = Some(Arc::new(move |id: &str| {
            let idle = asked.rows.in_realm(id).is_empty()
                && asked.chunks.in_realm(id).is_empty();
            Ok(if idle {
                "nothing is waiting to be revoked in this realm".to_string()
            } else {
                String::new()
            })
        }));
        let me = self;
        job.run = Some(Arc::new(move |ctx: RunContext| {
            let me = me.clone();
            Box::pin(async move {
                let shared = me.shared.clone();
                shared
                    .waiting(String::new(), move || me.drain(&ctx))
                    .await
                    .inspect_err(|why| {
                        tracing::error!(
                            "{}oauth2: a run of {JOB} failed: {why}",
                            tag(codes::STS_OAUTH_1022)
                        );
                    })
            })
        }));
        vec![job]
    }
}
