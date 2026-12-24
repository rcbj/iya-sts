// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT USER-MANAGED ACCESS KEEPS (`uma/uma_store.ts`), under the handles
//! Node persists it under, so the two read one store.
//!
//! **A TICKET AND A PERSISTED CLAIMS TOKEN ARE KEPT AS DIGESTS**, and a
//! requesting party token by its identifier: no row holds what its bearer
//! presents. What is spent once is settled by a CLAIM ([`Uma::spend`]) and
//! never by a row, so one request on one node is told it won.
//!
//! **A READ APPLIES THE LIFETIME ITSELF.** The sweep only makes room.
//!
//! [`Uma::spend`]: super::Uma::spend

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::indexed_rows::IndexedMap;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, RealmMap, Retain, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_oauth::client_auth::Clock;
use sts_oauth::grant_signals::Act;
use sts_oauth::minted::TokenRegister;
use sts_uma::js;
use sts_uma::owner_policy::Written;

use crate::oauth::random_id;

/// What a ticket has come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Issued,
    Presented,
    NeedsInfo,
    Submitted,
    Granted,
    Denied,
}

impl State {
    /// A hot path and a plain table: no span.
    pub fn name(self) -> &'static str {
        match self {
            State::Issued => "issued",
            State::Presented => "presented",
            State::NeedsInfo => "needs-info",
            State::Submitted => "submitted",
            State::Granted => "granted",
            State::Denied => "denied",
        }
    }
}

/// Whose tokens are looked for.
#[derive(Clone, Copy, Debug)]
pub enum By<'a> {
    Resource(&'a str),
    Owner(&'a str),
    Party(&'a str),
    Server(&'a str),
}

impl By<'_> {
    /// The value a row is filed under, as Node's `indexBy` writes it.
    // A hot path (every lookup): no span.
    fn filed(self) -> String {
        match self {
            By::Resource(id) => format!("resource:{id}"),
            By::Owner(owner) => format!("owner:{owner}"),
            By::Party(party) => format!("rp:{party}"),
            By::Server(server) => format!("rs:{server}"),
        }
    }
}

/// A list of the console's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listed {
    Resources,
    Tickets,
    Rpts,
    Pending,
}

pub struct Stores {
    settings: Arc<Settings>,
    clock: Arc<dyn Clock>,
    register: Arc<TokenRegister>,
    resources: IndexedMap<Json>,
    policies: RealmMap<Json>,
    tickets: IndexedMap<Json>,
    pcts: IndexedMap<Json>,
    rpts: IndexedMap<Json>,
    pending: IndexedMap<Json>,
}

/// The key of a value nobody keeps.
// A hot path (every ticket presented): no span.
pub fn key_of(value: &str) -> String {
    sts_crypto::content_hash::sha256_hex(value.as_bytes())
}

// A hot path (every row looked at): no span.
fn is_live(row: &Json, field: &str, now: i64) -> bool {
    let until = js::number(row.get(field));
    until <= 0 || until > now
}

fn rows(picked: Vec<(String, Json)>) -> Vec<Json> {
    picked.into_iter().map(|(_, row)| row).collect()
}

// Oldest first, as an index of Node's answers them.
fn by_age(picked: Vec<(String, Json)>) -> Vec<Json> {
    let mut all = rows(picked);
    all.sort_by_key(|row| js::number(row.get("createdAt")));
    all
}

// What each row is filed under. A hot path (every row written): no span.
fn of_resource(row: &Json) -> Vec<String> {
    let said = |name: &str| row[name].as_str().unwrap_or("");
    vec![
        By::Owner(said("owner")).filed(),
        By::Server(said("resourceServer")).filed(),
    ]
}

fn of_ticket(_: &Json) -> Vec<String> {
    // It is asked for by its key alone.
    Vec::new()
}

fn of_pct(row: &Json) -> Vec<String> {
    vec![By::Party(row["requestingParty"].as_str().unwrap_or("")).filed()]
}

fn of_rpt(row: &Json) -> Vec<String> {
    let said = |name: &str| row[name].as_str().unwrap_or("");
    let each = |name: &str| row[name].as_array().into_iter().flatten();
    let mut under = vec![
        By::Party(said("requestingParty")).filed(),
        By::Server(said("resourceServer")).filed(),
    ];
    under.extend(
        each("permissions")
            .filter_map(|one| one["resource_id"].as_str())
            .map(|id| By::Resource(id).filed()),
    );
    under.extend(
        each("owners")
            .filter_map(Json::as_str)
            .map(|owner| By::Owner(owner).filed()),
    );
    under.sort();
    under.dedup();
    under
}

fn of_pending(row: &Json) -> Vec<String> {
    vec![By::Owner(row["owner"].as_str().unwrap_or("")).filed()]
}

fn object(row: Json) -> Map<String, Json> {
    match row {
        Json::Object(held) => held,
        _ => Map::new(),
    }
}

impl Stores {
    /// Declares every store, before the persistence store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        settings: Arc<Settings>,
        clock: Arc<dyn Clock>,
        register: Arc<TokenRegister>,
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> Stores {
        let map = |spec, under: fn(&Json) -> Vec<String>| {
            IndexedMap::new(lifecycle, handles, spec, Arc::new(under))
        };
        let short = |handle| StoreSpec {
            retain: Retain::Age,
            expires_at: Some(expiry_field(Some("expiresAt"), 1000.0)),
            ..StoreSpec::persisted(handle)
        };
        Stores {
            settings,
            clock,
            register,
            resources: map(StoreSpec::persisted("uma.resources"), of_resource),
            policies: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec::persisted("uma.ownerPolicies"),
            ),
            tickets: map(short("uma.tickets"), of_ticket),
            pcts: map(short("uma.pcts"), of_pct),
            rpts: map(
                StoreSpec {
                    // Written once, under an id of its own: two rows are
                    // one row. Two that take it out both mean it is gone,
                    // and a person's deletion does not lose to the sweep.
                    merge_row: Some(Arc::new(|mine, _| mine.clone())),
                    expires_at: Some(expiry_field(Some("exp"), 1000.0)),
                    ..StoreSpec::persisted("uma.rpts")
                },
                of_rpt,
            ),
            pending: map(short("uma.pending"), of_pending),
        }
    }

    /// The time, in seconds. A hot path: no span.
    pub fn now(&self) -> i64 {
        self.clock.now_s()
    }

    /// A setting that counts something. A hot path: no span.
    pub fn number(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    // ----- resources ------------------------------------------------------

    /// `saveResource()`: with an `_id` of its own where it has none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save_resource(&self, row: Map<String, Json>) -> Json {
        let mut kept = row;
        let now = self.now();
        if !kept.contains_key("_id") {
            kept.insert("_id".into(), json!(random_id(16)));
            kept.insert("createdAt".into(), json!(now));
        }
        kept.insert("updatedAt".into(), json!(now));
        let row = Json::Object(kept);
        self.resources.set(&js::member(&row, "_id"), row.clone());
        row
    }

    // A hot path (every permission asked for): no span.
    pub fn resource(&self, id: &str) -> Option<Json> {
        self.resources.get(id)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete_resource(&self, id: &str) -> bool {
        self.resources.delete(id)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn resources_of(&self, owner: &str) -> Vec<Json> {
        by_age(self.resources.under(&By::Owner(owner).filed()))
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn resources_of_server(&self, server: &str) -> Vec<Json> {
        by_age(self.resources.under(&By::Server(server).filed()))
    }

    // ----- an owner's document --------------------------------------------

    // A hot path (every decision): no span.
    pub fn policy(&self, owner: &str) -> Option<Json> {
        self.policies.get(owner)
    }

    /// `saveOwnerPolicy()`, within what the realm lets one hold.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save_policy(
        &self,
        owner: &str,
        written: &Written,
    ) -> Result<(), (ErrorCode, String)> {
        let refuse = |code: ErrorCode, why: String| {
            tracing::warn!("{}uma: {why} It is not written.", tag(code));
            Err((code, why))
        };
        if owner.is_empty() {
            return refuse(
                codes::STS_UMA_0002,
                "An owner document needs an owner.".to_string(),
            );
        }
        let bytes = written.document.len();
        let most = self.number("uma.maxOwnerPolicyBytes");
        if i64::try_from(bytes).map_or(true, |n| n > most) {
            return refuse(
                codes::STS_UMA_0002,
                format!(
                    "The document is {bytes} bytes, over this realm's \
                     uma.maxOwnerPolicyBytes ({most})."
                ),
            );
        }
        let most = self.number("uma.maxOwnerRules");
        if i64::try_from(written.rules).map_or(true, |n| n > most) {
            return refuse(
                codes::STS_UMA_0003,
                format!(
                    "The document holds {} rules, over this realm's \
                     uma.maxOwnerRules ({most}).",
                    written.rules
                ),
            );
        }
        let now = self.now();
        let was = self.policies.get(owner);
        let created = was.map_or(json!(now), |row| row["createdAt"].clone());
        self.policies.set(
            owner,
            json!({ "owner": owner, "document": written.document,
                    "version": written.version, "rules": written.rules,
                    "createdAt": created, "updatedAt": now }),
        );
        Ok(())
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete_policy(&self, owner: &str) -> bool {
        self.policies.delete(owner)
    }

    // ----- tickets --------------------------------------------------------

    /// `issueTicket()`: the ticket, which no row holds.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn issue_ticket(&self, row: Json, lifetime_s: i64) -> String {
        let mut kept = object(row);
        kept.insert("state".into(), json!(State::Issued.name()));
        self.hand_out(&self.tickets, kept, lifetime_s)
    }

    fn hand_out(
        &self,
        store: &IndexedMap<Json>,
        mut kept: Map<String, Json>,
        lifetime_s: i64,
    ) -> String {
        let value = random_id(32);
        let key = key_of(&value);
        let now = self.now();
        kept.insert("key".into(), json!(key));
        kept.insert("issuedAt".into(), json!(now));
        kept.insert("updatedAt".into(), json!(now));
        kept.insert("expiresAt".into(), json!(now + lifetime_s.max(1)));
        store.set(&key, Json::Object(kept));
        value
    }

    fn live(&self, store: &IndexedMap<Json>, key: &str) -> Option<Json> {
        let now = self.now();
        store.get(key).filter(|row| is_live(row, "expiresAt", now))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ticket(&self, value: &str) -> Option<Json> {
        self.live(&self.tickets, &key_of(value))
    }

    /// `saveTicket()`: what became of it.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn mark_ticket(&self, row: &mut Json, state: State) {
        row["state"] = json!(state.name());
        row["updatedAt"] = json!(self.now());
        self.tickets.set(&js::member(row, "key"), row.clone());
    }

    /// `rotateTicket()`: the ticket is over, and what it was about goes on
    /// under a new one.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn rotate_ticket(
        &self,
        row: &Json,
        state: State,
        lifetime_s: i64,
    ) -> String {
        let mut ended = row.clone();
        ended["rotated"] = json!(true);
        self.mark_ticket(&mut ended, state);
        let mut carried = object(row.clone());
        let was = carried.remove("key").unwrap_or_default();
        carried.remove("rotated");
        carried.insert("rotatedFrom".into(), was);
        self.issue_ticket(Json::Object(carried), lifetime_s)
    }

    // ----- persisted claims tokens ----------------------------------------

    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn issue_pct(&self, row: Json, lifetime_s: i64) -> String {
        self.hand_out(&self.pcts, object(row), lifetime_s)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pct(&self, value: &str) -> Option<Json> {
        self.live(&self.pcts, &key_of(value))
    }

    /// By its key, which is what a row names it by.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn delete_pct(&self, key: &str) -> bool {
        self.pcts.delete(key)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pcts_of(&self, party: &str) -> Vec<Json> {
        let now = self.now();
        let mut held = by_age(self.pcts.under(&By::Party(party).filed()));
        held.retain(|row| is_live(row, "expiresAt", now));
        held
    }

    // ----- requesting party tokens ----------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save_rpt(&self, mut row: Json) {
        let now = json!(self.now());
        row["createdAt"] = now.clone();
        row["updatedAt"] = now;
        self.rpts.set(&js::member(&row, "jti"), row);
    }

    // A hot path (every introspection): no span.
    pub fn rpt(&self, jti: &str) -> Option<Json> {
        self.rpts.get(jti)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn rpts_by(&self, by: By<'_>) -> Vec<Json> {
        by_age(self.rpts.under(&by.filed()))
    }

    /// `revokeRpts()`: how many had not been revoked before.
    #[tracing::instrument(level = "debug", skip(self, rows))]
    pub fn revoke_rpts(&self, rows: &[Json], via: &str) -> usize {
        let (here, now_ms) = (realm::current_id(), self.now() * 1000);
        let mut revoked = 0;
        for row in rows {
            let jti = js::member(row, "jti");
            if jti.is_empty() {
                continue;
            }
            let act = Act::default();
            if self.register.revoke(&here, &jti, via, act, now_ms) {
                revoked += 1;
            }
            self.rpts.delete(&jti);
        }
        revoked
    }

    // ----- requests waiting for an owner ----------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save_pending(&self, mut row: Json) -> Json {
        let now = json!(self.now());
        if js::member(&row, "id").is_empty() {
            row["id"] = json!(random_id(12));
            row["createdAt"] = now.clone();
        }
        row["updatedAt"] = now;
        self.pending.set(&js::member(&row, "id"), row.clone());
        row
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pending_one(&self, id: &str) -> Option<Json> {
        self.live(&self.pending, id)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pending_of(&self, owner: &str) -> Vec<Json> {
        let now = self.now();
        let mut held = by_age(self.pending.under(&By::Owner(owner).filed()));
        held.retain(|row| is_live(row, "expiresAt", now));
        held
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete_pending(&self, id: &str) -> bool {
        self.pending.delete(id)
    }

    // ----- all of them ----------------------------------------------------

    /// `all()`: newest first, without what is over.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn all(&self, which: Listed) -> Vec<Json> {
        let (store, field) = match which {
            Listed::Resources => (&self.resources, ""),
            Listed::Tickets => (&self.tickets, "expiresAt"),
            Listed::Rpts => (&self.rpts, "exp"),
            Listed::Pending => (&self.pending, "expiresAt"),
        };
        let now = self.now();
        let mut all = rows(store.pick(|_, row| {
            is_live(row, field, now)
                && !(which == Listed::Tickets && row["rotated"] == true)
        }));
        all.sort_by_key(|row| {
            let at = match js::number(row.get("createdAt")) {
                0 => js::number(row.get("issuedAt")),
                at => at,
            };
            std::cmp::Reverse(at)
        });
        all
    }

    /// `sweep()`: how many rows were past their life.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sweep(&self) -> usize {
        let now = self.now();
        [
            (&self.tickets, "expiresAt"),
            (&self.pcts, "expiresAt"),
            (&self.pending, "expiresAt"),
            (&self.rpts, "exp"),
        ]
        .into_iter()
        .map(|(store, field)| store.retain(|_, row| is_live(row, field, now)))
        .sum()
    }
}
