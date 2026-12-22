// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a GNAP grant is kept as, and the rules of keeping it
//! (`gnap/gnap_store.ts`).
//!
//! Every value a client presents is kept as its SHA-256: a continuation
//! token, an access token, a management token, an instance identifier, a
//! user reference, an interaction handle and a user code. The rows are read
//! and written inside the operation's unit of work, so nothing written here
//! is assumed visible to anybody else before the operation ends; what has to
//! be settled between two requests is a [claim](StorePorts::claim), which is
//! one atomic operation outside it.

use std::future::Future;
use std::ops::{Deref, DerefMut};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws_alg::Hash;

use crate::{js, merge};

/// Being worked on.
pub const PROCESSING: &str = "processing";
/// Waiting for somebody.
pub const PENDING: &str = "pending";
/// Approved, and what it grants released.
pub const APPROVED: &str = "approved";
/// Over.
pub const FINALIZED: &str = "finalized";

const GRANT_HISTORY: usize = 40;
const CLAIM_SKEW_S: i64 = 60;
const UNBOUNDED_LIFETIME_S: i64 = 86_400;
const INSTANCE_TOUCH_S: f64 = 60.0;
const KEPT_S: f64 = 86_400.0;
const PENDING_KEPT_S: f64 = 3_600.0;
const PRUNED_AT_ONCE: usize = 200;

/// The tables, by the name the store keeps each under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Table {
    Grants,
    Continuations,
    Interactions,
    UserCodes,
    Tokens,
    TokenValues,
    ManageValues,
    ManageHandles,
    Instances,
    UserRefs,
    Resources,
    BiscuitRevocations,
}

impl Table {
    /// The name Node persists it under.
    pub const fn name(self) -> &'static str {
        match self {
            Table::Grants => "gnap.grants",
            Table::Continuations => "gnap.continuations",
            Table::Interactions => "gnap.interactions",
            Table::UserCodes => "gnap.userCodes",
            Table::Tokens => "gnap.tokens",
            Table::TokenValues => "gnap.tokenValues",
            Table::ManageValues => "gnap.manageValues",
            Table::ManageHandles => "gnap.manageHandles",
            Table::Instances => "gnap.instances",
            Table::UserRefs => "gnap.userRefs",
            Table::Resources => "gnap.resources",
            Table::BiscuitRevocations => "gnap.biscuitRevocations",
        }
    }
}

/// Which single-use value is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Once {
    Continuation,
    InteractRef,
    Interaction,
    UserCode,
    Management,
    /// The answer on the approval page.
    Decision,
    /// The answer on the resource owner's portal.
    OwnerDecision,
}

impl Once {
    /// The scope of the claim.
    pub const fn scope(self) -> &'static str {
        match self {
            Once::Continuation => "gnap.continuation",
            Once::InteractRef => "gnap.interact-ref",
            Once::Interaction => "gnap.interaction",
            Once::UserCode => "gnap.user-code",
            Once::Management => "gnap.management",
            Once::Decision => "gnap.decision",
            Once::OwnerDecision => "gnap.owner-decision",
        }
    }

    /// The code of one spent already.
    pub const fn used(self) -> ErrorCode {
        match self {
            Once::Continuation => codes::STS_GNAP_0710,
            Once::InteractRef => codes::STS_GNAP_0711,
            Once::Interaction => codes::STS_GNAP_0712,
            Once::UserCode => codes::STS_GNAP_0713,
            Once::Management => codes::STS_GNAP_0714,
            Once::Decision | Once::OwnerDecision => codes::STS_GNAP_0717,
        }
    }
}

/// A claim that was won.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim(pub String);

/// What a claim answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claiming {
    Won(Claim),
    /// Somebody spent it first.
    Used,
    /// The claim store could not say.
    Unavailable(String),
}

/// A single-use value that may not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spent {
    pub code: ErrorCode,
    /// It was spent before; otherwise nobody could say.
    pub used: bool,
}

/// What the rules here need of the service.
pub trait StorePorts: Send + Sync {
    /// A row, as this operation sees it.
    fn row(&self, table: Table, key: &str) -> Option<Json>;
    /// Every row, oldest first.
    fn rows(&self, table: Table) -> Vec<(String, Json)>;
    fn put(&self, table: Table, key: &str, row: Json);
    fn remove(&self, table: Table, key: &str);
    /// A write that stands whatever becomes of the operation.
    fn put_apart(&self, table: Table, key: &str, row: Json);
    /// A write of when a row was last used: the later one wins, and it
    /// conflicts with nothing.
    fn touch(&self, table: Table, key: &str, row: Json);
    /// The keys of the grants [`grant_key`] finds.
    fn grants_approved(&self, key: &str) -> Vec<String>;

    /// Spend `value` in `scope` for `ttl_s` seconds: ONE atomic operation
    /// outside any unit of work, so that of any number of requests, on any
    /// node, exactly one is told [`Claiming::Won`].
    fn claim(
        &self,
        scope: &'static str,
        value: &str,
        ttl_s: i64,
    ) -> impl Future<Output = Claiming> + Send;
    /// Hand a claim back.
    fn release(&self, claim: &Claim) -> impl Future<Output = ()> + Send;
    /// Hand it back if this operation comes to nothing.
    fn release_on_rollback(&self, claim: &Claim);
    /// Wait a moment for whoever won an answer to record it: the grant's
    /// row once `asked` is no longer its question, or as it stands when the
    /// wait is over.
    fn answered(
        &self,
        grant: &str,
        asked: &str,
    ) -> impl Future<Output = Option<Json>> + Send;

    /// `nowSec()`.
    fn now(&self) -> i64;
    /// `randomId(bytes)`: that many random bytes, base64url.
    fn random_id(&self, bytes: usize) -> String;
    /// So many characters of an alphabet, at random.
    fn random_code(&self, alphabet: &str, length: usize) -> String;
    /// The cell this service runs in, stamped on an identifier.
    fn stamped(&self, id: String) -> String;
    /// The identifier a key has at an application: the same every time, and
    /// one nobody can work out.
    fn instance_id_of(&self, identifier: &str, key_identity: &str) -> String;
    /// `gnap.grantLifetimeS`: how long an unused instance is kept.
    fn instance_lifetime_s(&self) -> i64;
    /// `oauth2.maxRevokedJtis`.
    fn max_revocations(&self) -> usize;
}

/// A grant as this operation works on it, beside the row it was read from.
#[derive(Clone, PartialEq)]
pub struct Grant {
    row: Json,
    read: Json,
}

/// The identifier and state alone: a row names a user code and page.
impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("id", &self.id())
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Deref for Grant {
    type Target = Json;
    // A hot path, a borrow: no span.
    fn deref(&self) -> &Json {
        &self.row
    }
}

impl DerefMut for Grant {
    // A hot path, a borrow: no span.
    fn deref_mut(&mut self) -> &mut Json {
        &mut self.row
    }
}

impl Grant {
    /// A grant read from its row.
    // A hot path, one copy: no span.
    pub fn read(row: Json) -> Grant {
        Grant {
            read: row.clone(),
            row,
        }
    }

    // A hot path, one lookup: no span.
    pub fn id(&self) -> &str {
        self.row["id"].as_str().unwrap_or("")
    }

    // A hot path, one lookup: no span.
    pub fn state(&self) -> &str {
        self.row["state"].as_str().unwrap_or("")
    }

    /// The client instance's application.
    // A hot path, one lookup: no span.
    pub fn client(&self) -> &str {
        self.row["client"]["identifier"].as_str().unwrap_or("")
    }

    /// The resource owner's name, once there is one.
    // A hot path, one lookup: no span.
    pub fn owner(&self) -> &str {
        self.row["ro"]["username"].as_str().unwrap_or("")
    }

    /// The tokens it asks for.
    // A hot path, one lookup: no span.
    pub fn asked(&self) -> &[Json] {
        list(&self.row["request"]["tokens"])
    }

    /// Whether it is over other than by having been issued.
    // A hot path, two comparisons: no span.
    pub fn has_ended(&self) -> bool {
        ended_unissued(&self.row)
    }

    /// Whether its lifetime has ended.
    // A hot path, one comparison: no span.
    pub fn lifetime_ended(&self, now: i64) -> bool {
        lifetime_ended(&self.row, now)
    }
}

/// The items of a list, or none.
// A hot path, a borrow: no span.
pub(crate) fn list(value: &Json) -> &[Json] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn n(row: &Json, name: &str) -> f64 {
    js::number_or_zero(row.get(name))
}

fn ended_unissued(row: &Json) -> bool {
    merge::ended(row) && row["finalization"]["reason"] != "issued"
}

/// `grantLifetimeEnded()`, of a grant or of a token of one.
// A hot path, one comparison: no span.
pub fn lifetime_ended(row: &Json, now: i64) -> bool {
    let until = n(row, "grantExpiresAt");
    until > 0.0 && now as f64 >= until
}

/// `digest(value)`: what is kept in place of a value somebody presents.
// A hot path, one hash: no span.
pub fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(value.as_bytes()))
}

/// `handleKey(id)`: an interaction handle's key, its kind kept.
// A hot path, one hash: no span.
pub fn handle_key(id: &str) -> String {
    match id.split_once(':') {
        Some((kind, rest)) if !kind.is_empty() => {
            format!("{kind}:{}", digest(rest))
        }
        _ => digest(id),
    }
}

/// `grantKey()`: what an approved grant is found by.
// A hot path, one string: no span.
pub fn grant_key(identifier: &str, username: &str) -> String {
    format!("approved {identifier} {}", username.to_lowercase())
}

/// `grantKeysOf()`: the keys a grant's row is indexed by.
#[tracing::instrument(level = "trace", skip_all)]
pub fn grant_keys_of(row: &Json) -> Vec<String> {
    let client = js::or_empty(row["client"].get("identifier"));
    let owner = js::or_empty(row["ro"].get("username"));
    if client.is_empty() || owner.is_empty() {
        Vec::new()
    } else {
        vec![grant_key(&client, &owner)]
    }
}

fn kept_until(row: &Json) -> f64 {
    let moved = n(row, "updatedAt");
    let base = if moved > 0.0 { moved + KEPT_S } else { 0.0 };
    let life = n(row, "grantExpiresAt");
    if row["finalization"]["reason"] == "issued" && life > 0.0 {
        base.max(life + KEPT_S)
    } else {
        base
    }
}

/// When a grant's row may go, in seconds; `None` for one that stays.
#[tracing::instrument(level = "trace", skip_all)]
pub fn grant_expires_at(row: &Json) -> Option<f64> {
    if row["state"] == FINALIZED {
        return Some(kept_until(row)).filter(|at| *at > 0.0);
    }
    let until = n(row, "expiresAt");
    (row["state"] != APPROVED && until > 0.0).then_some(until + PENDING_KEPT_S)
}

/// `questionOf()`: what is being asked about a grant just now.
#[tracing::instrument(level = "trace", skip_all)]
pub fn question_of(row: &Json) -> String {
    let (page, owner) = (&row["interaction"], &row["ownerApproval"]);
    js::stringify(&json!([
        row["state"],
        js::truthy(&row["decision"]),
        page["approvalId"],
        js::truthy(&page["decided"]),
        owner["id"],
        js::truthy(&owner["answered"]),
    ]))
}

/// The store's rules over its rows.
pub struct Store<'a, P> {
    ports: &'a P,
}

impl<P> Clone for Store<'_, P> {
    // A hot path, a borrow: no span.
    fn clone(&self) -> Self {
        *self
    }
}

impl<P> Copy for Store<'_, P> {}

impl<'a, P: StorePorts> Store<'a, P> {
    /// The rules over these rows.
    // A hot path that only borrows its argument: no span.
    pub fn new(ports: &'a P) -> Self {
        Store { ports }
    }

    /// `handle(bytes)`: an identifier that says which cell made it.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn handle(&self, bytes: usize) -> String {
        self.ports.stamped(self.ports.random_id(bytes))
    }

    /// `newGrant(fields)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new_grant(&self, fields: Json) -> Grant {
        let now = self.ports.now();
        let mut row = json!({
            "id": self.handle(18), "state": PROCESSING, "createdAt": now,
            "updatedAt": now, "expiresAt": null, "tokens": [], "history": [],
        });
        if let Json::Object(fields) = fields {
            for (name, value) in fields {
                row[name.as_str()] = value;
            }
        }
        let grant = Grant::read(row);
        self.ports.put(Table::Grants, grant.id(), grant.row.clone());
        self.prune();
        grant
    }

    /// `getGrant(id)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grant(&self, id: &str) -> Option<Grant> {
        if id.is_empty() {
            return None;
        }
        self.ports.row(Table::Grants, id).map(Grant::read)
    }

    /// `saveGrant()`: a change of the grant itself, which outranks a change
    /// that only went on with it.
    #[tracing::instrument(level = "debug", skip(self, grant))]
    pub fn save(&self, grant: &mut Grant, note: &str) {
        grant.row["rev"] = js::num(n(&grant.row, "rev") + 1.0);
        self.save_continued(grant, note);
    }

    /// `saveContinued()`: settle this with whatever the row has become
    /// since it was read, and write it. A grant that has ended stays ended.
    #[tracing::instrument(level = "debug", skip(self, grant))]
    pub fn save_continued(&self, grant: &mut Grant, note: &str) {
        let now = self.ports.now();
        grant.row["updatedAt"] = json!(now);
        if !note.is_empty() {
            let mut history = list(&grant.row["history"]).to_vec();
            history.push(json!({
                "at": now,
                "state": grant.row["state"],
                "note": js::slice(note, 200),
            }));
            let old = history.len().saturating_sub(GRANT_HISTORY);
            grant.row["history"] = Json::Array(history.split_off(old));
        }
        let held = self.ports.row(Table::Grants, grant.id());
        if let Some(held) = held.filter(|held| *held != grant.read) {
            grant.row = merge::merge(&grant.row, &held);
        }
        let ended = merge::ended(&grant.row);
        if ended {
            grant.row["state"] = json!(FINALIZED);
            self.drop_continuation(grant);
        }
        let row = grant.row.clone();
        if ended && row["finalization"]["reason"] == "revoked" {
            self.ports.put_apart(Table::Grants, grant.id(), row.clone());
        } else {
            self.ports.put(Table::Grants, grant.id(), row.clone());
        }
        grant.read = row;
    }

    /// `decide()`: record an answer, or take one back.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(&self, grant: &mut Grant, decision: Json) {
        let seq = n(&grant.row, "decisionSeq") + 1.0;
        grant.row["decision"] = decision;
        grant.row["decisionSeq"] = js::num(seq);
    }

    /// `endedSince()`: whether it ended, here or in the store, other than by
    /// having been issued.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ended_since(&self, grant: &Grant) -> bool {
        grant.has_ended()
            || self.grant(grant.id()).is_some_and(|held| held.has_ended())
    }

    /// `grantsApprovedTo()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grants_approved_to(
        &self,
        identifier: &str,
        username: &str,
    ) -> Vec<Grant> {
        let key = grant_key(identifier, username);
        self.ports
            .grants_approved(&key)
            .iter()
            .filter_map(|id| self.grant(id))
            .filter(|grant| grant_keys_of(grant).contains(&key))
            .collect()
    }

    /// `listGrants()`: the last changed first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grants(&self) -> Vec<Grant> {
        let mut out: Vec<Grant> = self
            .ports
            .rows(Table::Grants)
            .into_iter()
            .map(|(_, row)| Grant::read(row))
            .collect();
        out.sort_by(|a, b| n(b, "updatedAt").total_cmp(&n(a, "updatedAt")));
        out
    }

    // -- continuation -------------------------------------------------------

    /// `issueContinuation()`: a new continuation token; the last one stops
    /// working.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue_continuation(&self, grant: &mut Grant) -> String {
        self.forget(Table::Continuations, &grant.row["continuationHash"]);
        let value = self.ports.random_id(24);
        let hash = digest(&value);
        let seq = n(&grant.row, "continuationSeq") + 1.0;
        self.ports.put(
            Table::Continuations,
            &hash,
            json!({ "grantId": grant.id(), "issuedAt": self.ports.now() }),
        );
        grant.row["continuationHash"] = json!(hash);
        grant.row["continuationSeq"] = js::num(seq);
        value
    }

    /// `grantByContinuation()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_continuation(&self, value: &str) -> Option<Grant> {
        self.grant_of(Table::Continuations, &digest(value))
    }

    fn drop_continuation(&self, grant: &mut Grant) {
        self.forget(Table::Continuations, &grant.row["continuationHash"]);
        grant.row["continuationHash"] = Json::Null;
    }

    fn forget(&self, table: Table, key: &Json) {
        if let Some(key) = key.as_str().filter(|k| !k.is_empty()) {
            self.ports.remove(table, key);
        }
    }

    fn grant_of(&self, table: Table, key: &str) -> Option<Grant> {
        let row = self.ports.row(table, key)?;
        self.grant(row["grantId"].as_str()?)
    }

    fn put_pointer(&self, table: Table, key: &str, grant: &str) {
        let row = json!({ "grantId": grant, "at": self.ports.now() });
        self.ports.put(table, key, row);
    }

    // -- interaction --------------------------------------------------------

    /// `putInteraction()`: `redirect:…`, `app:…` or `approve:…`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_interaction(&self, id: &str, grant: &str) {
        self.put_pointer(Table::Interactions, &handle_key(id), grant);
    }

    /// `grantByInteraction()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_interaction(&self, id: &str) -> Option<Grant> {
        self.grant_of(Table::Interactions, &handle_key(id))
    }

    /// `dropInteraction()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn drop_interaction(&self, id: &str) {
        self.ports.remove(Table::Interactions, &handle_key(id));
    }

    /// `putUserCode()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_user_code(&self, code: &str, grant: &str) {
        self.put_pointer(Table::UserCodes, &digest(code), grant);
    }

    /// `grantByUserCode()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_user_code(&self, code: &str) -> Option<Grant> {
        if code.is_empty() {
            return None;
        }
        self.grant_of(Table::UserCodes, &digest(code))
    }

    /// `dropUserCode()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn drop_user_code(&self, code: &str) {
        self.ports.remove(Table::UserCodes, &digest(code));
    }

    /// `userCodeTaken()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn user_code_taken(&self, code: &str) -> bool {
        self.ports.row(Table::UserCodes, &digest(code)).is_some()
    }

    // -- access tokens ------------------------------------------------------

    /// `putToken()`: the token's record, found by the hash of its value.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_token(&self, mut record: Json, value: &str) -> Json {
        let hash = digest(value);
        record["valueHash"] = json!(hash);
        let jti = js::or_empty(record.get("jti"));
        self.ports.put(Table::Tokens, &jti, record.clone());
        self.ports
            .put(Table::TokenValues, &hash, json!({ "jti": jti }));
        record
    }

    /// `saveToken()`. A revoked biscuit goes on the list a resource server
    /// checks for itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save_token(&self, record: &Json) {
        let jti = js::or_empty(record.get("jti"));
        self.ports.put(Table::Tokens, &jti, record.clone());
        let ids = list(&record["revocationIds"]);
        if record["format"] != "biscuit"
            || !js::truthy(&record["revoked"])
            || ids.is_empty()
            || self.ports.row(Table::BiscuitRevocations, &jti).is_some()
        {
            return;
        }
        self.room_for_a_revocation();
        // A revoked token stays revoked, whatever becomes of the operation.
        self.ports.put_apart(
            Table::BiscuitRevocations,
            &jti,
            json!({
                "ids": ids,
                "exp": js::num(n(record, "exp")),
                "revokedAt": js::num(n(record, "revokedAt")),
            }),
        );
    }

    fn room_for_a_revocation(&self) {
        let bound = self.ports.max_revocations().max(1);
        let held = self.ports.rows(Table::BiscuitRevocations);
        if held.len() < bound {
            return;
        }
        let now = self.ports.now() as f64;
        let (over, live): (Vec<_>, Vec<_>) =
            held.into_iter().partition(|(_, row)| n(row, "exp") <= now);
        let evicted = (live.len() + 1).saturating_sub(bound);
        for (key, _) in over.iter().chain(live.iter().take(evicted)) {
            self.ports.remove(Table::BiscuitRevocations, key);
        }
        if evicted > 0 {
            tracing::warn!(
                code = %codes::STS_GNAP_0752,
                evicted,
                "gnap: the revoked-biscuit list reached \
                 oauth2.maxRevokedJtis with nothing expired in it, so the \
                 oldest unexpired revocations were forgotten. Raise the \
                 setting."
            );
        }
    }

    /// `biscuitRevocationIds()`: the last revoked first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn biscuit_revocation_ids(&self) -> Vec<String> {
        let now = self.ports.now() as f64;
        let mut rows: Vec<Json> = self
            .ports
            .rows(Table::BiscuitRevocations)
            .into_iter()
            .map(|(_, row)| row)
            .filter(|row| {
                let exp = n(row, "exp");
                exp == 0.0 || exp > now
            })
            .collect();
        rows.sort_by(|a, b| n(b, "revokedAt").total_cmp(&n(a, "revokedAt")));
        rows.iter()
            .flat_map(|row| list(&row["ids"]).iter().map(js::string))
            .collect()
    }

    /// `tokenByJti()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token(&self, jti: &str) -> Option<Json> {
        if jti.is_empty() {
            return None;
        }
        self.ports.row(Table::Tokens, jti)
    }

    /// `tokenByValue()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token_by_value(&self, value: &str) -> Option<Json> {
        if value.is_empty() {
            return None;
        }
        let row = self.ports.row(Table::TokenValues, &digest(value))?;
        self.token(row["jti"].as_str()?)
    }

    // -- token management ---------------------------------------------------

    /// `issueManagement()`: a new management token for a record, at the
    /// handle it has or a new one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue_management(&self, record: &mut Json) -> String {
        self.forget(Table::ManageValues, &record["manageHash"]);
        let pointer = json!({ "jti": record["jti"] });
        if !js::truthy(&record["manageHandle"]) {
            let handle = self.handle(12);
            self.ports
                .put(Table::ManageHandles, &handle, pointer.clone());
            record["manageHandle"] = json!(handle);
        }
        let value = self.ports.random_id(24);
        let hash = digest(&value);
        self.ports.put(Table::ManageValues, &hash, pointer);
        record["manageHash"] = json!(hash);
        value
    }

    /// `moveManagement()`: a rotated token's handle names its successor, and
    /// its management token stops working.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn move_management(&self, from: &mut Json, to: &mut Json) {
        if let Some(handle) = from["manageHandle"].as_str() {
            let pointer = json!({ "jti": to["jti"] });
            self.ports.put(Table::ManageHandles, handle, pointer);
            to["manageHandle"] = from["manageHandle"].take();
        }
        self.forget(Table::ManageValues, &from["manageHash"]);
        from["manageHash"] = Json::Null;
    }

    /// `tokenByManagement()`: the token both the URI and the management
    /// token name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_management(&self, handle: &str, value: &str) -> Option<Json> {
        if handle.is_empty() || value.is_empty() {
            return None;
        }
        let by_handle = self.ports.row(Table::ManageHandles, handle)?;
        let by_value = self.ports.row(Table::ManageValues, &digest(value))?;
        if by_handle["jti"] != by_value["jti"] {
            return None;
        }
        self.token(by_handle["jti"].as_str()?)
    }

    /// `dropManagement()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn drop_management(&self, record: &mut Json) {
        self.forget(Table::ManageHandles, &record["manageHandle"]);
        self.forget(Table::ManageValues, &record["manageHash"]);
        record["manageHandle"] = Json::Null;
        record["manageHash"] = Json::Null;
    }

    // -- instances, user references, resource sets --------------------------

    /// `instanceIdFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn instance_id_for(&self, identifier: &str, key: &str) -> String {
        self.ports
            .stamped(self.ports.instance_id_of(identifier, key))
    }

    /// `putInstance()`: the same record again only moves when it was seen.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_instance(&self, id: &str, fields: Json) {
        let key = digest(id);
        let held = self.ports.row(Table::Instances, &key);
        let now = self.ports.now();
        let created = held
            .as_ref()
            .map(|h| h["createdAt"].clone())
            .filter(js::truthy)
            .unwrap_or_else(|| json!(now));
        let mut row = json!({ "createdAt": created });
        if let Json::Object(fields) = fields {
            for (name, value) in fields {
                row[name.as_str()] = value;
            }
        }
        row["seenAt"] = json!(now);
        let same = held.is_some_and(|mut held| {
            held["seenAt"] = row["seenAt"].clone();
            js::same(&held, &row)
        });
        if same {
            self.ports.touch(Table::Instances, &key, row);
        } else {
            self.ports.put(Table::Instances, &key, row);
        }
    }

    fn last_seen(row: &Json) -> f64 {
        let seen = n(row, "seenAt");
        if seen == 0.0 {
            n(row, "createdAt")
        } else {
            seen
        }
    }

    fn instance_expired(&self, row: &Json) -> bool {
        Self::last_seen(row) + self.ports.instance_lifetime_s() as f64
            <= self.ports.now() as f64
    }

    /// `instanceById()`: none once it has gone unused for too long.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn instance(&self, id: &str) -> Option<Json> {
        if id.is_empty() {
            return None;
        }
        self.ports
            .row(Table::Instances, &digest(id))
            .filter(|row| !self.instance_expired(row))
    }

    /// `touchInstance()`: at most once a minute.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn touch_instance(&self, id: &str) {
        let now = self.ports.now();
        let Some(mut row) = self.instance(id) else {
            return;
        };
        if now as f64 - Self::last_seen(&row) >= INSTANCE_TOUCH_S {
            row["seenAt"] = json!(now);
            self.ports.touch(Table::Instances, &digest(id), row);
        }
    }

    /// `purgeInstances()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn purge_instances(&self) -> usize {
        let stale: Vec<String> = self
            .ports
            .rows(Table::Instances)
            .into_iter()
            .filter(|(_, row)| self.instance_expired(row))
            .map(|(key, _)| key)
            .collect();
        for key in &stale {
            self.ports.remove(Table::Instances, key);
        }
        stale.len()
    }

    /// `putUserRef()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_user_ref(&self, reference: &str, mut fields: Json) {
        if fields.get("createdAt").is_none() {
            fields["createdAt"] = json!(self.ports.now());
        }
        self.ports.put(Table::UserRefs, &digest(reference), fields);
    }

    /// `userByRef()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn user_by_ref(&self, reference: &str) -> Option<Json> {
        if reference.is_empty() {
            return None;
        }
        self.ports.row(Table::UserRefs, &digest(reference))
    }

    /// `putResource()`: a set of rights a resource server registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put_resource(&self, reference: &str, fields: Json) -> Json {
        let mut row = json!({
            "reference": reference, "createdAt": self.ports.now(),
        });
        if let Json::Object(fields) = fields {
            for (name, value) in fields {
                row[name.as_str()] = value;
            }
        }
        self.ports.put(Table::Resources, reference, row.clone());
        row
    }

    /// `resourceByReference()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resource(&self, reference: &str) -> Option<Json> {
        if reference.is_empty() {
            return None;
        }
        self.ports.row(Table::Resources, reference)
    }

    /// `resourceByCanonical()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resource_by_canonical(
        &self,
        canonical: &str,
        resource_server: &str,
    ) -> Option<Json> {
        self.ports
            .rows(Table::Resources)
            .into_iter()
            .map(|(_, row)| row)
            .find(|row| {
                row["canonical"] == canonical
                    && row["rsIdentity"] == resource_server
            })
    }

    /// `listResources()`: the last registered first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn resources(&self) -> Vec<Json> {
        let mut out: Vec<Json> = self
            .ports
            .rows(Table::Resources)
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        out.sort_by(|a, b| n(b, "createdAt").total_cmp(&n(a, "createdAt")));
        out
    }

    // -- single use ---------------------------------------------------------

    /// `spend()`: take a single-use value, once anywhere. A `lifetime_s` that
    /// is not positive is a value with no end of its own.
    #[tracing::instrument(level = "debug", skip(self, value))]
    pub async fn spend(
        &self,
        once: Once,
        value: &str,
        lifetime_s: i64,
    ) -> Result<Claim, Spent> {
        let lifetime = if lifetime_s > 0 {
            lifetime_s
        } else {
            UNBOUNDED_LIFETIME_S
        };
        let ttl = lifetime.saturating_add(CLAIM_SKEW_S);
        match self.ports.claim(once.scope(), value, ttl).await {
            Claiming::Won(claim) => Ok(claim),
            Claiming::Used => {
                let code = once.used();
                tracing::warn!(
                    code = %code,
                    scope = once.scope(),
                    "gnap: a single-use value this process still accepted \
                     was already spent. Refused."
                );
                Err(Spent { code, used: true })
            }
            Claiming::Unavailable(why) => {
                let code = codes::STS_GNAP_0716;
                tracing::error!(
                    code = %code,
                    scope = once.scope(),
                    why,
                    "gnap: whether a single-use value was already spent \
                     could not be asked. It is refused."
                );
                Err(Spent { code, used: false })
            }
        }
    }

    /// `prune()`: the grants whose time is up, a bounded number at once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn prune(&self) {
        let now = self.ports.now() as f64;
        self.ports
            .rows(Table::Grants)
            .into_iter()
            .filter(|(_, row)| {
                if row["state"] == FINALIZED {
                    kept_until(row) < now
                } else {
                    let until = n(row, "expiresAt");
                    row["state"] != APPROVED
                        && until != 0.0
                        && until < now - PENDING_KEPT_S
                }
            })
            .take(PRUNED_AT_ONCE)
            .for_each(|(id, row)| {
                self.forget(Table::Continuations, &row["continuationHash"]);
                self.ports.remove(Table::Grants, &id);
            });
    }
}
