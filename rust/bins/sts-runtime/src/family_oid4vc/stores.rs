// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the OpenID4VC family keeps, under the handles Node keeps it under,
//! and the claims that make a value usable once.
//!
//! A value handed to a wallet is a key here only as its digest: the library
//! gives these stores nothing else.

use std::sync::Arc;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused, Claims};
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, RealmMap, Retain, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_oid4vc::claims::default_selection;
use sts_oid4vc::credential_request::{Deferred, DeferredStore, DEFERRED_CLAIM};
use sts_oid4vc::issued::{IssuedRow, IssuedStore};
use sts_oid4vc::offers::{
    IssuerState, OfferRecord, OfferStore, PreAuthorized, CODE_CLAIM,
};
use sts_oid4vc::ports::{Claimed, OneTimeValues};
use sts_oid4vc::proofs::{NonceStore, NONCE_CLAIM};
use sts_oid4vc::status::{Entries, Row, RowEdit};
use sts_oid4vc::vp_answer::TransactionStore;
use sts_oid4vc::vp_request::{FetchedBy, Transaction, RESPONSE_KID};

/// `vc_verifier_config.state`: what the Verifier asks for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Asking {
    pub requested: Vec<String>,
    pub format: String,
}

/// `vc_claims.state`: the attributes this realm's credentials assert.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Selection {
    pub selection: Vec<String>,
}

/// The realm's selection, which the directory reads too: a new person is
/// given the values it asks for. The one store of it, made once.
#[derive(Clone)]
pub struct SelectedClaims(RealmMap<Selection>);

impl SelectedClaims {
    /// One row a realm, under the empty key an object of Node's has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> SelectedClaims {
        let spec = StoreSpec::persisted("vc_claims.state");
        SelectedClaims(RealmMap::new(lifecycle, handles, spec))
    }

    /// What this realm's credentials assert.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn names(&self) -> Vec<String> {
        let held = self.0.get("").map(|one| one.selection);
        held.unwrap_or_else(default_selection)
    }

    /// `setSelected()`'s write: the realm's credentials assert these.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn select(&self, selection: Vec<String>) {
        self.0.set("", Selection { selection });
    }

    /// Selects these, in a test.
    #[cfg(test)]
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn choose(&self, names: &[&str]) {
        self.select(names.iter().map(|n| n.to_string()).collect());
    }
}

pub struct Stores {
    settings: Arc<Settings>,
    pub selection: SelectedClaims,
    /// What this realm's Verifier asks for, under the empty key too.
    pub asking: RealmMap<Asking>,
    offers: RealmMap<OfferRecord>,
    issuer_states: RealmMap<IssuerState>,
    codes: RealmMap<PreAuthorized>,
    deferred: RealmMap<Deferred>,
    nonces: RealmMap<i64>,
    pub notifications: RealmMap<Json>,
    pub last_request: RealmMap<Json>,
    statuses: RealmMap<Row>,
    issued: RealmMap<IssuedRow>,
    transactions: RealmMap<Transaction>,
    /// The signed Request Objects, by the transaction's id.
    pub requests: RealmMap<Json>,
    /// Which access tokens get their credential later, and which chose what
    /// it is signed with: by digest, written by the token endpoint.
    pub deferred_tokens: RealmMap<Json>,
    pub token_algs: RealmMap<Json>,
    /// The signed List of Trusted Entities, one row a realm.
    pub trusted_list: RealmMap<Json>,
}

/// Node's `mergeEntries()`. A copy that will not read loses to one that
/// does.
fn merged(mine: &Json, theirs: &Json) -> Json {
    let read = |one: &Json| serde_json::from_value::<Row>(one.clone());
    match (read(mine), read(theirs)) {
        (Ok(a), Ok(b)) => serde_json::to_value(Row::merge(&a, &b))
            .unwrap_or_else(|_| mine.clone()),
        (Err(_), Ok(_)) => theirs.clone(),
        _ => mine.clone(),
    }
}

/// The later of two requests, by its ISO instant.
fn last_asked(mine: &Json, theirs: &Json) -> Json {
    let order = |one: &Json| (one["at"].to_string(), one.to_string());
    if order(mine) >= order(theirs) {
        mine.clone()
    } else {
        theirs.clone()
    }
}

/// `makeRoom()`: the rows that go first are those `order` puts first, and
/// only as many as leave room for one more. A bound of 0 is none.
fn make_room<V, K: Ord>(
    map: &RealmMap<V>,
    most: i64,
    order: impl Fn(&V) -> K,
) -> Vec<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let most = usize::try_from(most).unwrap_or(0);
    let held = map.len();
    if most == 0 || held < most {
        return Vec::new();
    }
    let mut rows = map.entries();
    rows.sort_by_key(|(_, row)| order(row));
    rows.truncate(held + 1 - most);
    rows.into_iter()
        .filter(|(key, _)| map.evict(key))
        .map(|(_, row)| row)
        .collect()
}

/// Takes out this realm's rows past their life: housekeeping, and no
/// unit's (`RealmView::retain`).
fn sweep<V>(map: &RealmMap<V>, expires_ms: impl Fn(&V) -> i64)
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let now = sts_core::time::now_ms_f64() as i64;
    map.in_realm(&realm::current_id())
        .retain(|_, row| expires_ms(row) >= now);
}

impl Stores {
    /// What this realm's credentials assert.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn selected(&self) -> Vec<String> {
        self.selection.names()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        selection: SelectedClaims,
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> Stores {
        let aged = |handle: &str| StoreSpec {
            retain: Retain::Age,
            ..StoreSpec::persisted(handle)
        };
        let expiring = |handle: &str| StoreSpec {
            expires_at: Some(expiry_field(Some("expires"), 1.0)),
            ..aged(handle)
        };
        Stores {
            settings,
            selection,
            asking: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec::persisted("vc_verifier_config.state"),
            ),
            offers: RealmMap::new(
                lifecycle,
                handles,
                expiring("vc_offers.credentialOffers"),
            ),
            issuer_states: RealmMap::new(
                lifecycle,
                handles,
                expiring("vc_offers.issuerStates"),
            ),
            codes: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    spent_by: Some(CODE_CLAIM),
                    ..expiring("vc_offers.preAuthorizedCodes")
                },
            ),
            deferred: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    spent_by: Some(DEFERRED_CLAIM),
                    ..expiring("vc_offers.deferredTransactions")
                },
            ),
            nonces: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    expires_at: Some(expiry_field(None, 1.0)),
                    spent_by: Some(NONCE_CLAIM),
                    ..aged("vc_issuer.vciNonces")
                },
            ),
            notifications: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    expires_at: Some(expiry_field(Some("expires"), 1.0)),
                    ..StoreSpec::persisted("vc_issuer.notificationIds")
                },
            ),
            last_request: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    // Every request writes the one row: the last one
                    // asked is kept, and none waits for another.
                    merge_row: Some(Arc::new(last_asked)),
                    ..aged("vc_issuer.lastCredentialRequest")
                },
            ),
            statuses: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    merge_row: Some(Arc::new(merged)),
                    ..StoreSpec::persisted("vc_status.entries")
                },
            ),
            issued: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    expires_at: Some(expiry_field(Some("expiresAt"), 1.0)),
                    ..StoreSpec::persisted("vc_issued.credentials")
                },
            ),
            transactions: RealmMap::new(
                lifecycle,
                handles,
                expiring("vc_verifier.vpTransactions"),
            ),
            deferred_tokens: RealmMap::new(
                lifecycle,
                handles,
                aged("vc_offers.deferredAccessTokens"),
            ),
            token_algs: RealmMap::new(
                lifecycle,
                handles,
                aged("vc_offers.signingAlgTokens"),
            ),
            requests: RealmMap::new(
                lifecycle,
                handles,
                aged("vc_verifier.vpRequests"),
            ),
            trusted_list: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec::persisted("vc_trusted_list.state"),
            ),
        }
    }

    /// The sealed private halves of the keys an answer may be encrypted to,
    /// by the kid they share. They go when their transaction does.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn response_keys(&self, kid_base: &str) -> Option<Json> {
        self.requests.get(&format!("key.{kid_base}"))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keep_response_keys(&self, kid_base: &str, row: Json) {
        self.requests.set(&format!("key.{kid_base}"), row);
    }

    /// Every transaction of this realm that has not expired.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open_transactions(&self, now_ms: i64) -> Vec<Transaction> {
        let all = self.transactions.entries().into_iter();
        all.map(|(_, one)| one)
            .filter(|one| one.expires_ms >= now_ms)
            .collect()
    }

    /// Every pre-authorized code of the realm, by its digest.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pre_authorized(&self) -> Vec<(String, PreAuthorized)> {
        self.codes.entries()
    }

    /// Ends one, by its digest: no part of the sign-out's unit, which one
    /// that is redeemed at that moment would undo (`GrantStores::withdraw()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn withdraw_code(&self, digest: &str) {
        self.codes.evict(digest);
    }

    /// The realm's transactions that `wanted` picks.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn transactions_where(
        &self,
        wanted: impl Fn(&Transaction) -> bool,
    ) -> Vec<Transaction> {
        let all = self.transactions.entries().into_iter();
        all.map(|(_, one)| one).filter(|one| wanted(one)).collect()
    }

    /// Who fetched a sign-in's request: the first who did, whoever asks
    /// again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_fetch(&self, state: &str, by: FetchedBy) {
        let mut by = Some(by);
        self.transactions.update(state, |tx| {
            if let Some(one) = &mut tx.sign_in {
                if one.fetched_by.is_none() {
                    one.fetched_by = by.take();
                }
            }
        });
    }

    fn forget(&self, old: &Transaction) {
        self.requests.evict(&old.id);
        let kid = format!("key.{RESPONSE_KID}{}", old.state);
        self.requests.evict(&kid);
    }

    fn most(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }
}

impl OfferStore for Stores {
    fn put_offer(&self, key: &str, record: OfferRecord) {
        self.offers.set(key, record);
    }
    fn offer(&self, key: &str) -> Option<OfferRecord> {
        self.offers.get(key)
    }
    fn put_issuer_state(&self, key: &str, record: IssuerState) {
        self.issuer_states.set(key, record);
    }
    fn put_code(&self, key: &str, record: PreAuthorized) {
        sweep(&self.codes, |row| row.expires_ms);
        self.codes.set(key, record);
    }
    fn code(&self, key: &str) -> Option<PreAuthorized> {
        self.codes.get(key)
    }
    fn remove_code(&self, key: &str) {
        self.codes.delete(key);
    }
    fn expire_code(&self, key: &str) {
        self.codes.evict(key);
    }
}

impl NonceStore for Stores {
    fn put(&self, key: &str, expires_ms: i64) {
        sweep(&self.nonces, |at| *at);
        // The value is the expiry, so the one that ends first is the oldest.
        make_room(&self.nonces, self.most("oid4vci.cNonceCacheSize"), |at| *at);
        self.nonces.set(key, expires_ms);
    }
    fn expires_ms(&self, key: &str) -> Option<i64> {
        self.nonces.get(key)
    }
    fn remove(&self, key: &str) {
        self.nonces.delete(key);
    }
}

impl DeferredStore for Stores {
    fn put(&self, key: &str, record: Deferred) {
        sweep(&self.deferred, |row| row.expires_ms);
        self.deferred.set(key, record);
    }
    fn get(&self, key: &str) -> Option<Deferred> {
        self.deferred.get(key)
    }
    fn remove(&self, key: &str) {
        self.deferred.delete(key);
    }
}

#[async_trait]
impl Entries for Stores {
    fn get(&self, index: &str) -> Option<Row> {
        self.statuses.get(index)
    }
    fn put(&self, index: &str, row: Row) {
        self.statuses.set(index, row);
    }
    fn each(&self, read: &mut dyn FnMut(&str, &Row)) {
        for (index, row) in self.statuses.entries() {
            read(&index, &row);
        }
    }
    fn change(
        &self,
        index: &str,
        edit: &mut (dyn FnMut(&mut Row) -> bool + Send),
    ) -> bool {
        self.statuses.update(index, edit).unwrap_or(false)
    }
    async fn change_for_good(
        &self,
        index: &str,
        edit: RowEdit,
    ) -> Result<bool, String> {
        // The view is of the realm asked in, wherever the write is made.
        let rows = self.statuses.in_realm(&realm::current_id());
        let index = index.to_string();
        unit::background("a revocation stands", async move {
            rows.update(&index, edit).unwrap_or(false)
        })
        .await
        .map_err(|e| e.to_string())
    }
}

impl IssuedStore for Stores {
    fn get(&self, key: &str) -> Option<IssuedRow> {
        self.issued.get(key)
    }
    fn put(&self, row: IssuedRow) {
        let key = row.key.clone();
        self.issued.set(&key, row);
    }
    fn remove(&self, key: &str) {
        self.issued.delete(key);
    }
    fn all(&self) -> Vec<IssuedRow> {
        self.issued.entries().into_iter().map(|(_, r)| r).collect()
    }
    fn make_room(&self) {
        let most = self.most("oid4vp.signInRegisterMaxEntries");
        make_room(&self.issued, most, |row| row.issued_at);
    }
}

impl TransactionStore for Stores {
    fn put(&self, transaction: &Transaction) {
        if !self.transactions.has(&transaction.state) {
            let now = sts_core::time::now_ms_f64() as i64;
            for (state, old) in self.transactions.entries() {
                if old.expires_ms < now && self.transactions.evict(&state) {
                    self.forget(&old);
                }
            }
            let most = self.most("oid4vp.maxTransactions");
            for old in make_room(&self.transactions, most, |t| t.expires_ms) {
                self.forget(&old);
            }
        }
        self.transactions
            .set(&transaction.state, transaction.clone());
    }
    fn get(&self, state: &str) -> Option<Transaction> {
        self.transactions.get(state)
    }
}

/// `cluster_claims.js` as this family asks it: a value is one request's,
/// whichever node the request is on.
pub struct Once(pub Arc<dyn Claims>);

#[async_trait]
impl OneTimeValues for Once {
    async fn claim(&self, scope: &str, value: &str, ttl_ms: i64) -> Claimed {
        let realm = realm::current_id();
        let asked = self.0.claim(scope, value, &realm, ttl_ms as f64);
        match asked.await {
            Ok(claim) => {
                // A c_nonce is spent at once whatever becomes of the
                // request, and a wrong Transaction Code stays counted.
                // Anything else is given back if the request is not kept.
                if !["oid4vci.c_nonce", "oid4vci.tx-code-failure"]
                    .contains(&scope)
                {
                    release_unless_committed(&self.0, &claim);
                }
                Claimed::First
            }
            Err(ClaimRefused::Held) => Claimed::Used,
            Err(ClaimRefused::Store(why)) => Claimed::Unavailable(why),
        }
    }
}

/// A row each typed store takes, numbered: what the test over the register
/// of stores writes.
#[cfg(test)]
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn example_row(handle: &str, n: i64) -> Option<Json> {
    use serde_json::json;
    use sts_oid4vc::vp_request::{ResponseMode, ResponseType};
    let row = match handle {
        "vc_claims.state" => serde_json::to_value(Selection {
            selection: vec![n.to_string()],
        }),
        "vc_verifier_config.state" => serde_json::to_value(Asking {
            requested: vec![n.to_string()],
            format: "dc+sd-jwt".to_string(),
        }),
        "vc_offers.credentialOffers" => serde_json::to_value(OfferRecord {
            offer: json!({ "n": n }),
            expires_ms: n,
        }),
        "vc_offers.issuerStates" => serde_json::to_value(IssuerState {
            configuration_ids: Vec::new(),
            expires_ms: n,
        }),
        "vc_offers.preAuthorizedCodes" => serde_json::to_value(PreAuthorized {
            configuration_ids: Vec::new(),
            tx_code_digest: String::new(),
            tx_code_failures: n,
            user: Json::Null,
            deferred: false,
            signing_alg: String::new(),
            session_id: String::new(),
            expires_ms: n,
        }),
        "vc_offers.deferredTransactions" => serde_json::to_value(Deferred {
            config_id: String::new(),
            claims: Json::Null,
            holder_name: String::new(),
            holder_jwks: Vec::new(),
            holder_kids: Vec::new(),
            sign_in_subject: String::new(),
            signing_alg: String::new(),
            encryption: None,
            ready_at_ms: n,
            expires_ms: n,
        }),
        "vc_status.entries" => serde_json::to_value(Row {
            status: 0,
            format: String::new(),
            config_id: String::new(),
            artifact_key: String::new(),
            expires_at: n,
            allocated_at: n,
            changed_at: n,
            via: String::new(),
            generation: None,
            earlier: None,
        }),
        "vc_issued.credentials" => serde_json::to_value(IssuedRow {
            key: n.to_string(),
            kind: String::new(),
            subject: String::new(),
            jkt: String::new(),
            format: String::new(),
            config_id: String::new(),
            credentials: Vec::new(),
            expires_at: n,
            issued_at: n,
            disowned_at: 0,
            disowned_via: String::new(),
        }),
        "vc_verifier.vpTransactions" => serde_json::to_value(Transaction {
            id: n.to_string(),
            state: String::new(),
            nonce: String::new(),
            client_id: String::new(),
            response_type: ResponseType::VpToken,
            response_mode: ResponseMode::DirectPost,
            response_uri: String::new(),
            request: Json::Null,
            by_reference: false,
            requested: Vec::new(),
            queries: Vec::new(),
            expected_vct: String::new(),
            mdoc: None,
            expires_ms: n,
            verdict: None,
            sign_in: None,
            completion_uri: String::new(),
        }),
        "did.personDids" => Ok(json!({ "did": n.to_string(), "sub": "" })),
        _ => return None,
    };
    row.ok()
}
