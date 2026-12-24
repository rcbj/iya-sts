// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! EVERYTHING ACME MINTS, PER TRUST REALM (`acme/acme_store.ts`): seven
//! persisted maps under Node's handles — `acme.accounts`,
//! `acme.accountKeys`, `acme.orders`, `acme.authorizations`,
//! `acme.certificates`, `acme.renewalInfo`, `acme.usedNonces` — whose
//! rows are Node's JSON, so an account, order or nonce a 1.x install
//! stored is read here as Node wrote it, and Node reads what is written
//! here (D11). The PEM of an issued certificate stays on the directory
//! entry; the store keeps its index.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, RealmMap, Reason, Retain, StoreHandles, StoreSpec,
};

use super::account::merge_accounts;
use super::jws::b64u;
use crate::core::{iso, ms_of, normal_serial, now_ms, str_of};

/// Orders kept per account once they are finished.
pub const MAX_ORDERS_PER_ACCOUNT: usize = 1000;

/// The seven stores.
#[derive(Clone)]
pub struct AcmeStore {
    accounts: RealmMap<Json>,
    account_keys: RealmMap<Json>,
    orders: RealmMap<Json>,
    authorizations: RealmMap<Json>,
    certificates: RealmMap<Json>,
    renewals: RealmMap<Json>,
    used_nonces: RealmMap<Json>,
}

/// `unlessValid(record)` (#333): an order or authorization that never
/// became valid goes a day after its `expires`.
fn unless_valid() -> sts_core::realm_store::ExpiresAt {
    Arc::new(|record: &Json, _key: &str| {
        if record.get("status").and_then(Json::as_str) == Some("valid") {
            return None;
        }
        let at = ms_of(str_of(record, "expires"));
        (at.is_finite() && at > 0.0).then_some(at + 86_400_000.0)
    })
}

impl AcmeStore {
    /// Declares the stores (before the store opens).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> AcmeStore {
        let map = |spec: StoreSpec| RealmMap::new(lifecycle, handles, spec);
        // Several nodes change one account: its orders, its key, its
        // contacts and its status.
        let mut accounts = StoreSpec::persisted("acme.accounts");
        accounts.merge_row = Some(Arc::new(merge_accounts));
        let mut orders = StoreSpec::persisted("acme.orders");
        orders.expires_at = Some(unless_valid());
        let mut authorizations = StoreSpec::persisted("acme.authorizations");
        authorizations.retain = Retain::Age;
        authorizations.expires_at = Some(unless_valid());
        let mut nonces = StoreSpec::persisted("acme.usedNonces");
        nonces.retain = Retain::Age;
        nonces.independent = Some(Reason::new(
            "a Replay-Nonce is spent by the request that carried it",
        ));
        nonces.expires_at = Some(expiry_field(None, 1000.0));
        AcmeStore {
            // Found by the External Account Binding key that opened it, too.
            accounts: RealmMap::filed(
                lifecycle,
                handles,
                accounts,
                Arc::new(|account: &Json| {
                    let kid = str_of(account, "eabKid");
                    (!kid.is_empty())
                        .then(|| kid.to_string())
                        .into_iter()
                        .collect()
                }),
            ),
            account_keys: map(StoreSpec::persisted("acme.accountKeys")),
            orders: map(orders),
            authorizations: map(authorizations),
            certificates: map(StoreSpec::persisted("acme.certificates")),
            renewals: map(StoreSpec::persisted("acme.renewalInfo")),
            used_nonces: map(nonces),
        }
    }

    /// `newId(bytes)`: random base64url (no cell tag in a single-cell
    /// service, as Node's `cellLocator.stamp()` adds none there).
    #[tracing::instrument(level = "trace")]
    pub fn new_id(bytes: usize) -> String {
        b64u(&sts_crypto::random::or_stop(
            sts_crypto::random::random_bytes(bytes),
        ))
    }

    /// ONE ACCOUNT KEY OPENS ONE ACCOUNT, so the account it opens has one
    /// identifier, the same at every node: a retry of newAccount that
    /// reaches a node before the account does is the same row, merged.
    fn account_id(thumbprint: &str) -> String {
        let of = format!("acme-account|{thumbprint}");
        let mut id = sts_crypto::random::or_stop(
            sts_crypto::secrets::credential_digest(&of),
        );
        id.truncate(16);
        id
    }

    /// `accountOpenedBy(thumbprint)`: the account a key opened, whatever key
    /// that account has now and whether or not it is deactivated.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn account_opened_by(&self, thumbprint: &str) -> Option<Json> {
        self.get_account(&AcmeStore::account_id(thumbprint))
    }

    /// `accountOfEab(kid)`: the account an External Account Binding key
    /// opened.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn account_of_eab(&self, kid: &str) -> Option<Json> {
        let mut opened = self.accounts.under(kid).into_iter();
        opened.next().map(|(_, account)| account)
    }

    /// `createAccount(fields)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create_account(&self, fields: Json) -> Json {
        let mut account = json!({
            "id": AcmeStore::account_id(str_of(&fields, "thumbprint")),
            "status": "valid",
            "contact": [],
            "termsOfServiceAgreed": false,
            "createdAt": iso(now_ms()),
            "orderIds": [],
        });
        merge(&mut account, fields);
        self.accounts.set(str_of(&account, "id"), account.clone());
        self.account_keys.set(
            str_of(&account, "thumbprint"),
            Json::from(str_of(&account, "id")),
        );
        account
    }

    /// `getAccount(id)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn get_account(&self, id: &str) -> Option<Json> {
        if id.is_empty() {
            return None;
        }
        self.accounts.get(id)
    }

    /// `accountByThumbprint(thumbprint)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn account_by_thumbprint(&self, thumbprint: &str) -> Option<Json> {
        if thumbprint.is_empty() {
            return None;
        }
        let id = self.account_keys.get(thumbprint)?;
        // THE ACCOUNT SAYS WHICH KEY IS ITS OWN, never the index: they are
        // two rows, and the index can name a key the account has left.
        self.get_account(id.as_str()?)
            .filter(|account| str_of(account, "thumbprint") == thumbprint)
    }

    /// `changeAccount(account, changes)`: made to the row as this process
    /// holds it NOW, never to the copy a request read before it waited.
    #[tracing::instrument(level = "debug", skip_all)]
    fn change_account(
        &self,
        account: &Json,
        change: impl Fn(&mut Json),
    ) -> Json {
        let id = str_of(account, "id");
        let changed = self.accounts.update(id, |held| {
            change(held);
            held.clone()
        });
        changed.unwrap_or_else(|| {
            let mut next = account.clone();
            change(&mut next);
            self.accounts.set(id, next.clone());
            next
        })
    }

    /// `deactivateAccount(account)` (RFC 8555 section 7.3.6). Nothing here
    /// undoes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn deactivate_account(&self, account: &Json) -> Json {
        let now = iso(now_ms());
        self.change_account(account, |held| {
            held["status"] = Json::from("deactivated");
            held["deactivatedAt"] = Json::from(now.as_str());
        })
    }

    /// `setContact(account, contact)` (RFC 8555 section 7.3.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_contact(&self, account: &Json, contact: &[String]) -> Json {
        self.change_account(account, |held| {
            held["contact"] = json!(contact);
            held["contactGen"] = next_gen(held, "contactGen");
        })
    }

    /// `rekeyAccount(account, jwk, thumbprint)`: the account as it is now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rekey_account(
        &self,
        account: &Json,
        jwk: &Json,
        thumbprint: &str,
    ) -> Json {
        let (id, old) = (str_of(account, "id"), str_of(account, "thumbprint"));
        self.account_keys
            .in_realm(&realm::current_id())
            .delete_where(old, |held| held.as_str() == Some(id));
        let now = iso(now_ms());
        let next = self.change_account(account, |held| {
            held["jwk"] = jwk.clone();
            held["thumbprint"] = Json::from(thumbprint);
            held["keyGen"] = next_gen(held, "keyGen");
            held["rekeyedAt"] = Json::from(now.as_str());
        });
        self.account_keys.set(thumbprint, Json::from(id));
        next
    }

    /// `createAuthorization(fields)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create_authorization(&self, fields: Json) -> Json {
        let mut authz =
            json!({ "id": AcmeStore::new_id(15), "status": "valid" });
        merge(&mut authz, fields);
        self.authorizations.set(str_of(&authz, "id"), authz.clone());
        authz
    }

    /// `getAuthorization(id)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn get_authorization(&self, id: &str) -> Option<Json> {
        self.authorizations.get(id)
    }

    /// `saveAuthorization(authz)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn save_authorization(&self, authz: &Json) {
        self.authorizations.set(str_of(authz, "id"), authz.clone());
    }

    /// `createOrder(account, fields)`: dead orders pruned first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn create_order(&self, account: &Json, fields: Json) -> Json {
        self.prune_orders();
        let mut order = json!({
            "id": AcmeStore::new_id(15),
            "accountId": account["id"],
            "status": "ready",
            "createdAt": iso(now_ms()),
        });
        merge(&mut order, fields);
        self.orders.set(str_of(&order, "id"), order.clone());
        self.change_account(account, |held| {
            let ids = held.get("orderIds").and_then(Json::as_array);
            let mut ids = ids.cloned().unwrap_or_default();
            ids.push(order["id"].clone());
            let skip = ids.len().saturating_sub(MAX_ORDERS_PER_ACCOUNT);
            held["orderIds"] =
                Json::Array(ids.into_iter().skip(skip).collect());
        });
        order
    }

    /// `getOrder(id)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn get_order(&self, id: &str) -> Option<Json> {
        self.orders.get(id)
    }

    /// `saveOrder(order)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn save_order(&self, order: &Json) {
        self.orders.set(str_of(order, "id"), order.clone());
    }

    /// `pruneOrders()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn prune_orders(&self) {
        let cutoff = now_ms() - 86_400_000.0;
        for (id, order) in self.orders.entries() {
            if str_of(&order, "status") != "valid"
                && ms_of(str_of(&order, "expires")) < cutoff
            {
                for authz in order
                    .get("authorizationIds")
                    .and_then(Json::as_array)
                    .cloned()
                    .unwrap_or_default()
                {
                    if let Some(a) = authz.as_str() {
                        self.authorizations.evict(a);
                    }
                }
                self.orders.evict(&id);
            }
        }
    }

    /// `recordCertificate(fields)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record_certificate(&self, fields: Json) -> Json {
        let mut record =
            json!({ "id": AcmeStore::new_id(15), "issuedAt": iso(now_ms()) });
        merge(&mut record, fields);
        self.certificates.set(str_of(&record, "id"), record.clone());
        let cert_id = str_of(&record, "certId");
        if !cert_id.is_empty() {
            self.renewals.set(cert_id, record["id"].clone());
        }
        record
    }

    /// `getCertificate(id)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn get_certificate(&self, id: &str) -> Option<Json> {
        self.certificates.get(id)
    }

    /// `saveCertificate(record)`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn save_certificate(&self, record: &Json) {
        self.certificates.set(str_of(record, "id"), record.clone());
    }

    /// `certificateByCertId(certId)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn certificate_by_cert_id(&self, cert_id: &str) -> Option<Json> {
        let id = self.renewals.get(cert_id)?;
        self.get_certificate(id.as_str()?)
    }

    /// `certificateBySerial(serialHex)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn certificate_by_serial(&self, serial: &str) -> Option<Json> {
        let wanted = normal_serial(serial);
        self.certificates
            .entries()
            .into_iter()
            .map(|(_, v)| v)
            .find(|r| normal_serial(str_of(r, "serialHex")) == wanted)
    }

    /// `listAccounts()`, newest first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list_accounts(&self) -> Vec<Json> {
        let mut out: Vec<Json> = self
            .accounts
            .entries()
            .into_iter()
            .map(|(_, v)| v)
            .collect();
        out.sort_by(|a, b| str_of(b, "createdAt").cmp(str_of(a, "createdAt")));
        out
    }

    /// `spendNonce(id, expiresS)`: false for one already spent. A realm
    /// holding `acme.maxSpentNonces` live spends refuses the new one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn spend_nonce(&self, id: &str, expires_s: u32, max: usize) -> bool {
        let Ok(key) = sts_crypto::secrets::credential_digest(id) else {
            return false;
        };
        if self.used_nonces.has(&key) {
            return false;
        }
        if self.used_nonces.len() >= max {
            let now_s = (now_ms() / 1000.0).floor();
            for (k, v) in self.used_nonces.entries() {
                if v.as_f64().unwrap_or(0.0) <= now_s {
                    self.used_nonces.delete(&k);
                }
            }
            if self.used_nonces.len() >= max {
                tracing::warn!(
                    "{}cache acme.nonces: full of live entries (acme.maxSpentNonces); the new \
                     one was refused.",
                    sts_core::log::tag(sts_core::errors::codes::STS_CORE_0097.as_str())
                );
                return false;
            }
        }
        self.used_nonces.set(&key, Json::from(expires_s));
        true
    }
}

/// One more than the count of such changes the row holds now.
fn next_gen(held: &Json, member: &str) -> Json {
    let count = held.get(member).and_then(Json::as_u64);
    Json::from(count.unwrap_or(0) + 1)
}

fn merge(target: &mut Json, fields: Json) {
    if let (Some(t), Json::Object(f)) = (target.as_object_mut(), fields) {
        for (k, v) in f {
            t.insert(k, v);
        }
    }
}
