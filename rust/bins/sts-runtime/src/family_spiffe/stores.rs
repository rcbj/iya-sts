// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIFFE'S OWN STORES, under Node's handles and in Node's layout, so what a
//! 1.x install held is what this runtime holds (D11):
//!
//! | Handle | Keyed by | Row |
//! |---|---|---|
//! | `spiffe.authorities` | `x509`, `jwt`, `sequence`, `trustDomain` | the realm's authorities, the active one first |
//! | `spiffe.federatedBundles` | trust domain | the bundle it was given |
//! | `spiffe.recordedConnections` | certificate and peer | when it was recorded, in seconds |
//! | `spiffe.joinTokens` | the token's digest | `{ expiresAt, agentId }` |
//!
//! `spiffe.authorities` HOLDS PRIVATE KEYS. `sts-store` seals the body of
//! every minted row under the keystore, and nothing here prints one.
//!
//! Each store's read, change and write is one step under a lock of its own,
//! which Node had from its one thread. No lock is held across an await.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, RealmMap, Retain, StoreHandles, StoreSpec,
};
use sts_core::unit::{Ended, Units};
use sts_pki::authority::Authority;
use sts_spiffe::attest::join_token::{HeldToken, TokenStore};
use sts_spiffe::authority::bundle::{Federated, FederatedStore, MakeRow};
use sts_spiffe::authority::{
    Authorities, AuthorityStore, Branch, Change, JwtAuthority, X509Authority,
};
use sts_store::persistence::Persistence;

/// How often a change is made again over what another node stored first.
const MOST_TRIES: usize = 3;

/// The four stores.
#[derive(Clone)]
pub struct Stores {
    authorities: RealmMap<Json>,
    federated: RealmMap<Json>,
    connections: RealmMap<Json>,
    join_tokens: RealmMap<Json>,
    changing: Arc<Changing>,
    persistence: Arc<Persistence>,
    units: Arc<Units>,
}

#[derive(Default)]
struct Changing {
    authorities: Mutex<()>,
    federated: Mutex<()>,
    connections: Mutex<()>,
}

fn held(lock: &Mutex<()>) -> MutexGuard<'_, ()> {
    // It guards no value, so there is nothing a panic can leave half made.
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Stores {
    /// Declared before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        persistence: Arc<Persistence>,
        units: Arc<Units>,
    ) -> Stores {
        let store = |spec| RealmMap::new(lifecycle, handles, spec);
        Stores {
            authorities: store(StoreSpec::persisted("spiffe.authorities")),
            federated: store(StoreSpec::persisted("spiffe.federatedBundles")),
            connections: store(StoreSpec {
                retain: Retain::Age,
                ..StoreSpec::persisted("spiffe.recordedConnections")
            }),
            join_tokens: store(StoreSpec {
                retain: Retain::Age,
                expires_at: Some(expiry_field(Some("expiresAt"), 1000.0)),
                ..StoreSpec::persisted("spiffe.joinTokens")
            }),
            changing: Arc::default(),
            persistence,
            units,
        }
    }

    fn authorities_in(&self, realm: &str) -> Authorities {
        let rows = self.authorities.in_realm(realm);
        let list = |key: &str| match rows.get(key) {
            Some(Json::Array(list)) => list,
            _ => Vec::new(),
        };
        Authorities {
            trust_domain: match rows.get("trustDomain") {
                Some(Json::String(name)) => name,
                _ => String::new(),
            },
            sequence: rows
                .get("sequence")
                .and_then(|n| n.as_i64())
                .unwrap_or(0),
            x509: list("x509").iter().map(X509Authority::from_json).collect(),
            jwt: list("jwt").iter().map(JwtAuthority::from_json).collect(),
        }
    }

    /// `alreadyRecorded(key)`, turned round: whether the ambient realm had
    /// not recorded this certificate from this peer, recording it now. The
    /// oldest are forgotten past `cap`.
    #[tracing::instrument(level = "debug", skip(self, key))]
    pub fn first_seen(&self, key: &str, now_s: i64, cap: usize) -> bool {
        let _one = held(&self.changing.connections);
        if self.connections.has(key) {
            return false;
        }
        self.connections.set(key, json!(now_s));
        let over = self.connections.len().saturating_sub(cap);
        if over > 0 {
            for old in self.connections.keys().iter().take(over) {
                self.connections.delete(old);
            }
        }
        true
    }
}

#[async_trait]
impl AuthorityStore for Stores {
    fn read(&self, realm: &str) -> Result<Authorities, String> {
        Ok(self.authorities_in(realm))
    }

    // In the caller's unit of work, if it has one: a rotation that another
    // one overtook is refused at its end.
    fn change(
        &self,
        realm: &str,
        change: Change<'_>,
    ) -> Result<Authorities, String> {
        let _one = held(&self.changing.authorities);
        let was = self.authorities_in(realm);
        let mut now = was.clone();
        change(&mut now);
        let rows = self.authorities.in_realm(realm);
        if now.trust_domain != was.trust_domain {
            rows.set("trustDomain", json!(now.trust_domain));
        }
        if now.x509 != was.x509 {
            let list: Vec<Json> =
                now.x509.iter().map(X509Authority::to_json).collect();
            rows.set("x509", Json::Array(list));
        }
        if now.jwt != was.jwt {
            let list: Vec<Json> =
                now.jwt.iter().map(JwtAuthority::to_json).collect();
            rows.set("jwt", Json::Array(list));
        }
        if now.sequence != was.sequence {
            rows.set("sequence", json!(now.sequence));
        }
        Ok(now)
    }

    async fn establish(
        &self,
        realm: &str,
        change: Change<'_>,
    ) -> Result<Authorities, String> {
        // NOTHING OF IT IS HERE BEFORE IT IS STORED. An authority held and not
        // stored would sign for this node alone, and the next request would
        // find it and take it for the realm's.
        const NAME: &str = "a realm's SPIFFE authorities";
        let mut tries = 0;
        loop {
            let work = async { self.change(realm, &mut *change) };
            let keep = Result::is_ok;
            match self.units.run_stored(NAME, work, keep).await {
                Ended::Committed(now) | Ended::RolledBack(now) => return now,
                // Another one established it first: theirs is the realm's.
                Ended::Refused(_, why)
                    if why.conflict_in().is_some() && tries < MOST_TRIES =>
                {
                    tracing::debug!("spiffe: {why}; it is read again.");
                    tries += 1;
                    self.latest(realm).await?;
                }
                Ended::Refused(_, why) => return Err(why.to_string()),
            }
        }
    }

    fn arbitrates(&self) -> bool {
        self.persistence.coordinates()
    }

    async fn latest(&self, realm: &str) -> Result<Authorities, String> {
        if let Some(synced) = self.persistence.sync_now().await {
            tracing::debug!("spiffe: caught up with the store: {synced:?}");
        }
        Ok(self.authorities_in(realm))
    }

    async fn pause(&self, ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

impl FederatedStore for Stores {
    fn read(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Option<Federated>, String> {
        let row = self.federated.in_realm(realm).get(name);
        Ok(row.as_ref().map(Federated::from_json))
    }
    fn all(&self, realm: &str) -> Result<Vec<Federated>, String> {
        let rows = self.federated.in_realm(realm).entries();
        Ok(rows.iter().map(|(_, r)| Federated::from_json(r)).collect())
    }
    fn put(
        &self,
        realm: &str,
        name: &str,
        make: MakeRow<'_>,
    ) -> Result<Option<bool>, String> {
        let _one = held(&self.changing.federated);
        let rows = self.federated.in_realm(realm);
        let was = rows.get(name).as_ref().map(Federated::from_json);
        let Some(row) = make(was.as_ref(), rows.len()) else {
            return Ok(None);
        };
        rows.set(name, row.to_json());
        Ok(Some(was.is_none()))
    }
    fn remove(&self, realm: &str, name: &str) -> Result<bool, String> {
        let _one = held(&self.changing.federated);
        Ok(self.federated.in_realm(realm).delete(name))
    }
}

/// The ambient realm's join tokens, by their digest.
impl TokenStore for Stores {
    fn get(&self, key: &str) -> Result<Option<HeldToken>, String> {
        Ok(self.join_tokens.get(key).map(|row| HeldToken {
            expires_at: row["expiresAt"].as_i64().unwrap_or(0),
            agent_id: row["agentId"].as_str().unwrap_or("").to_string(),
        }))
    }
    fn put(&self, key: &str, token: HeldToken) -> Result<(), String> {
        self.join_tokens.set(
            key,
            json!({ "expiresAt": token.expires_at,
                    "agentId": token.agent_id }),
        );
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<(), String> {
        self.join_tokens.delete(key);
        Ok(())
    }
    fn count_unexpired(&self, now: i64) -> Result<usize, String> {
        let rows = self.join_tokens.entries();
        Ok(rows
            .iter()
            .filter(|(_, r)| r["expiresAt"].as_i64().unwrap_or(0) > now)
            .count())
    }
}

/// The certificate authority's part.
pub struct Hierarchy {
    pub pki: Arc<Authority>,
}

#[async_trait]
impl Branch for Hierarchy {
    /// Node builds a realm's branch when the realm is made and adopts one
    /// another node built. This runtime builds a missing one where it is
    /// first asked for, as the enrollment core does.
    async fn refresh(&self, realm: &str) {
        let scope = sts_core::realm_store::partition_id(realm);
        if let Err(refused) = self.pki.ensure_scope(scope) {
            tracing::debug!(
                "spiffe: the \"{scope}\" realm's branch is not there: {}",
                refused.errors.join(" ")
            );
        }
    }
    /// The one act the console's Reissue is: a new key for this use case,
    /// the authority before it superseded on its Intermediate's list.
    async fn reissue(&self, realm: &str) -> Result<(), String> {
        let scope = sts_core::realm_store::partition_id(realm);
        self.pki
            .reissue_use_case(scope, sts_spiffe::authority::USE_CASE)
            .map(|_| ())
            .map_err(|refused| refused.sentence())
    }
}
