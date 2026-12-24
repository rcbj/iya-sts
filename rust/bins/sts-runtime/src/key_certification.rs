// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's signing keys, with their certificates: `helpers.js`'s
//! `stsKeysFor()` and `certifyLater()`.
//!
//! Every reader that signs or publishes a key asks [`Certifier::set`],
//! which makes the set where there is none and has the certificate
//! authority certify what holds no current certificate
//! (`sts_pki::authority::key_set`). **Node certifies on the next turn and
//! the reader may be first; here the reader waits**, so the first JWKS of a
//! new realm already carries its `x5c`. A key that cannot be certified
//! still signs, as in Node: the failure is logged and nothing is refused.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use serde_json::Value as Json;
use sts_core::unit;
use sts_pki::authority::Authority;
use sts_store::key_sets::KeySet;
use sts_store::persistence::Persistence;
use sts_threads::crypto::CryptoPool;

/// What was certified: the set's own `kid`, whether it had its
/// post-quantum half, and the state of the branches it was done under.
type Done = (Option<String>, bool, u64);

/// One realm's turn, and what it left done.
type Turn = Arc<tokio::sync::Mutex<Option<Done>>>;

pub struct Certifier {
    persistence: Weak<Persistence>,
    crypto: Arc<CryptoPool>,
    authority: OnceLock<Arc<Authority>>,
    /// Moved on whenever a branch gets other Issuing CAs, which leaves
    /// every certificate under the old ones to be made again.
    branches: Arc<AtomicU64>,
    /// ONE CERTIFICATION OF A REALM'S SET AT A TIME: two would each sign
    /// for the same slot, and the second replace a certificate already
    /// published.
    // realm: forgotten with it.
    turns: Mutex<BTreeMap<String, Turn>>,
}

impl Certifier {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        persistence: Weak<Persistence>,
        crypto: Arc<CryptoPool>,
    ) -> Arc<Certifier> {
        Arc::new(Certifier {
            persistence,
            crypto,
            authority: OnceLock::new(),
            branches: Arc::new(AtomicU64::new(0)),
            turns: Mutex::new(BTreeMap::new()),
        })
    }

    /// The count the authority's rows move on when a branch changes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn branches(&self) -> Arc<AtomicU64> {
        self.branches.clone()
    }

    /// The certificate authority, once it has started.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opened(&self, authority: Arc<Authority>) {
        if self.authority.set(authority).is_err() {
            tracing::debug!("pki: the key sets' authority was already set.");
        }
    }

    /// The realm's key set, made where it has none — with its post-quantum
    /// half where `post_quantum` — and certified.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn set(
        &self,
        realm: &str,
        post_quantum: bool,
    ) -> Result<KeySet, String> {
        let sets = self
            .persistence
            .upgrade()
            .and_then(|p| p.key_sets())
            .ok_or("no key set is held for this realm")?;
        let set = if post_quantum {
            sets.with_pq_keys(realm).await
        } else {
            sets.open_or_make(realm).await
        }?;
        self.certify(&set).await;
        Ok(set)
    }

    async fn certify(&self, set: &KeySet) {
        let Some(authority) = self.authority.get().cloned() else {
            // Before the authority has started: it certifies on the next
            // ask, and the default realm's set at the start itself.
            return;
        };
        let turn = self
            .turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(set.realm.clone())
            .or_default()
            .clone();
        let mut last = turn.lock().await;
        // Read before the work: a branch replaced during it is seen next.
        let now: Done = (
            set.kid(),
            set.has_pq_keys(),
            self.branches.load(Ordering::Acquire),
        );
        if last.as_ref() == Some(&now) {
            return;
        }
        let (realm, blob) = (set.realm.clone(), set.blob.clone());
        match self
            .crypto
            // The realm's keys are every operation's, and so are their
            // certificates: whoever asks first is not whose they are.
            .run(move || {
                unit::apart(|| authority.certify_key_set(&realm, &blob))
            })
            .await
        {
            // A key that could not be certified was said with its code. It
            // is not tried again at every request: a new branch or a new
            // key is what could change the answer.
            Ok(Ok(_)) => *last = Some(now),
            Ok(Err(refusal)) => {
                tracing::debug!(
                    "pki: the \"{}\" realm's keys were not certified: {}",
                    set.realm,
                    refusal.sentence()
                );
                *last = Some(now);
            }
            // The crypto threads refused the work: the next ask tries.
            Err(e) => tracing::warn!(
                "pki: the \"{}\" realm's keys wait for a certificate: {}",
                set.realm,
                e
            ),
        }
    }

    /// A scope's row as the authority holds it NOW — its store write may
    /// still be on the way, and in development there is none — else as the
    /// keystore read it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn row(&self, scope: &str) -> Option<Json> {
        self.authority
            .get()
            .and_then(|a| a.raw_row_for(scope))
            .or_else(|| self.persistence.upgrade()?.key_sets()?.pki_row(scope))
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for Certifier {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}
