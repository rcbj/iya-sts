// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A FEDERATED SIGN-IN KEEPS: the sign-ins in flight, and the names of
//! attributes nobody mapped. Under Node's names, in Node's rows.
//!
//! **A SIGN-IN IS TAKEN UP ONCE**, by one request of one node: its handle is
//! claimed before its row is read and deleted. The claim is given back only
//! where what was done with it was not kept.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, Retain, StoreSpec};
use sts_core::settings::Settings;
use sts_core::time::now_ms_f64;
use sts_crypto::secrets::credential_digest;
use sts_federation::map::Unmapped;
use sts_federation::relying::client::{Held, Registered};
use sts_federation::relying::flow::{Flow, Started};
use sts_federation::unmapped;
use tokio::runtime::Handle;

use crate::family::FamilyDeps;

const CONTEXTS: &str = "federation_sp.contexts";

/// The realms' stores.
pub(super) struct Stores {
    contexts: RealmMap<Json>,
    unmapped: RealmMap<Json>,
    registrations: RealmMap<Json>,
    refreshes: RealmMap<Json>,
    settings: Arc<Settings>,
    claims: Arc<dyn Claims>,
}

/// Why a handle gave no sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotTaken {
    /// There is none, it has ended, or it was taken up before.
    Unknown,
    /// Whether it was could not be asked.
    Unasked,
}

fn flow_of(row: &Json) -> Option<Flow> {
    match serde_json::from_value(row.clone()) {
        Ok(flow) => Some(flow),
        Err(e) => {
            tracing::warn!(
                "federation: a sign-in in flight could not be read, so it is \
                 not continued: {e}"
            );
            None
        }
    }
}

// A row of another shape is none, and is said.
fn row_of<T: serde::de::DeserializeOwned>(row: Json) -> Option<T> {
    serde_json::from_value(row)
        .inspect_err(|e| {
            tracing::warn!("federation: a row could not be read: {e}");
        })
        .ok()
}

impl Stores {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(deps: &FamilyDeps) -> Stores {
        let expires = Arc::new(|row: &Json, _: &str| row["expires"].as_f64());
        let contexts = StoreSpec {
            retain: Retain::Age,
            expires_at: Some(expires),
            ..StoreSpec::persisted(CONTEXTS)
        };
        let unmapped = StoreSpec {
            merge_row: Some(Arc::new(|mine: &Json, theirs: &Json| {
                unmapped::merge(Some(mine), Some(theirs))
                    .unwrap_or_else(|| mine.clone())
            })),
            observation: true,
            ..StoreSpec::persisted("federation.unmapped")
        };
        Stores {
            contexts: RealmMap::new(&deps.lifecycle, &deps.handles, contexts),
            unmapped: RealmMap::new(&deps.lifecycle, &deps.handles, unmapped),
            registrations: RealmMap::new(
                &deps.lifecycle,
                &deps.handles,
                StoreSpec::persisted("federation_sp.registrations"),
            ),
            refreshes: RealmMap::new(
                &deps.lifecycle,
                &deps.handles,
                StoreSpec::persisted("federation_sp.partnerRefresh"),
            ),
            settings: deps.settings.clone(),
            claims: deps.claims.clone(),
        }
    }

    /// `contextTtlMs()`.
    // A hot path: no span.
    pub fn ttl_ms(&self) -> f64 {
        let minutes = self.settings.value_of("federation.requestTtlMin");
        minutes.as_int() as f64 * 60_000.0
    }

    /// `putContext(record)`: keeps a sign-in under its handle's digest, the
    /// oldest let go of where `federation.maxContexts` are kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn put(&self, started: &Started) -> Result<(), String> {
        let now = now_ms_f64();
        let mut flow = started.flow.clone();
        flow.started_at = now;
        flow.expires = now + self.ttl_ms();
        let key =
            credential_digest(&started.handle).map_err(|e| e.to_string())?;
        let row = serde_json::to_value(&flow).map_err(|e| e.to_string())?;
        let mut held: Vec<(f64, String)> = Vec::new();
        for (key, row) in self.contexts.entries() {
            if row["expires"].as_f64().unwrap_or(0.0) < now {
                self.contexts.delete(&key);
            } else {
                held.push((row["startedAt"].as_f64().unwrap_or(0.0), key));
            }
        }
        let most = self.settings.value_of("federation.maxContexts").as_int();
        if held.len() as i64 >= most {
            held.sort_by(|a, b| a.0.total_cmp(&b.0));
            if let Some((_, oldest)) = held.first() {
                self.contexts.delete(oldest);
                tracing::warn!(
                    "federation: {most} sign-ins are in flight \
                     (federation.maxContexts), so the oldest was dropped. \
                     Whoever it belonged to will be told their response was \
                     unsolicited, which is the truth as far as this service \
                     can tell."
                );
            }
        }
        self.contexts.set(&key, row);
        Ok(())
    }

    /// `rememberFapi(handle, ..)`: the nonce a partner gave, with the
    /// sign-in it is for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_nonce(&self, handle: &str, nonce: &str) {
        let Ok(key) = credential_digest(handle) else {
            return;
        };
        if let Some(mut row) = self.contexts.get(&key) {
            row["fapiNonce"] = nonce.into();
            self.contexts.set(&key, row);
        }
    }

    /// `heldContext(handle)`: a sign-in in flight, left there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held(&self, handle: &str) -> Option<Flow> {
        if handle.is_empty() {
            return None;
        }
        let key = credential_digest(handle).ok()?;
        flow_of(&self.contexts.get(&key)?)
    }

    /// `takeContext(handle)`: a sign-in in flight, for one answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn take(&self, rt: &Handle, handle: &str) -> Result<Flow, NotTaken> {
        let key = credential_digest(handle).map_err(|_| NotTaken::Unknown)?;
        let row = self.contexts.get(&key).ok_or(NotTaken::Unknown)?;
        let now = now_ms_f64();
        let left = row["expires"].as_f64().unwrap_or(0.0) - now;
        if left < 0.0 {
            self.contexts.delete(&key);
            return Err(NotTaken::Unknown);
        }
        let here = realm::current_id();
        let asked = self.claims.claim(CONTEXTS, &key, &here, left + 60_000.0);
        let claim = rt.block_on(asked).map_err(|refused| match refused {
            ClaimRefused::Held => NotTaken::Unknown,
            ClaimRefused::Store(why) => {
                tracing::warn!(
                    "{}federation: whether a sign-in was taken up before \
                     could not be asked, so it is refused: {why}",
                    tag(codes::STS_FED_0042)
                );
                NotTaken::Unasked
            }
        })?;
        release_unless_committed(&self.claims, &claim);
        self.contexts.delete(&key);
        flow_of(&row).ok_or(NotTaken::Unknown)
    }

    /// What a relationship was last registered as.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn registered(&self, id: &str) -> Option<Registered> {
        row_of(self.registrations.get(id)?)
    }

    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn note_registered(&self, id: &str, row: &Registered) {
        self.registrations.set(id, json!(row));
    }

    /// The partners' refresh tokens held for this realm's sessions.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refreshes(&self) -> Vec<Held> {
        let all = self.refreshes.entries().into_iter();
        all.filter_map(|(_, row)| row_of(row)).collect()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn hold_refresh(&self, held: &Held) {
        self.refreshes.set(&held.session_id, json!(held));
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn drop_refresh(&self, session: &str) {
        self.refreshes.delete(session);
    }

    /// `unmappedOf(id)`: what a partner sent and nothing wrote.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unmapped_of(&self, id: &str) -> Vec<Json> {
        unmapped::listed(self.unmapped.get(id).as_ref())
    }

    /// `recordUnmapped(id, unmapped)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_unmapped(&self, id: &str, all: &[Unmapped]) {
        let held = self.unmapped.get(id);
        let now = now_ms_f64() as i64;
        if let Some(row) = unmapped::recorded(held.as_ref(), all, now) {
            self.unmapped.set(id, row);
        }
    }
}
