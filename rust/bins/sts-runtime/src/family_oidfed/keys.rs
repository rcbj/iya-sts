// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FEDERATION ENTITY KEYS OF A REALM, made, sealed, opened and rotated
//! (`oidfed/federation_keys.ts`). What a rotation does to the table is
//! `sts-oidfed`'s; here is where a key comes from and where it is kept.
//!
//! **A REALM'S FIRST KEY IS MADE ONCE FOR THE CLUSTER**, by whoever has the
//! claim on it, in a unit of its own: the request that found none may still
//! fail, and what another node signed with that key would then verify with
//! nothing. Everyone else waits for it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::{self, Ended};
use sts_oidfed::entity::{Entity, Host as _};
use sts_oidfed::entity_statement::Signer;
use sts_oidfed::federation_keys::{
    make, opened, overlap_ms, row_of, Due, KeyChange, Rotated, State, Table,
    MINT_SCOPE, SEAL_LABEL,
};
use sts_oidfed::store::Row;
use sts_oidfed::subordinate_events::RealmEvent;

use crate::account_events::Change;

use super::host::{key_algorithm, signer_of, Here};
use super::Oidfed;

const CLAIMED_FOR_MS: f64 = 60_000.0;
/// `MINT_WAIT_MS`.
const WAIT: Duration = Duration::from_secs(15);
/// `MINT_POLL_MS`.
const POLL: Duration = Duration::from_millis(100);
/// How often a rotation begins again because the table changed under it.
const TRIES: usize = 3;

/// One wait for a key another node makes, at most [`WAIT`] of them in all:
/// a part of one operation, and nothing periodic.
async fn pause() {
    tokio::time::sleep(POLL).await;
}

#[derive(Default)]
pub struct Keys {
    /// One table is written and stored at a time where each write is stored
    /// by itself.
    // realm: held for one write of any realm.
    storing: tokio::sync::Mutex<()>,
}

fn now_ms() -> f64 {
    sts_core::time::now_ms_f64().floor()
}

/// What an operation that is a unit of its own came to.
fn kept<T>(ended: Ended<Result<T, String>>) -> Result<T, String> {
    match ended {
        Ended::Committed(out) | Ended::RolledBack(out) => out,
        Ended::Refused(_, refusal) => Err(refusal.why),
    }
}

impl Keys {
    /// The table as `next` makes it, once it is STORED: a key no other node
    /// can read would sign what nobody can verify. In a unit of work it is
    /// stored with the unit; without one it is stored here, and put back
    /// where the store did not take it.
    async fn change(
        &self,
        family: &Oidfed,
        id: &str,
        next: impl FnMut(&[Json]) -> Option<Row>,
    ) -> Result<bool, String> {
        let register = &family.register;
        if unit::inside() {
            return register.change_keys(id, next);
        }
        let _one = self.storing.lock().await;
        let before = register.keys_entry(id);
        if !register.change_keys(id, next)? {
            return Ok(false);
        }
        let after = register.keys_entry(id);
        let persistence = &family.shared.deps.persistence;
        if let Err(why) = Box::pin(persistence.settle_writes()).await {
            if !register.put_back_keys(id, after.as_deref(), before.as_deref())
            {
                tracing::debug!("oidfed: the keys of {id} moved on meanwhile");
            }
            return Err(format!("the key table was not stored: {why}"));
        }
        Ok(true)
    }

    /// A new key as a row, its private half sealed where this service
    /// holds what to seal it with. In the ambient realm.
    async fn made(
        &self,
        family: &Oidfed,
        state: State,
    ) -> Result<Json, String> {
        let deps = &family.shared.deps;
        let alg = key_algorithm(family);
        let made = deps.threads.crypto.run(move || make(&alg)).await;
        let made = made.map_err(|e| e.to_string())?;
        let made = made.map_err(|e| e.to_string())?;
        let data_keys = deps.persistence.data_keys();
        let sealed = data_keys.sealed();
        let text = if sealed {
            let id = realm::current_id();
            data_keys.seal(&made.private_text, SEAL_LABEL, &id).ok_or(
                "a Federation Entity Key could not be sealed; see the \
                     keystore errors above.",
            )?
        } else {
            made.private_text.clone()
        };
        Ok(row_of(&made, &text, sealed, state, now_ms()))
    }

    /// `ensure()`: the key table of a realm that had no current key, once
    /// there is one. `None` where none could be made or waited for.
    #[tracing::instrument(level = "debug", skip(self, family))]
    pub async fn first(&self, family: &Arc<Oidfed>, id: &str) -> Option<Table> {
        let one = family.shared.deps.registry.get(id)?;
        let work = realm::run(one, self.first_here(family, id));
        let failed = match Box::pin(unit::outside(work)).await {
            Ok(Ok(table)) => return Some(table),
            Ok(Err(why)) => why,
            Err(refusal) => refusal.why,
        };
        tracing::error!(
            "{}oidfed: the \"{id}\" realm has no Federation Entity Key: \
             {failed}",
            tag(codes::STS_OIDFED_0043)
        );
        None
    }

    async fn first_here(
        &self,
        family: &Arc<Oidfed>,
        id: &str,
    ) -> Result<Table, String> {
        let table = || Table::of(family.register.read(id).key_rows());
        let held = table();
        if held.current().is_some() {
            return Ok(held);
        }
        let deps = &family.shared.deps;
        let value = format!("{id}:{}", held.rows().len());
        let claims = &deps.claims;
        let claimed =
            claims.claim(MINT_SCOPE, &value, id, CLAIMED_FOR_MS).await;
        let claim = match claimed {
            Ok(claim) => claim,
            Err(why) => {
                tracing::debug!("oidfed: the first key is another's: {why:?}");
                let until = Instant::now() + WAIT;
                loop {
                    let held = table();
                    if held.current().is_some() {
                        return Ok(held);
                    }
                    if Instant::now() >= until {
                        return Err("nobody made one in time".to_string());
                    }
                    pause().await;
                }
            }
        };
        let work = self.mint_first(family, id);
        // Nobody is answered with it before it is stored, and what the store
        // refused is not held here either: another node makes one then.
        let units = &deps.units;
        let done = units.run_stored("oidfed.key-mint", work, Result::is_ok);
        let done = kept(done.await);
        if done.is_err() {
            // Nothing of it is left, so the next request makes it.
            claims.release(&claim.handle).await;
        }
        done
    }

    async fn mint_first(
        &self,
        family: &Oidfed,
        id: &str,
    ) -> Result<Table, String> {
        let row = self.made(family, State::Current).await?;
        let mut out = Table::default();
        let next = |rows: &[Json]| {
            out = Table::of(rows);
            if out.current().is_some() {
                return None;
            }
            out.add(row.clone());
            Some(Row::keys(out.rows()))
        };
        let wrote = self.change(family, id, next).await?;
        if wrote {
            self.told(family, id, &KeyChange::minted(&row));
        }
        Ok(out)
    }

    /// The signer of the current key; `None`, and said, where this process
    /// cannot open it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn signer(&self, family: &Oidfed, row: &Json) -> Option<Signer> {
        let threads = &family.shared.deps.threads;
        let held = row["privateKey"].as_str().unwrap_or("");
        let text = if row["sealed"] == json!(true) {
            let keys = family.shared.deps.persistence.data_keys();
            keys.open(held, SEAL_LABEL)
        } else {
            Some(held.to_string())
        };
        let Some(text) = text.filter(|text| !text.is_empty()) else {
            tracing::error!(
                "{}oidfed: the Federation Entity Key {} is sealed under a \
                 key-encryption key this process does not hold, so this \
                 realm signs no federation statement. Rotate the key.",
                tag(codes::STS_OIDFED_0040),
                row["kid"]
            );
            return None;
        };
        let of = row.clone();
        let key = threads.crypto.run(move || opened(&of, &text)).await;
        match key {
            Ok(Ok(key)) => Some(signer_of(key, row, threads)),
            Ok(Err(e)) => {
                tracing::error!("oidfed: {} is not a key: {e}", row["kid"]);
                None
            }
            Err(e) => {
                tracing::error!("oidfed: a key was not opened: {e}");
                None
            }
        }
    }

    /// `record()`.
    #[tracing::instrument(level = "debug", skip(self, family, change))]
    pub fn told(&self, family: &Oidfed, id: &str, change: &KeyChange) {
        family.shared.deps.audit.audit(&json!({
            "category": "service", "action": change.action, "actor": "",
            "target": change.target, "outcome": "success",
            "summary": change.summary(id),
        }));
        tracing::info!("oidfed: {} {}", change.action, change.detail);
        let unit = |(from, to): &(String, String)| {
            format!("federation-entity-key {from} -> {to}")
        };
        if !change.rotated.is_empty() {
            family.shared.deps.signals.say(Change::ServiceKey {
                kind: "federation",
                rotated: change.rotated.iter().map(unit).collect(),
                reason: change.reason,
            });
        }
    }

    /// `keysChanged()`: the change recorded by the realm's superior in this
    /// service, which holds the change up for nothing.
    fn event(&self, here: &Arc<Here>, id: &str, what: &str) {
        let entity = Entity::of(here.clone(), id);
        let written = entity
            .realm_change(RealmEvent::KeysChanged { what })
            .map_err(|e| e.to_string())
            .and_then(|change| {
                let change: Vec<_> = change.into_iter().collect();
                here.family.register.apply(id, &change)
            });
        if let Err(why) = written {
            tracing::warn!(
                "{}oidfed: the key change could not be recorded as a \
                 subordinate event: {why}",
                tag(codes::STS_OIDFED_0065)
            );
        }
    }

    /// `rotate()`: in the ambient realm.
    #[tracing::instrument(level = "debug", skip(self, here))]
    pub async fn rotate(
        &self,
        here: &Arc<Here>,
        emergency: bool,
        why: &str,
    ) -> Result<Json, String> {
        let id = realm::current_id();
        let family = &here.family;
        for _ in 0..TRIES {
            let held = Table::of(family.register.read(&id).key_rows());
            let mut made = Vec::new();
            for _ in 0..held.needs(emergency) {
                made.push(self.made(family, State::Next).await?);
            }
            let work = self.rotated(here, &id, emergency, why, &made);
            let units = &family.shared.deps.units;
            let _turn = family.turn.clone().lock_owned().await;
            let done = units.run("oidfed.key-rotate", work, Result::is_ok);
            if let Some(done) = kept(done.await)? {
                return Ok(json!({
                    "ok": true, "from": done.from, "to": done.to,
                    "next": done.next, "emergency": emergency,
                }));
            }
        }
        Err("the key table went on changing".to_string())
    }

    async fn rotated(
        &self,
        here: &Arc<Here>,
        id: &str,
        emergency: bool,
        why: &str,
        made: &[Json],
    ) -> Result<Option<Rotated>, String> {
        let days = here.number("oidfed.keyOverlapDays");
        let mut done = None;
        let next = |rows: &[Json]| {
            let mut table = Table::of(rows);
            let overlap = overlap_ms(days);
            done = table.rotate(emergency, overlap, now_ms(), made);
            done.as_ref().map(|_| Row::keys(table.rows()))
        };
        self.change(&here.family, id, next).await?;
        if let Some(done) = &done {
            let change = KeyChange::rotated(done, emergency, why);
            self.told(&here.family, id, &change);
            if let Some(what) = &change.event {
                self.event(here, id, what);
            }
        }
        Ok(done)
    }

    /// `scheduledStep()`: in the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn scheduled(&self, here: &Arc<Here>) -> Result<Json, String> {
        let id = realm::current_id();
        let family = &here.family;
        let table = self
            .first(family, &id)
            .await
            .ok_or("the realm has no Federation Entity Key")?;
        let days = here.number("oidfed.keyRotationDays");
        let overlap = overlap_ms(here.number("oidfed.keyOverlapDays"));
        match table.due(days, overlap, now_ms()) {
            Due::Nothing => Ok(json!({ "due": false })),
            Due::Rotate => self.rotate(here, false, "scheduled").await,
            Due::MintNext => {
                let row = self.made(family, State::Next).await?;
                let _turn = family.turn.clone().lock_owned().await;
                let work = self.published(here, &id, &row);
                let units = &family.shared.deps.units;
                let done = units.run("oidfed.key-next", work, Result::is_ok);
                kept(done.await)?;
                Ok(json!({ "minted": row["kid"] }))
            }
        }
    }

    async fn published(
        &self,
        here: &Arc<Here>,
        id: &str,
        row: &Json,
    ) -> Result<(), String> {
        let next = |rows: &[Json]| {
            let mut table = Table::of(rows);
            table.add(row.clone());
            Some(Row::keys(table.rows()))
        };
        self.change(&here.family, id, next).await?;
        let kid = row["kid"].as_str().unwrap_or("");
        let what = format!(
            "The key {kid} was published as the next Federation Entity Key."
        );
        self.event(here, id, &what);
        Ok(())
    }
}

impl Here {
    /// A numeric setting of the ambient realm.
    // A hot path, one read; no span.
    pub fn number(&self, key: &str) -> f64 {
        self.setting(&realm::current_id(), key)
            .as_f64()
            .unwrap_or(0.0)
    }
}
