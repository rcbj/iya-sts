// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE COMMITTER'S STORE HALF (`rust/UNITS_OF_WORK.md`, design B): one batch
//! of all five parts goes in, and what became of it comes out.
//!
//! Today its one caller is the flush, which writes what no request owns
//! (writer 0). A unit's commit will call the same function: it is told
//! whether its writes are in the store, were refused for good, may be tried
//! again, or are in doubt, and nothing is settled in memory before it is
//! told.
//!
//! **A VALUE A COLUMN CAN NEVER HOLD fails the whole transaction**, and
//! trying again fails again. What a caller wants then depends on whose
//! value it is ([`Poison`]): a unit is refused whole, and writer 0 drops
//! the value and stores the rest, found by halving
//! (`flushStepByStep()`'s bisect, STS-STORE-0205).

use std::sync::Arc;

use sts_core::errors::codes;
use sts_core::log::tag;

use crate::batch::{Atom, Dropped, FlushAnswer, FlushBatch};
use crate::carried::carrying;
use crate::driver::{Driver, Fault, StoreError, StoreResult};

/// What to do with a value the store can never hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Poison {
    /// Nothing of the batch is stored: a request owns it and is told.
    Refuse,
    /// The value is left out and everything else is stored: nobody waits
    /// for it alone, and it would block every later write.
    Drop,
}

/// What became of a batch.
#[derive(Debug)]
pub enum Fate {
    /// All of it is stored.
    Stored(FlushAnswer),
    /// All but these, which the store can never hold.
    Partly(FlushAnswer, Vec<Dropped>),
    /// Nothing is stored, and trying again cannot change that.
    Refused(StoreError),
    /// The store did not take it. Under [`Poison::Drop`] some may be
    /// stored, where the store went away during the halving; writing the
    /// whole batch again is right either way, as after [`Fate::InDoubt`].
    NotStored(StoreError),
    /// Whether it was stored cannot be told (STS-STORE-0206).
    InDoubt(StoreError),
}

impl Fate {
    fn failed(e: StoreError) -> Fate {
        match e.fault {
            Fault::Permanent => Fate::Refused(e),
            Fault::InDoubt => Fate::InDoubt(e),
            Fault::Other | Fault::Conflict => Fate::NotStored(e),
        }
    }
}

/// Stores batches through one driver.
#[derive(Clone)]
pub struct Committer {
    driver: Arc<dyn Driver>,
}

impl Committer {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(driver: Arc<dyn Driver>) -> Committer {
        Committer { driver }
    }

    /// Stores one batch, with the key rows waiting in this process (P4a
    /// part 2 (b)), and answers what became of it.
    ///
    /// A BATCH WITH ENTRIES CARRIES NOBODY ELSE'S KEY ROW. The driver stores
    /// the data keys its entries are sealed under before it opens the
    /// transaction, and so asks for the keystore's own turn and for the
    /// queue's. Whoever has one of the two may be the caller whose row was
    /// just taken and who waits for this batch's answer: each then waited
    /// for the other, and every flush behind them, without end. The first
    /// start of a service stood still that way (2026-12-23), its authority's
    /// rows being stored beside its first entries. What waits is written by
    /// whoever has the queue's turn.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn commit(&self, batch: FlushBatch, poison: Poison) -> Fate {
        let mut whole = batch;
        let own = whole.keys.len();
        #[cfg(test)]
        committer_tests::before_taking(&self.driver).await;
        let waiting = self
            .driver
            .key_queue()
            .filter(|_| whole.directory.is_none())
            .map(|q| q.take())
            .unwrap_or_default();
        whole.keys.extend(waiting.iter().map(|w| w.row.clone()));
        let first = match self.save(&whole, !waiting.is_empty()).await {
            Err(e) if e.fault == Fault::Permanent && !waiting.is_empty() => {
                // The value may be one of theirs: they are given back, to be
                // written alone, and the batch is asked again without them.
                drop(waiting);
                whole.keys.truncate(own);
                self.driver.save_together(&whole).await
            }
            Ok(mut answer) => {
                let theirs = answer.keys.split_off(own.min(answer.keys.len()));
                for (one, said) in waiting.into_iter().zip(theirs) {
                    one.answer(said);
                }
                Ok(answer)
            }
            // `waiting` is dropped: each is written alone by its caller.
            other => other,
        };
        match first {
            Ok(answer) => Fate::Stored(answer),
            Err(e) if e.fault == Fault::Permanent && poison == Poison::Drop => {
                tracing::warn!(
                    "{}persistence: a flush met a value the store can never \
                     hold ({}). It is written again part by part, which \
                     drops only what can never be stored.",
                    tag(codes::STS_STORE_0205),
                    e
                );
                match self.halve(&whole).await {
                    Ok((answer, dropped)) if dropped.is_empty() => {
                        Fate::Stored(answer)
                    }
                    Ok((answer, dropped)) => Fate::Partly(answer, dropped),
                    Err(e) => Fate::failed(e),
                }
            }
            Err(e) => Fate::failed(e),
        }
    }

    /// `carried`: the batch holds rows whose callers wait for its answer.
    async fn save(
        &self,
        whole: &FlushBatch,
        carried: bool,
    ) -> StoreResult<FlushAnswer> {
        let saved = self.driver.save_together(whole);
        if carried {
            return carrying(saved).await;
        }
        saved.await
    }

    /// The batch stored by halves, in the order its parts are written, down
    /// to the values that fail alone.
    async fn halve(
        &self,
        batch: &FlushBatch,
    ) -> StoreResult<(FlushAnswer, Vec<Dropped>)> {
        let atoms = batch.atoms();
        let mut answer = FlushAnswer::default();
        let mut dropped: Vec<Dropped> = Vec::new();
        // Realms the store does not have, because their row was dropped.
        let mut missing: Vec<usize> = Vec::new();
        let middle = atoms.len() / 2;
        let mut todo: Vec<Vec<Atom>> = if atoms.len() > 1 {
            vec![atoms[middle..].to_vec(), atoms[..middle].to_vec()]
        } else {
            vec![atoms]
        };
        while let Some(mut part) = todo.pop() {
            part.retain(|a| match a {
                Atom::RealmSetting(i, _) => !missing.contains(i),
                _ => true,
            });
            let Some(one) = part.first().copied() else {
                continue;
            };
            match self.driver.save_together(&batch.pick(&part)).await {
                Ok(mut said) => {
                    answer.outcomes.append(&mut said.outcomes);
                    answer.keys.append(&mut said.keys);
                    answer.minted.refused.append(&mut said.minted.refused);
                    answer.minted.merged.append(&mut said.minted.merged);
                }
                Err(e) if e.fault != Fault::Permanent => return Err(e),
                Err(_) if part.len() > 1 => {
                    let rest = part.split_off(part.len() / 2);
                    todo.push(rest);
                    todo.push(part);
                }
                Err(e) => {
                    if let Atom::Key(_) = one {
                        answer.keys.push(Err(e.message));
                        continue;
                    }
                    let Some(what) = batch.dropped(one) else {
                        return Err(e);
                    };
                    if let Atom::Realm(i) = one {
                        if batch.realm_is_new(i) {
                            missing.push(i);
                        }
                    }
                    Committer::say_dropped(&what, &e);
                    dropped.push(what);
                }
            }
        }
        Ok((answer, dropped))
    }

    fn say_dropped(what: &Dropped, e: &StoreError) {
        let (code, name) = match what {
            Dropped::Entry { realm, key } => (
                codes::STS_STORE_0168,
                format!(
                    "the directory entry {} in the \"{}\" realm",
                    key.escape_debug(),
                    realm
                ),
            ),
            Dropped::Realm { id, setting: None } => {
                (codes::STS_STORE_0169, format!("the \"{}\" realm's row", id))
            }
            Dropped::Realm {
                id,
                setting: Some(key),
            } => (
                codes::STS_STORE_0169,
                format!("the setting {} of the \"{}\" realm", key, id),
            ),
            Dropped::Setting { key } => {
                (codes::STS_STORE_0169, format!("the setting {}", key))
            }
            // The key is a name (a session id is a cookie): never said.
            Dropped::Minted { handle, realm, .. } => (
                codes::STS_STORE_0092,
                format!("a \"{}\" row of the \"{}\" realm", handle, realm),
            ),
        };
        tracing::error!(
            "{}persistence: {} can never be stored ({}). It is dropped from \
             the flush and stays in this process's memory; everything else \
             in the flush is stored.",
            tag(code),
            name,
            e
        );
    }
}

#[cfg(test)]
#[path = "committer_tests.rs"]
mod committer_tests;
