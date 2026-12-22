// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The challenges this service has handed out, and what has been spent
//! against them: RFC 7616's nonces with their counts, and RFC 7486's
//! challenges with the signatures made over them.
//!
//! **A SPEND IS ONE ACT.** Whether the challenge still stands, whether the
//! value was used, and recording that it now is, happen under one lock. Of
//! two copies of a credential sent at once, one is accepted. A challenge
//! that has been forgotten accepts nothing, so forgetting one to make room
//! never lets an old credential back in.
//!
//! **NOTHING HERE HOLDS A CREDENTIAL**: every key and value is the SHA-256
//! of the one a client shows ([`sts_crypto::secrets::credential_digest`]).

use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use indexmap::IndexMap;

/// How many counts one Digest nonce may take before it is retired.
pub const MAX_COUNTS_PER_NONCE: usize = 1024;

/// Which scheme a challenge is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Digest,
    Hoba,
}

/// What came of presenting a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spent {
    /// Nobody had: it is this request's.
    First,
    /// Another request to this process had it.
    Here,
    /// Another process of this service had it.
    Elsewhere,
    /// The challenge does not stand any more.
    Forgotten,
    /// The store could not be asked. A refusal, never an acceptance.
    Unknown(String),
}

/// How long and how many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub lifetime_ms: i64,
    /// How many challenges stand at once.
    pub challenges: usize,
    /// How many signatures are remembered at once (HOBA).
    pub signatures: usize,
}

/// One realm's challenges.
///
/// A deployment of several processes fills this with a store they share, or
/// with [`Challenges`] and a claim every process sees: [`Ledger::spend`]
/// then answers [`Spent::First`] only to the one that holds both.
pub trait Ledger: Send + Sync {
    /// Records a challenge handed out, dropping the expired ones and, past
    /// the bound, the oldest.
    fn issued(&self, kind: Kind, key: &str, now: i64, bounds: &Bounds);
    /// When a challenge was handed out, where it is still held.
    fn issued_at(&self, kind: Kind, key: &str) -> Option<i64>;
    fn forget(&self, kind: Kind, key: &str);
    /// Whether a value was used. For the order of refusals only: the answer
    /// that lets a credential in is [`Ledger::spend`]'s.
    fn is_spent(&self, kind: Kind, key: &str, value: &str) -> bool;
    /// Uses a value: one check and record.
    fn spend(
        &self,
        kind: Kind,
        key: &str,
        value: &str,
        now: i64,
        bounds: &Bounds,
    ) -> Spent;
}

#[derive(Debug, Default)]
struct Issued {
    at: i64,
    // Digest: the counts used with this nonce.
    counts: HashSet<String>,
}

#[derive(Debug, Default)]
struct Held {
    digest: IndexMap<String, Issued>,
    hoba: IndexMap<String, Issued>,
    // HOBA: the challenge each signature was made over, oldest first.
    signatures: IndexMap<String, String>,
}

impl Held {
    fn of(&mut self, kind: Kind) -> &mut IndexMap<String, Issued> {
        match kind {
            Kind::Digest => &mut self.digest,
            Kind::Hoba => &mut self.hoba,
        }
    }

    // Room for one more signature. A challenge goes with the oldest of its
    // signatures, so what is forgotten cannot be shown again.
    fn make_room(&mut self, most: usize) {
        if self.signatures.len() < most {
            return;
        }
        let hoba = &self.hoba;
        self.signatures.retain(|_, over| hoba.contains_key(over));
        while self.signatures.len() >= most {
            let Some(over) = self.signatures.first().map(|(_, c)| c.clone())
            else {
                return;
            };
            self.hoba.shift_remove(&over);
            self.signatures.retain(|_, c| *c != over);
        }
    }
}

/// One process's challenges, in memory.
#[derive(Debug, Default)]
pub struct Challenges(Mutex<Held>);

impl Challenges {
    #[tracing::instrument(level = "debug")]
    pub fn new() -> Challenges {
        Challenges::default()
    }

    // Nothing panics while the lock is held; if something did, what is
    // recorded is still what was recorded.
    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Ledger for Challenges {
    fn issued(&self, kind: Kind, key: &str, now: i64, bounds: &Bounds) {
        let mut held = self.held();
        let all = held.of(kind);
        all.retain(|_, one| now - one.at <= bounds.lifetime_ms);
        while !all.is_empty() && all.len() >= bounds.challenges {
            all.shift_remove_index(0);
        }
        let one = Issued {
            at: now,
            counts: HashSet::new(),
        };
        all.insert(key.to_string(), one);
    }

    fn issued_at(&self, kind: Kind, key: &str) -> Option<i64> {
        self.held().of(kind).get(key).map(|one| one.at)
    }

    fn forget(&self, kind: Kind, key: &str) {
        self.held().of(kind).shift_remove(key);
    }

    fn is_spent(&self, kind: Kind, key: &str, value: &str) -> bool {
        let held = self.held();
        match kind {
            Kind::Digest => held
                .digest
                .get(key)
                .is_some_and(|one| one.counts.contains(value)),
            Kind::Hoba => held.signatures.contains_key(value),
        }
    }

    fn spend(
        &self,
        kind: Kind,
        key: &str,
        value: &str,
        now: i64,
        bounds: &Bounds,
    ) -> Spent {
        let mut held = self.held();
        let stands = |one: &Issued| now - one.at <= bounds.lifetime_ms;
        if !held.of(kind).get(key).is_some_and(stands) {
            return Spent::Forgotten;
        }
        match kind {
            Kind::Digest => {
                let Some(one) = held.digest.get_mut(key) else {
                    return Spent::Forgotten;
                };
                if !one.counts.insert(value.to_string()) {
                    return Spent::Here;
                }
                if one.counts.len() >= MAX_COUNTS_PER_NONCE {
                    held.digest.shift_remove(key);
                }
            }
            Kind::Hoba => {
                if held.signatures.contains_key(value) {
                    return Spent::Here;
                }
                held.make_room(bounds.signatures);
                held.signatures.insert(value.to_string(), key.to_string());
            }
        }
        Spent::First
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    const BOUNDS: Bounds = Bounds {
        lifetime_ms: 1000,
        challenges: 4,
        signatures: 3,
    };

    #[test]
    fn one_of_many_copies_is_accepted() {
        for kind in [Kind::Digest, Kind::Hoba] {
            for round in 0..200 {
                let ledger = Challenges::new();
                ledger.issued(kind, "k", 0, &BOUNDS);
                let start = Barrier::new(8);
                let first = std::thread::scope(|s| {
                    let all: Vec<_> = (0..8)
                        .map(|_| {
                            s.spawn(|| {
                                start.wait();
                                ledger.spend(kind, "k", "v", 1, &BOUNDS)
                            })
                        })
                        .collect();
                    all.into_iter()
                        .filter_map(|t| t.join().ok())
                        .filter(|a| *a == Spent::First)
                        .count()
                });
                assert_eq!(first, 1, "{kind:?}, round {round}");
            }
        }
    }

    #[test]
    fn a_retired_nonce_accepts_nothing() {
        let ledger = Challenges::new();
        ledger.issued(Kind::Digest, "n", 0, &BOUNDS);
        for nc in 0..MAX_COUNTS_PER_NONCE {
            let nc = nc.to_string();
            let came = ledger.spend(Kind::Digest, "n", &nc, 0, &BOUNDS);
            assert_eq!(came, Spent::First);
        }
        let again = ledger.spend(Kind::Digest, "n", "0", 0, &BOUNDS);
        assert_eq!(again, Spent::Forgotten);
    }

    #[test]
    fn room_is_made_without_letting_a_signature_back() {
        let ledger = Challenges::new();
        ledger.issued(Kind::Hoba, "a", 0, &BOUNDS);
        ledger.issued(Kind::Hoba, "b", 0, &BOUNDS);
        for (over, sig) in [("a", "1"), ("a", "2"), ("b", "3"), ("b", "4")] {
            let came = ledger.spend(Kind::Hoba, over, sig, 0, &BOUNDS);
            assert_eq!(came, Spent::First, "{sig}");
        }
        let old = ledger.spend(Kind::Hoba, "a", "1", 0, &BOUNDS);
        assert_eq!(old, Spent::Forgotten);
        assert!(ledger.is_spent(Kind::Hoba, "b", "3"));
    }

    #[test]
    fn a_challenge_expires_and_the_oldest_goes_first() {
        let ledger = Challenges::new();
        for (at, key) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            ledger.issued(Kind::Digest, key, at as i64, &BOUNDS);
        }
        assert_eq!(ledger.issued_at(Kind::Digest, "a"), None);
        assert_eq!(ledger.issued_at(Kind::Digest, "e"), Some(4));
        let late = ledger.spend(Kind::Digest, "b", "1", 1002, &BOUNDS);
        assert_eq!(late, Spent::Forgotten);
    }
}
