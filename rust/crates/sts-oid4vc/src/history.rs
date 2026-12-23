// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A person's own credentials, as they are listed to them and removed by
//! them (`vc_issued.ts`'s `issuancesForSubject()` and
//! `removeForSubject()`).
//!
//! **A BATCH IS ONE ISSUANCE** (#670): a Credential Response carries a copy
//! for each key the wallet proved, and each copy has a row of its own. What
//! they share is the response's `notification_id`, so they are grouped by
//! it. Neither id says anything of a credential: each is a digest of where
//! it is kept, and the two kinds are digests of different strings.

use std::collections::BTreeMap;

use sts_crypto::jws_alg::Hash;

use crate::issued::{Issued, IssuedCredential, IssuedRow};
use crate::status_codec::status;

/// One copy of a credential (`HistoryEntry`).
#[derive(Debug, Clone, PartialEq)]
pub struct Copy {
    pub id: String,
    pub format: String,
    pub config_id: String,
    pub status: &'static str,
    pub key_thumbprint: String,
    pub held: IssuedCredential,
    issuance: String,
    row: String,
}

impl Copy {
    /// Whether its holder may still take it back.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn removable(&self) -> bool {
        ["valid", "suspended"].contains(&self.status)
    }
}

/// What one Credential Response delivered (`IssuanceEntry`).
#[derive(Debug, Clone, PartialEq)]
pub struct Issuance {
    pub id: String,
    pub format: String,
    pub config_id: String,
    pub issued_at: i64,
    /// 0 where a copy does not end.
    pub expires_at: i64,
    /// The copies' own where they agree, or `mixed`.
    pub status: &'static str,
    pub counts: BTreeMap<&'static str, i64>,
    pub removed_at: i64,
    pub wallet_event: String,
    pub wallet_event_at: i64,
    pub copies: Vec<Copy>,
}

/// What a removal came to.
#[derive(Debug, Clone, PartialEq)]
pub struct Removed {
    pub already: bool,
    /// `copy` or `issuance`.
    pub scope: &'static str,
    pub removed: usize,
    pub copies: usize,
    /// The first removed one's configuration, or its format.
    pub what: String,
}

fn digest(text: &str) -> String {
    let made = Hash::Sha256.digest(text.as_bytes());
    sts_crypto::b64::encode(&made).chars().take(22).collect()
}

fn copy_id(row: &IssuedRow, one: &IssuedCredential) -> String {
    let place = if one.status_key.is_empty() {
        &one.artifact_key
    } else {
        &one.status_key
    };
    digest(&format!("{}|{}|{place}", row.key, one.issued_at))
}

fn issuance_id(issuance: &str) -> String {
    digest(&format!("issuance|{issuance}"))
}

impl Issued<'_> {
    /// `stateOf()`: the first that applies.
    fn state_of(
        &self,
        row: &IssuedRow,
        one: &IssuedCredential,
    ) -> &'static str {
        if one.removed_at != 0 {
            return "removed";
        }
        if row.disowned_at != 0 && one.issued_at <= row.disowned_at {
            return "signed-out";
        }
        let artifact = &one.artifact_key;
        if !artifact.is_empty() && self.withdrawn.artifact(artifact).is_some() {
            return "revoked";
        }
        let value = match one.status_key.as_str() {
            "" => status::VALID,
            key => self.withdrawn.status_of(key),
        };
        match value {
            status::VALID => {}
            status::SUSPENDED => return "suspended",
            _ => return "revoked",
        }
        if one.expires_at != 0 && one.expires_at <= self.now_ms {
            return "expired";
        }
        "valid"
    }

    /// `copiesOfSubject()`, in the order they were recorded.
    fn copies_of(&self, subject: &str) -> Vec<Copy> {
        if subject.is_empty() {
            return Vec::new();
        }
        let mut rows = self.store.all();
        rows.retain(|row| row.subject == subject);
        rows.sort_by_key(|row| row.issued_at);
        let copies = rows.iter().flat_map(|row| {
            row.credentials.iter().map(move |one| {
                let id = copy_id(row, one);
                Copy {
                    issuance: match one.notification_id.as_str() {
                        "" => format!("c:{id}"),
                        named => format!("n:{named}"),
                    },
                    id,
                    format: row.format.clone(),
                    config_id: row.config_id.clone(),
                    status: self.state_of(row, one),
                    key_thumbprint: row.jkt.clone(),
                    held: one.clone(),
                    row: row.key.clone(),
                }
            })
        });
        copies.collect()
    }

    /// `issuancesForSubject()`, newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issuances_of(&self, subject: &str) -> Vec<Issuance> {
        let mut groups: Vec<(String, Vec<Copy>)> = Vec::new();
        for copy in self.copies_of(subject) {
            match groups.iter_mut().find(|(k, _)| *k == copy.issuance) {
                Some((_, held)) => held.push(copy),
                None => groups.push((copy.issuance.clone(), vec![copy])),
            }
        }
        let mut out: Vec<Issuance> = groups
            .into_iter()
            .filter_map(|(key, copies)| issuance(&key, copies))
            .collect();
        out.sort_by_key(|one| std::cmp::Reverse(one.issued_at));
        out
    }

    /// `removeForSubject()`: one copy, or every copy of an issuance, by its
    /// id. `None` where the person has none of that id.
    #[tracing::instrument(level = "debug", skip(self, subject))]
    pub fn remove_of(
        &self,
        subject: &str,
        id: &str,
        via: &str,
    ) -> Option<Removed> {
        let mine = self.copies_of(subject);
        let mut scope = "copy";
        let mut targets: Vec<&Copy> =
            mine.iter().filter(|one| one.id == id).collect();
        if targets.is_empty() {
            scope = "issuance";
            targets = mine
                .iter()
                .filter(|one| issuance_id(&one.issuance) == id)
                .collect();
        }
        let first = targets.first()?;
        let mut out = Removed {
            already: true,
            scope,
            removed: 0,
            copies: targets.len(),
            what: match first.config_id.as_str() {
                "" => first.format.clone(),
                named => named.to_string(),
            },
        };
        let mut keys: Vec<&str> =
            targets.iter().map(|one| one.row.as_str()).collect();
        keys.dedup();
        let mut ended = Vec::new();
        for key in keys {
            let Some(mut row) = self.store.get(key) else {
                continue;
            };
            let wanted: Vec<&str> = targets
                .iter()
                .filter(|one| one.row == key)
                .map(|one| one.id.as_str())
                .collect();
            let ids: Vec<String> = row
                .credentials
                .iter()
                .map(|one| copy_id(&row, one))
                .collect();
            let mut changed = false;
            for (one, its) in row.credentials.iter_mut().zip(&ids) {
                if wanted.contains(&its.as_str()) && one.removed_at == 0 {
                    one.removed_at = self.now_ms;
                    one.removed_via = via.to_string();
                    ended.push(one.status_key.clone());
                    changed = true;
                }
            }
            // Whole, so a row is written once however many copies it has.
            if changed {
                self.store.put(row);
            }
        }
        out.removed = ended.len();
        out.already = ended.is_empty();
        for key in ended.iter().filter(|key| !key.is_empty()) {
            self.withdrawn.invalidate(key, via);
        }
        Some(out)
    }
}

fn issuance(key: &str, mut copies: Vec<Copy>) -> Option<Issuance> {
    let first = copies.first()?;
    let (format, config_id) = (first.format.clone(), first.config_id.clone());
    let mut counts = BTreeMap::new();
    for one in &copies {
        *counts.entry(one.status).or_insert(0) += 1;
    }
    let mut states = counts.keys();
    let status = match (states.next(), states.next()) {
        (Some(only), None) => only,
        _ => "mixed",
    };
    let held = || copies.iter().map(|one| &one.held);
    let ends = held().map(|one| one.expires_at);
    // The first of those that say it last.
    let mut said: Option<&IssuedCredential> = None;
    for one in held().filter(|one| one.wallet_event_at > 0) {
        if said.is_none_or(|s| one.wallet_event_at > s.wallet_event_at) {
            said = Some(one);
        }
    }
    let (wallet_event, wallet_event_at) = said
        .map(|one| (one.wallet_event.clone(), one.wallet_event_at))
        .unwrap_or_default();
    let out = Issuance {
        id: issuance_id(key),
        format,
        config_id,
        issued_at: held().map(|one| one.issued_at).min().unwrap_or(0),
        expires_at: if ends.clone().any(|at| at == 0) {
            0
        } else {
            ends.max().unwrap_or(0)
        },
        status,
        counts,
        removed_at: held().map(|one| one.removed_at).max().unwrap_or(0),
        wallet_event,
        wallet_event_at,
        copies: Vec::new(),
    };
    // Stable, so two of one millisecond stay as they were recorded.
    copies.sort_by_key(|one| one.held.issued_at);
    Some(Issuance { copies, ..out })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::configs::Format;
    use crate::issued::{IssuedStore, NewIssued, Withdrawn};

    #[derive(Default)]
    struct Shelf(Mutex<BTreeMap<String, IssuedRow>>);

    impl IssuedStore for Shelf {
        fn get(&self, key: &str) -> Option<IssuedRow> {
            self.0.lock().unwrap().get(key).cloned()
        }
        fn put(&self, row: IssuedRow) {
            self.0.lock().unwrap().insert(row.key.clone(), row);
        }
        fn remove(&self, key: &str) {
            self.0.lock().unwrap().remove(key);
        }
        fn all(&self) -> Vec<IssuedRow> {
            self.0.lock().unwrap().values().cloned().collect()
        }
        fn make_room(&self) {}
    }

    #[derive(Default)]
    struct Statuses(Mutex<BTreeMap<String, u64>>);

    impl Withdrawn for Statuses {
        fn artifact(&self, _: &str) -> Option<(String, String)> {
            None
        }
        fn status_of(&self, key: &str) -> u64 {
            self.0.lock().unwrap().get(key).copied().unwrap_or(0)
        }
        fn status_change(&self, _: &str) -> Option<(u64, i64, String)> {
            None
        }
        fn invalidate(&self, key: &str, _: &str) {
            self.0.lock().unwrap().insert(key.to_string(), 1);
        }
    }

    const NOW: i64 = 1_800_000_000_000;

    fn keep(register: &Issued<'_>, who: &str, n: &str, response: &str) {
        let kept = register.record(NewIssued {
            credential: &format!("a.b.{n}~"),
            format: Format::SdJwtVc,
            config_id: "IdentityCredential",
            subject: who,
            jkt: &format!("thumb-{n}"),
            about: IssuedCredential {
                status_key: n.to_string(),
                expires_at: NOW + 1000,
                notification_id: response.to_string(),
                ..IssuedCredential::default()
            },
        });
        assert!(kept.unwrap().is_some());
    }

    #[test]
    fn a_batch_is_one_issuance_and_only_its_holder_takes_it_back() {
        let (store, withdrawn) = (Shelf::default(), Statuses::default());
        let at = |now_ms| Issued {
            store: &store,
            withdrawn: &withdrawn,
            now_ms,
        };
        let register = at(NOW);
        for n in ["1", "2", "3"] {
            keep(&register, "urn:uuid:1", n, "one-response");
        }
        keep(&at(NOW + 1), "urn:uuid:1", "4", "");
        keep(&register, "urn:uuid:2", "5", "one-response");
        let mine = register.issuances_of("urn:uuid:1");
        let sizes: Vec<usize> = mine.iter().map(|i| i.copies.len()).collect();
        assert_eq!(sizes, [1, 3], "newest first, a batch as one");
        assert_eq!(mine[1].status, "valid");
        // Somebody else's id names nothing of this person's.
        let theirs = &register.issuances_of("urn:uuid:2")[0];
        let id = &theirs.copies[0].id;
        assert_eq!(register.remove_of("urn:uuid:1", id, "me"), None);
        assert_eq!(register.remove_of("urn:uuid:1", "", "me"), None);
        // One copy, and then what is left of the issuance.
        let id = mine[1].copies[0].id.clone();
        let one = register.remove_of("urn:uuid:1", &id, "me").unwrap();
        assert_eq!((one.scope, one.removed, one.copies), ("copy", 1, 1));
        let batch = register.issuances_of("urn:uuid:1").remove(1);
        assert_eq!(batch.status, "mixed");
        assert_eq!(batch.counts["removed"], 1);
        let all = register.remove_of("urn:uuid:1", &batch.id, "me").unwrap();
        assert_eq!((all.scope, all.removed, all.copies), ("issuance", 2, 3));
        let again = register.remove_of("urn:uuid:1", &batch.id, "me").unwrap();
        assert!(again.already);
        assert_eq!(withdrawn.0.lock().unwrap().len(), 3);
        assert_eq!(register.issuances_of("urn:uuid:2")[0].status, "valid");
        // Past its life.
        let later = at(NOW + 5000);
        assert_eq!(later.issuances_of("urn:uuid:2")[0].status, "expired");
        assert!(later.issuances_of("").is_empty());
    }
}
