// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_status.ts`: the status-list entries of the credentials a realm
//! issued. An index is given to one credential, its row is merged between
//! processes so that a revocation is never lost, and the lists the realm
//! publishes are packed from the rows. The lists are signed and served by
//! the caller.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_oauth::js::encode_uri_component;

use crate::configs::Format;
use crate::ports::{Claimed, OneTimeValues, Randomness, Settings};
use crate::properties::{BITSTRING_MIN_ENTRIES, CLAIM_SKEW_MS, DAY_MS};
use crate::status_codec::{
    bitstring_entry, pack_bitstring, pack_tsl, status, BitstringEntry,
    NewEntry, Reference,
};
use crate::{VcError, VcResult};

/// How many credentials one list tells apart.
pub const LIST_SIZE: u64 = BITSTRING_MIN_ENTRIES;
/// VALID, INVALID and SUSPENDED fit in two bits.
pub const TSL_BITS: u8 = 2;
pub const TSL_PATH: &str = "/oid4vci/status-lists/1";
/// The same list, signed by the mdoc document signer.
pub const MDOC_TSL_PATH: &str = "/oid4vci/status-lists/mdoc";
pub const AGGREGATION_PATH: &str = "/oid4vci/status-lists";
pub const BITSTRING_PATH: &str = "/oid4vci/status-lists/bitstring";
pub const PURPOSES: [&str; 2] = ["revocation", "suspension"];

const TRIES: usize = 32;
const CHANGE_SCOPE: &str = "oid4vci.status-change";
/// `Oid4vcProperties.STATUS_CHANGE_CLAIM_MS`.
const CHANGE_CLAIM_MS: i64 = 5 * 60 * 1000;
const DEFAULT_STATUS_MS: i64 = 365 * DAY_MS;
const HOUR_MS: i64 = 3_600_000;
/// An earlier allocation with no end, in the merge's record of it
/// (`Number.MAX_SAFE_INTEGER`).
const NEVER_MS: i64 = 9_007_199_254_740_991;

/// One index's row, as Node stores it. `gen` counts the changes of status;
/// `earlier` is what is remembered of credentials the index was given to
/// before this one: whether each was revoked, and until when it lived.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Row {
    pub status: u64,
    pub format: String,
    pub config_id: String,
    pub artifact_key: String,
    pub expires_at: i64,
    pub allocated_at: i64,
    pub changed_at: i64,
    pub via: String,
    #[serde(rename = "gen", skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earlier: Option<BTreeMap<String, [i64; 2]>>,
}

type Earlier = Option<BTreeMap<String, [i64; 2]>>;

/// `laterExpiry()`: 0 is an expiry that never comes.
fn later_expiry(a: i64, b: i64) -> i64 {
    if a != 0 && b != 0 {
        a.max(b)
    } else {
        0
    }
}

fn merge_earlier(a: &Earlier, b: &Earlier) -> Earlier {
    let mut out: BTreeMap<String, [i64; 2]> = BTreeMap::new();
    for (id, [revoked, until]) in [a, b].into_iter().flatten().flatten() {
        let held = out.entry(id.clone()).or_default();
        *held = [held[0].max(*revoked), held[1].max(*until)];
    }
    (!out.is_empty()).then_some(out)
}

impl Row {
    /// `revokedUntilOf()`.
    fn revoked_until(&self) -> i64 {
        let earlier = self.earlier.iter().flatten();
        earlier
            .filter(|(_, [revoked, _])| *revoked != 0)
            .map(|(_, [_, until])| *until)
            .fold(0, i64::max)
    }

    /// `liveUntil()`: until when a credential at this index can still be
    /// presented, which for a format whose expiry is rounded is later than
    /// the row says.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn live_until(&self, settings: &dyn Settings) -> i64 {
        let own = self.expires_at;
        if own == 0 {
            return i64::MAX;
        }
        let until = if self.format == Format::MsoMdoc.as_str() {
            let validity =
                crate::credential_request::mdoc_validity_ms(settings);
            own.max(self.allocated_at.saturating_add(validity))
        } else if self.format == Format::SdJwtVc.as_str()
            || self.format == Format::JwtVcJson.as_str()
        {
            let hours = own.div_euclid(HOUR_MS)
                + i64::from(own.rem_euclid(HOUR_MS) != 0);
            own.max(hours.saturating_add(1).saturating_mul(HOUR_MS))
        } else {
            own
        };
        until.max(self.revoked_until())
    }

    /// Which allocation of the index this row is of.
    fn allocation(&self) -> String {
        format!(
            "{:016}{}",
            self.allocated_at,
            json!([self.format, self.config_id])
        )
    }

    /// `mergeEntries()`: what two processes' rows of one index say
    /// together, whichever is `mine`. A revocation wins whenever it was
    /// made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn merge(mine: &Row, theirs: &Row) -> Row {
        let (a, b) = (mine.allocation(), theirs.allocation());
        if a != b {
            return Row::merge_allocations(if a > b {
                (mine, theirs, b)
            } else {
                (theirs, mine, a)
            });
        }
        let revoked = |one: &Row| one.status == status::INVALID;
        let any = revoked(mine) || revoked(theirs);
        let order = |one: &Row| {
            let generation = if any { 0 } else { one.generation.unwrap_or(0) };
            (generation, one.changed_at, one.status, one.via.clone())
        };
        // The first of the revocations, or the last of the other changes.
        let said = match (revoked(mine), revoked(theirs)) {
            (true, false) => mine,
            (false, true) => theirs,
            (true, true) if order(theirs) < order(mine) => theirs,
            (true, true) => mine,
            (false, false) if order(theirs) < order(mine) => mine,
            (false, false) => theirs,
        };
        let generation = mine
            .generation
            .unwrap_or(0)
            .max(theirs.generation.unwrap_or(0));
        let artifacts = [&mine.artifact_key, &theirs.artifact_key];
        Row {
            artifact_key: artifacts
                .into_iter()
                .max()
                .cloned()
                .unwrap_or_default(),
            expires_at: later_expiry(mine.expires_at, theirs.expires_at),
            earlier: merge_earlier(&mine.earlier, &theirs.earlier),
            generation: if generation != 0 {
                Some(generation)
            } else {
                said.generation
            },
            ..said.clone()
        }
    }

    /// Two credentials given one index: the later row stands, and carries
    /// what the earlier one said.
    fn merge_allocations((later, earlier, id): (&Row, &Row, String)) -> Row {
        let until = match earlier.expires_at {
            0 => NEVER_MS,
            until => until,
        };
        let revoked = i64::from(earlier.status == status::INVALID);
        let own = Some(BTreeMap::from([(id, [revoked, until])]));
        let known = merge_earlier(&later.earlier, &earlier.earlier);
        let out = Row {
            earlier: merge_earlier(&known, &own),
            ..later.clone()
        };
        let until = out.revoked_until();
        if until > later.allocated_at && until > later.revoked_until() {
            tracing::error!(
                "{}vc_status: status-list index allocated at {} and at {} to \
                 two credentials that both live; the first was revoked, so \
                 the index reads INVALID for both until {}.",
                tag(codes::STS_VC_0199),
                earlier.allocated_at,
                later.allocated_at,
                until
            );
        }
        out
    }
}

/// `vc_status.entries`: this realm's rows, by index. `put` is a merge
/// between processes, not a replacement.
#[async_trait]
pub trait Entries: Send + Sync {
    fn get(&self, index: &str) -> Option<Row>;
    fn put(&self, index: &str, row: Row);
    fn each(&self, read: &mut dyn FnMut(&str, &Row));
    /// Changes a row in one step, no other change in between: `true` if
    /// `edit` said it was changed, and `false` for a row there is not.
    fn change(
        &self,
        index: &str,
        edit: &mut (dyn FnMut(&mut Row) -> bool + Send),
    ) -> bool;
    /// The same, KEPT WHATEVER BECOMES OF THE OPERATION that asked
    /// (`writeScope.independent()`).
    async fn change_for_good(
        &self,
        index: &str,
        edit: RowEdit,
    ) -> Result<bool, String>;
}

/// An edit of a row that is made on its own.
pub type RowEdit = Box<dyn FnOnce(&mut Row) -> bool + Send>;

/// Why a status was not changed (`changeStatus()`'s reasons).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotChanged {
    /// No such row, or it has that status.
    Unchanged,
    /// It is revoked, which is final.
    Revoked,
    /// Another change of it was first.
    Raced,
    /// Whether another was first could not be asked, or the change not kept.
    Store(String),
}

/// How many live credentials have each status (`counts()`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub allocated: usize,
    pub valid: usize,
    pub invalid: usize,
    pub suspended: usize,
}

/// `artifactRevokedByKey()`: whether the issued register revoked what was
/// issued under a key.
pub trait RevokedArtifacts: Send + Sync {
    fn revoked(&self, artifact_key: &str) -> bool;
}

/// `tslUri()`.
#[tracing::instrument(level = "trace")]
pub fn tsl_uri(base: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), TSL_PATH)
}

/// `tslMdocUri()`: a post-quantum signer has a list of its own.
#[tracing::instrument(level = "trace")]
pub fn tsl_mdoc_uri(base: &str, alg: &str) -> String {
    let base = base.trim_end_matches('/');
    match alg {
        "" | "ES256" | "ESP256" => format!("{}{}", base, MDOC_TSL_PATH),
        alg => {
            let alg = encode_uri_component(alg);
            format!("{}{}?alg={}", base, MDOC_TSL_PATH, alg)
        }
    }
}

/// `bitstringUri()`.
#[tracing::instrument(level = "trace")]
pub fn bitstring_uri(base: &str, purpose: &str) -> String {
    let base = base.trim_end_matches('/');
    format!("{}{}/{}", base, BITSTRING_PATH, purpose)
}

/// `ttlSeconds()`: how long a published list may be kept.
#[tracing::instrument(level = "debug", skip_all)]
pub fn ttl_s(settings: &dyn Settings) -> i64 {
    match settings.number("oid4vci.statusListTtlS") {
        seconds if seconds > 0 => seconds,
        _ => 300,
    }
}

/// `lifetimeSeconds()`: until when a published list may be believed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn lifetime_s(settings: &dyn Settings) -> i64 {
    match settings.number("oid4vci.statusListLifetimeS") {
        seconds if seconds > 0 => seconds,
        _ => 86_400,
    }
}

/// An index given to a credential about to be signed.
#[derive(Debug, Clone, PartialEq)]
pub struct Allocated {
    pub idx: u64,
    /// `status.status_list`, for a JOSE credential.
    pub reference: Option<Reference>,
    /// `credentialStatus`, for a W3C one.
    pub credential_status: Option<Json>,
}

/// `VcStatus`, over the ambient realm's rows.
pub struct Statuses<'a> {
    pub settings: &'a dyn Settings,
    pub entries: &'a dyn Entries,
    pub artifacts: &'a dyn RevokedArtifacts,
    pub now_ms: i64,
}

impl Statuses<'_> {
    /// `allocate()`: an index no live credential has. The claim is what
    /// keeps two processes from giving one index twice.
    #[tracing::instrument(level = "debug", skip(self, random, once))]
    pub async fn allocate(
        &self,
        base: &str,
        format: Format,
        config_id: &str,
        expires_at_ms: i64,
        random: &dyn Randomness,
        once: &dyn OneTimeValues,
    ) -> VcResult<Allocated> {
        let lives_ms = match expires_at_ms {
            0 => DEFAULT_STATUS_MS,
            at => (at - self.now_ms).max(0),
        };
        for _ in 0..TRIES {
            let idx = random.integer(0, LIST_SIZE)?;
            let key = idx.to_string();
            let held = self.entries.get(&key);
            if held
                .is_some_and(|row| row.live_until(self.settings) > self.now_ms)
            {
                continue;
            }
            let ttl_ms = lives_ms + CLAIM_SKEW_MS;
            match once.claim("oid4vci.status-index", &key, ttl_ms).await {
                Claimed::First => {}
                Claimed::Used => continue,
                Claimed::Unavailable(why) => {
                    tracing::error!(
                        "{}vc_status: the claim store could not be asked for \
                         a status-list index ({}).",
                        tag(codes::STS_VC_0075),
                        why
                    );
                    return Err(VcError::new(
                        "no status-list index could be allocated: the claim \
                         store could not be asked",
                    ));
                }
            }
            self.entries.put(
                &key,
                Row {
                    status: status::VALID,
                    format: format.as_str().to_string(),
                    config_id: config_id.to_string(),
                    expires_at: expires_at_ms,
                    allocated_at: self.now_ms,
                    ..Row::default()
                },
            );
            return allocated(base, format, idx);
        }
        tracing::error!(
            "{}vc_status: no free status-list index was found in {} \
             attempts; the list of {} is nearly full.",
            tag(codes::STS_VC_0075),
            TRIES,
            LIST_SIZE
        );
        Err(VcError::new(
            "no status-list index could be allocated: the list is full",
        ))
    }

    /// `attach()`: what the credential turned out to be, once signed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn attach(&self, idx: u64, artifact_key: &str, expires_at_ms: i64) {
        let known = self.entries.change(&idx.to_string(), &mut |row| {
            row.artifact_key = artifact_key.to_string();
            row.expires_at = later_expiry(row.expires_at, expires_at_ms);
            true
        });
        if !known {
            tracing::debug!("vc_status: index {idx} has no row to name.");
        }
    }

    /// `changeStatus()`: of two changes made from one status at the same
    /// moment, on any nodes, one is made and the other is refused. A
    /// REVOCATION IS NEVER REFUSED FOR ANOTHER CHANGE, nor for a claim store
    /// that cannot be asked: it stands whatever else was made.
    ///
    /// The claim is of the row AS IT WAS, so one that is refused after it
    /// needs no giving back: the row has moved on, and nobody asks for that
    /// claim again.
    #[tracing::instrument(level = "debug", skip(self, once))]
    pub async fn change(
        &self,
        index: &str,
        wanted: u64,
        via: &str,
        once: &dyn OneTimeValues,
    ) -> Result<(), NotChanged> {
        let revoking = wanted == status::INVALID;
        let Some(before) = self.entries.get(index) else {
            return Err(NotChanged::Unchanged);
        };
        if revoking && before.status == status::INVALID {
            return Ok(());
        }
        if !revoking && self.value_of(&before) == status::INVALID {
            return Err(NotChanged::Revoked);
        }
        if before.status == wanted {
            return Err(NotChanged::Unchanged);
        }
        let seen = (before.allocated_at, before.generation.unwrap_or(0));
        let one = format!("{index}|{}|{}", seen.0, seen.1);
        match once.claim(CHANGE_SCOPE, &one, CHANGE_CLAIM_MS).await {
            Claimed::First => {}
            _ if revoking => {}
            Claimed::Used => return Err(NotChanged::Raced),
            Claimed::Unavailable(why) => return Err(NotChanged::Store(why)),
        }
        let (now, via) = (self.now_ms, via.to_string());
        let mut set = move |row: &mut Row| {
            if row.status == status::INVALID || row.status == wanted {
                return false;
            }
            // What another node changed can have arrived while the claim
            // was asked.
            let as_seen = seen
                == (row.allocated_at, row.generation.unwrap_or(0))
                && row.status == before.status;
            if !revoking && !as_seen {
                return false;
            }
            row.status = wanted;
            row.changed_at = now;
            row.via.clone_from(&via);
            row.generation = Some(row.generation.unwrap_or(0) + 1);
            true
        };
        let changed = if revoking {
            // It stands though the operation that asked for it fails: it is
            // only ever the safe answer, and whoever asked may not ask
            // again.
            self.entries
                .change_for_good(index, Box::new(set))
                .await
                .map_err(NotChanged::Store)?
        } else {
            self.entries.change(index, &mut set)
        };
        if !changed {
            let now = self.entries.get(index).map(|row| row.status);
            return match now {
                // Somebody else revoked it at the same moment.
                Some(status::INVALID) if revoking => Ok(()),
                _ if revoking => Err(NotChanged::Unchanged),
                _ => Err(NotChanged::Raced),
            };
        }
        tracing::info!(
            "vc_status: status-list index {index} is now {}.",
            name_of(wanted)
        );
        Ok(())
    }

    /// Every live row by its index, newest allocated first, and how many
    /// have each status: `counts()` and what `newestRows()` pages.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn live(&self) -> (Counts, Vec<(u64, i64)>) {
        let (mut counts, mut rows) = (Counts::default(), Vec::new());
        self.entries.each(&mut |index, row| {
            let Ok(idx) = index.parse::<u64>() else {
                return;
            };
            if row.live_until(self.settings) <= self.now_ms {
                return;
            }
            counts.allocated += 1;
            match self.value_of(row) {
                status::INVALID => counts.invalid += 1,
                status::SUSPENDED => counts.suspended += 1,
                _ => counts.valid += 1,
            }
            rows.push((idx, row.allocated_at));
        });
        // Those of one millisecond by their index, so that a page is the
        // same page each time.
        rows.sort_by_key(|(idx, at)| (std::cmp::Reverse(*at), *idx));
        (counts, rows)
    }

    /// `rowOf()`: one row as the console draws it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn row_view(&self, idx: u64) -> Option<Json> {
        let row = self.entries.get(&idx.to_string())?;
        Some(json!({
            "idx": idx, "format": row.format, "configId": row.config_id,
            "artifactKey": row.artifact_key,
            "status": name_of(self.value_of(&row)),
            "explicit": name_of(row.status),
            "expiresAt": row.expires_at, "allocatedAt": row.allocated_at,
            "changedAt": row.changed_at, "via": row.via,
        }))
    }

    fn value_of(&self, row: &Row) -> u64 {
        let gone = row.live_until(self.settings) <= self.now_ms
            || row.revoked_until() > self.now_ms
            || (!row.artifact_key.is_empty()
                && self.artifacts.revoked(&row.artifact_key));
        if gone {
            status::INVALID
        } else {
            row.status
        }
    }

    /// `statusOf()`: an index nothing is known of is INVALID.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn status_of(&self, idx: u64) -> u64 {
        self.status_at(&idx.to_string())
    }

    /// The same, of an index as somebody wrote it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn status_at(&self, index: &str) -> u64 {
        let row = self.entries.get(index);
        row.map_or(status::INVALID, |row| self.value_of(&row))
    }

    fn values(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        self.entries.each(&mut |key, row| {
            if let Ok(idx) = key.parse() {
                match self.value_of(row) {
                    status::VALID => {}
                    value => out.push((idx, value)),
                }
            }
        });
        out
    }

    /// `tslBytes()`: the realm's Token Status List.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token_list(&self) -> VcResult<Vec<u8>> {
        pack_tsl(&self.values(), TSL_BITS, LIST_SIZE)
    }

    /// `bitstringBytes()`: the realm's Bitstring Status List of a purpose.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn bitstring(&self, purpose: &str) -> VcResult<Vec<u8>> {
        let wanted = if purpose == "suspension" {
            status::SUSPENDED
        } else {
            status::INVALID
        };
        let mut set = self.values();
        set.retain(|(_, value)| *value == wanted);
        set.iter_mut().for_each(|(_, value)| *value = 1);
        pack_bitstring(&set, LIST_SIZE, 1)
    }

    fn own_path(uri: &str, prefix: &str, path: &str) -> bool {
        url::Url::parse(uri)
            .is_ok_and(|url| url.path() == format!("{}{}", prefix, path))
    }

    /// `ownTsl()` and `ownCwt()`: what this realm says of a reference to a
    /// list of its own, and the words for it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn own_token_status(
        &self,
        reference: &Reference,
        prefix: &str,
        path: &str,
    ) -> (bool, String) {
        if !Self::own_path(reference.uri(), prefix, path) {
            return (
                false,
                format!(
                    "its Token Status List \"{}\" is not one this realm \
                     publishes",
                    reference.uri()
                ),
            );
        }
        let value = self.status_of(reference.idx());
        let detail = format!(
            "Token Status List index {} is {}",
            reference.idx(),
            name_of(value)
        );
        (value == status::VALID, detail)
    }

    /// `ownBitstring()`.
    #[tracing::instrument(level = "debug", skip(self, entry))]
    pub fn own_bitstring_status(
        &self,
        entry: &VcResult<BitstringEntry>,
        prefix: &str,
    ) -> (bool, String) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                return (
                    false,
                    format!("a credentialStatus entry is malformed: {}", e),
                )
            }
        };
        let (purpose, index) = (&entry.purpose, entry.index);
        let path = format!("{}/{}", BITSTRING_PATH, purpose);
        if !Self::own_path(&entry.credential, prefix, &path) {
            return (
                false,
                format!(
                    "its {} list \"{}\" is not one this realm publishes",
                    purpose, entry.credential
                ),
            );
        }
        let hit = self.status_of(index)
            == if purpose == "suspension" {
                status::SUSPENDED
            } else {
                status::INVALID
            };
        let said = if hit { "is set" } else { "is clear" };
        (
            !hit,
            format!("Bitstring {} index {} {}", purpose, index, said),
        )
    }
}

/// `STATUS_NAMES`.
#[tracing::instrument(level = "trace")]
pub fn name_of(value: u64) -> String {
    match value {
        status::VALID => "VALID".to_string(),
        status::INVALID => "INVALID".to_string(),
        status::SUSPENDED => "SUSPENDED".to_string(),
        other => other.to_string(),
    }
}

fn allocated(base: &str, format: Format, idx: u64) -> VcResult<Allocated> {
    let jose = matches!(format, Format::SdJwtVc | Format::JwtVcJson);
    let w3c = matches!(format, Format::LdpVc | Format::JwtVcJson);
    let reference = if jose {
        Some(Reference::new(idx, &tsl_uri(base))?)
    } else {
        None
    };
    let credential_status = if w3c {
        let entries: VcResult<Vec<Json>> = PURPOSES
            .into_iter()
            .map(|purpose| {
                let list = bitstring_uri(base, purpose);
                bitstring_entry(&NewEntry {
                    id: &format!("{}#{}", list, idx),
                    purpose,
                    index: idx,
                    credential: &list,
                    size: None,
                    messages: None,
                })
            })
            .collect();
        Some(Json::Array(entries?))
    } else {
        None
    };
    Ok(Allocated {
        idx,
        reference,
        credential_status,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::ports::SystemRandom;

    struct Defaults;

    impl Settings for Defaults {
        fn text(&self, _key: &str) -> String {
            String::new()
        }
        fn flag(&self, _key: &str) -> bool {
            false
        }
        fn number(&self, _key: &str) -> i64 {
            0
        }
        fn list(&self, _key: &str) -> Vec<String> {
            Vec::new()
        }
    }

    #[derive(Default)]
    struct Held(Mutex<HashMap<String, Row>>);

    #[async_trait]
    impl Entries for Held {
        fn get(&self, index: &str) -> Option<Row> {
            self.0.lock().unwrap().get(index).cloned()
        }
        fn put(&self, index: &str, row: Row) {
            self.0.lock().unwrap().insert(index.to_string(), row);
        }
        fn each(&self, read: &mut dyn FnMut(&str, &Row)) {
            for (key, row) in self.0.lock().unwrap().iter() {
                read(key, row);
            }
        }
        fn change(
            &self,
            index: &str,
            edit: &mut (dyn FnMut(&mut Row) -> bool + Send),
        ) -> bool {
            self.0.lock().unwrap().get_mut(index).is_some_and(edit)
        }
        async fn change_for_good(
            &self,
            index: &str,
            edit: RowEdit,
        ) -> Result<bool, String> {
            Ok(self.0.lock().unwrap().get_mut(index).is_some_and(edit))
        }
    }

    struct Artifacts(&'static str);

    impl RevokedArtifacts for Artifacts {
        fn revoked(&self, artifact_key: &str) -> bool {
            self.0 == artifact_key
        }
    }

    /// Answers `Used` to the first claims, and `First` from then on.
    struct Once(Mutex<usize>);

    #[async_trait]
    impl OneTimeValues for Once {
        async fn claim(&self, _: &str, _: &str, _: i64) -> Claimed {
            let mut left = self.0.lock().unwrap();
            if *left == 0 {
                return Claimed::First;
            }
            *left -= 1;
            Claimed::Used
        }
    }

    const NOW: i64 = 1_800_000_000_000;

    fn statuses(entries: &Held) -> Statuses<'_> {
        Statuses {
            settings: &Defaults,
            entries,
            artifacts: &Artifacts("gone"),
            now_ms: NOW,
        }
    }

    fn row(allocated_at: i64, status: u64) -> Row {
        Row {
            status,
            format: "ldp_vc".to_string(),
            allocated_at,
            expires_at: NOW + DAY_MS,
            ..Row::default()
        }
    }

    #[tokio::test]
    async fn an_index_claimed_elsewhere_is_not_given_again() {
        let held = Held::default();
        let give = |used| {
            let held = &held;
            async move {
                statuses(held)
                    .allocate(
                        "https://sts.example/",
                        Format::JwtVcJson,
                        "one",
                        NOW + 1,
                        &SystemRandom,
                        &Once(Mutex::new(used)),
                    )
                    .await
            }
        };
        let given = give(3).await.unwrap();
        let row = held.get(&given.idx.to_string()).unwrap();
        assert_eq!((row.status, row.allocated_at), (0, NOW));
        assert_eq!(
            given.reference.unwrap().uri(),
            "https://sts.example/oid4vci/status-lists/1"
        );
        let entries = given.credential_status.unwrap();
        assert_eq!(entries[1]["statusPurpose"], "suspension");
        assert!(give(TRIES).await.is_err());
        assert_eq!(held.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn what_is_revoked_expired_or_unknown_is_invalid() {
        let held = Held::default();
        held.put("1", row(1, status::VALID));
        held.put("2", row(1, status::SUSPENDED));
        held.put(
            "3",
            Row {
                artifact_key: "gone".to_string(),
                ..row(1, status::VALID)
            },
        );
        held.put(
            "4",
            Row {
                expires_at: NOW,
                ..row(1, status::VALID)
            },
        );
        let all = statuses(&held);
        let said: Vec<u64> = (1..=5).map(|idx| all.status_of(idx)).collect();
        assert_eq!(said, [0, 2, 1, 1, 1]);
        let list = all.token_list().unwrap();
        assert_eq!(list[0], 0b0110_0000);
        assert_eq!(list[1], 0b01);
        assert_eq!(all.bitstring("revocation").unwrap()[0], 0b0001_1000);
        assert_eq!(all.bitstring("suspension").unwrap()[0], 0b0010_0000);
    }

    #[test]
    fn a_merge_never_loses_a_revocation() {
        let revoked = Row {
            changed_at: 5,
            generation: Some(1),
            ..row(1, status::INVALID)
        };
        let lifted = Row {
            changed_at: 9,
            generation: Some(4),
            ..row(1, status::VALID)
        };
        for (a, b) in [(&revoked, &lifted), (&lifted, &revoked)] {
            let merged = Row::merge(a, b);
            assert_eq!(merged.status, status::INVALID);
            assert_eq!(merged.generation, Some(4));
        }
        // The index was given again while the revoked one still lives.
        let again = row(7, status::VALID);
        let merged = Row::merge(&revoked, &again);
        assert_eq!(merged, Row::merge(&again, &revoked));
        assert_eq!((merged.status, merged.allocated_at), (0, 7));
        let held = Held::default();
        held.put("1", merged);
        assert_eq!(statuses(&held).status_of(1), status::INVALID);
    }

    /// Nobody can be asked.
    struct Away;

    #[async_trait]
    impl OneTimeValues for Away {
        async fn claim(&self, _: &str, _: &str, _: i64) -> Claimed {
            Claimed::Unavailable("away".to_string())
        }
    }

    #[tokio::test]
    async fn a_status_changes_as_far_as_a_revocation_allows() {
        let held = Held::default();
        held.put("7", row(NOW, status::VALID));
        let of = statuses(&held);
        let once = Once(Mutex::new(0));
        let set = |to| of.change("7", to, "a test", &once);
        assert_eq!(set(status::SUSPENDED).await, Ok(()));
        assert_eq!(of.status_of(7), status::SUSPENDED);
        assert_eq!(set(status::SUSPENDED).await, Err(NotChanged::Unchanged));
        assert_eq!(set(status::VALID).await, Ok(()));
        assert_eq!(set(status::INVALID).await, Ok(()));
        assert_eq!(set(status::INVALID).await, Ok(()));
        assert_eq!(set(status::VALID).await, Err(NotChanged::Revoked));
        let kept = held.get("7").unwrap();
        assert_eq!((kept.generation, kept.via.as_str()), (Some(3), "a test"));
        let nobody = of.change("8", status::INVALID, "a test", &once).await;
        assert_eq!(nobody, Err(NotChanged::Unchanged));
    }

    #[tokio::test]
    async fn only_a_revocation_is_made_without_its_claim() {
        let held = Held::default();
        held.put("7", row(NOW, status::VALID));
        let of = statuses(&held);
        let taken = Once(Mutex::new(9));
        let raced = of.change("7", status::SUSPENDED, "", &taken).await;
        assert_eq!(raced, Err(NotChanged::Raced));
        let away = of.change("7", status::SUSPENDED, "", &Away).await;
        assert_eq!(away, Err(NotChanged::Store("away".to_string())));
        assert_eq!(of.status_of(7), status::VALID);
        assert_eq!(of.change("7", status::INVALID, "", &Away).await, Ok(()));
        assert_eq!(of.status_of(7), status::INVALID);
    }

    /// Changes the row while its claim is asked for, as another node would.
    struct Between<'a>(&'a Held, u64);

    #[async_trait]
    impl OneTimeValues for Between<'_> {
        async fn claim(&self, _: &str, _: &str, _: i64) -> Claimed {
            let changed = self.0.change("7", &mut |row| {
                row.status = self.1;
                row.generation = Some(1);
                true
            });
            assert!(changed);
            Claimed::First
        }
    }

    #[tokio::test]
    async fn what_changed_while_the_claim_was_asked_is_not_written_over() {
        for (theirs, mine, answer, ends) in [
            (
                status::INVALID,
                status::SUSPENDED,
                Err(NotChanged::Raced),
                status::INVALID,
            ),
            (status::INVALID, status::INVALID, Ok(()), status::INVALID),
            (status::SUSPENDED, status::INVALID, Ok(()), status::INVALID),
        ] {
            let held = Held::default();
            held.put("7", row(NOW, status::VALID));
            let of = statuses(&held);
            let said = of.change("7", mine, "", &Between(&held, theirs)).await;
            assert_eq!((said, of.status_of(7)), (answer, ends));
        }
    }

    #[test]
    fn the_live_ones_are_counted_and_the_newest_come_first() {
        let held = Held::default();
        held.put("1", row(NOW - 2, status::VALID));
        held.put("2", row(NOW - 1, status::SUSPENDED));
        held.put("3", row(NOW, status::INVALID));
        held.put(
            "4",
            Row {
                expires_at: NOW - 1,
                format: "ldp_vc".to_string(),
                ..row(NOW, status::VALID)
            },
        );
        let (counts, rows) = statuses(&held).live();
        let wanted = Counts {
            allocated: 3,
            valid: 1,
            invalid: 1,
            suspended: 1,
        };
        assert_eq!(counts, wanted);
        let order: Vec<u64> = rows.into_iter().map(|(idx, _)| idx).collect();
        assert_eq!(order, [3, 2, 1]);
    }
}
