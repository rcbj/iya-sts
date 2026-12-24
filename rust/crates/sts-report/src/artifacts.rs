// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FINISHED REPORT'S BYTES (`report/stores.ts`, #1033 and #1045), sealed
//! and in pieces, over `sts_store::report_artifacts`; in this process where
//! the store has no such tables.
//!
//! **NOT STORED IN THE CLEAR**: with a database and no key to seal under,
//! the report is refused (`STS-REPORT-0042`). Each piece names its job and
//! its place inside the seal, so one that was moved does not open.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm_store::partition_id;
use sts_core::time::now_ms_f64;
use sts_store::keystore::{DataKeys, OpenAs};
use sts_store::report_artifacts::{ArtifactKey, ArtifactRow, ReportArtifacts};
use sts_store::{Driver, StoreError};

use crate::refusal::Refusal;
use crate::staging::{self, Built};

const LABEL: &str = "report-artifact";
/// A sealed value's first characters.
const SEALED: &str = "$aesgcm$";
/// What a row that counts pieces begins with.
const PIECES: &str = "$pieces$1:";

/// The process's data keys, asked for when they are needed: they are read
/// when the store opens, which is after this is made.
pub type Keys = Arc<dyn Fn() -> Arc<DataKeys> + Send + Sync>;

type Held = HashMap<(String, String), Artifact>;

/// The artifacts of every realm.
pub struct Artifacts {
    driver: Option<Arc<dyn Driver>>,
    keys: Keys,
    here: Mutex<Held>,
}

/// A stored report, to be read a piece at a time.
#[derive(Clone, Debug)]
pub struct Artifact {
    pub sha256: String,
    pub media_type: String,
    pub created_at: i64,
    pub size: u64,
    /// How many pieces it has.
    pub count: i32,
    /// A report that is in no pieces of the store's.
    whole: Option<Arc<Vec<u8>>>,
    realm: String,
    job: String,
}

fn unavailable(code: sts_core::errors::ErrorCode) -> Refusal {
    Refusal::new(code, "unavailable", "The report could not be stored.")
}

fn not_sealed() -> Refusal {
    tracing::error!(
        "{}report: a finished report could not be sealed (no \
         key-encryption key); it is not written in the clear.",
        tag(codes::STS_REPORT_0042)
    );
    unavailable(codes::STS_REPORT_0042)
}

fn not_taken(why: &dyn std::fmt::Display) -> Refusal {
    tracing::error!(
        "{}report: the store would not take a finished report: {why}",
        tag(codes::STS_REPORT_0053)
    );
    unavailable(codes::STS_REPORT_0053)
}

fn gone(why: &str) -> Refusal {
    tracing::error!(
        "{}report: a stored report has a piece that is missing or would \
         not open; it is answered as gone: {why}",
        tag(codes::STS_REPORT_0051)
    );
    Refusal::new(
        codes::STS_REPORT_0051,
        "gone",
        "A stored piece of the report is missing or would not open.",
    )
}

impl Artifacts {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(driver: Option<Arc<dyn Driver>>, keys: Keys) -> Artifacts {
        let kept = driver.filter(|d| d.report_artifacts().is_some());
        if kept.is_none() {
            tracing::info!(
                "report: the store has no report artifact table; artifacts \
                 are held in this process."
            );
        }
        Artifacts {
            driver: kept,
            keys,
            here: Mutex::default(),
        }
    }

    fn rows(&self) -> Option<&dyn ReportArtifacts> {
        self.driver.as_ref().and_then(|d| d.report_artifacts())
    }

    fn here(&self) -> std::sync::MutexGuard<'_, Held> {
        self.here.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `putArtifactFile()`: stores a finished build whole or not at all.
    /// The file is read on the caller's thread, so this is for one that may
    /// wait.
    ///
    /// # Errors
    /// It could not be sealed or read back, or the store would not take it.
    #[tracing::instrument(level = "debug", skip(self, built))]
    pub async fn put(
        &self,
        realm: &str,
        job: &str,
        built: &Built,
        media_type: &str,
    ) -> Result<(), Refusal> {
        let unread = |e: std::io::Error| {
            staging::failed("a build file could not be read back", &e)
        };
        let mut file = built.read().map_err(unread)?;
        let Some(rows) = self.rows() else {
            let mut whole = Vec::new();
            while let Some(piece) = file.piece().map_err(unread)? {
                whole.extend_from_slice(&piece);
            }
            let one = Artifact {
                sha256: built.sha256.clone(),
                media_type: media_type.to_string(),
                created_at: now_ms_f64() as i64,
                size: built.bytes,
                count: 1,
                whole: Some(Arc::new(whole)),
                realm: realm.to_string(),
                job: job.to_string(),
            };
            self.here().insert((realm.into(), job.into()), one);
            return Ok(());
        };
        let keys = (self.keys)();
        let at = partition(realm);
        if !keys.sealed() || !keys.ensure_dek(LABEL, at) {
            return Err(not_sealed());
        }
        // The key's own row is stored before anything sealed under it.
        keys.settle().await.map_err(|e| not_taken(&e))?;
        // What stopped the pieces, for the refusal: the store only hears
        // that they stopped.
        let mut stopped = None;
        let mut seq = 0_i32;
        let next = || {
            let piece = match file.piece() {
                Ok(Some(piece)) => piece,
                Ok(None) => return Ok(None),
                Err(e) => {
                    stopped = Some(unread(e));
                    return Err(StoreError::new("the build was not read"));
                }
            };
            let text = json!({ "j": job, "s": seq,
                               "b": STANDARD.encode(piece) });
            seq += 1;
            let sealed = keys.seal(&text.to_string(), LABEL, at);
            if sealed.is_none() {
                stopped = Some(not_sealed());
            }
            sealed
                .map(|text| Some(text.into_bytes()))
                .ok_or_else(|| StoreError::new("a piece was not sealed"))
        };
        let row = ArtifactRow {
            bytes: PIECES.as_bytes().to_vec(),
            sha256: built.sha256.clone(),
            media_type: media_type.to_string(),
            created_at: now_ms_f64() as i64,
        };
        let key = ArtifactKey { realm, job };
        let put = rows.put_pieces(key, row, built.bytes, Box::new(next)).await;
        match put {
            Ok(_) => Ok(()),
            Err(e) => Err(stopped.unwrap_or_else(|| not_taken(&e))),
        }
    }

    /// `openArtifact()`: a stored report, its pieces unread. `None` where
    /// there is none, or it cannot be read under the keys held here.
    ///
    /// # Errors
    /// The store could not be asked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn open(
        &self,
        realm: &str,
        job: &str,
    ) -> Result<Option<Artifact>, String> {
        let Some(rows) = self.rows() else {
            let key = (realm.to_string(), job.to_string());
            return Ok(self.here().get(&key).cloned());
        };
        let found = rows.row(ArtifactKey { realm, job }).await;
        let Some(row) = found.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let mut one = Artifact {
            sha256: row.sha256,
            media_type: row.media_type,
            created_at: row.created_at,
            size: 0,
            count: 1,
            whole: None,
            realm: realm.to_string(),
            job: job.to_string(),
        };
        if let Some(marker) = row.bytes.strip_prefix(PIECES.as_bytes()) {
            let text = String::from_utf8_lossy(marker);
            let read = text.split_once(':').and_then(|(count, size)| {
                Some((count.parse::<i32>().ok()?, size.parse().ok()?))
            });
            let Some((count, size)) = read.filter(|(n, _)| *n >= 0) else {
                tracing::error!(
                    "{}report: a stored report's piece marker cannot be \
                     read here; it is answered as gone.",
                    tag(codes::STS_REPORT_0051)
                );
                return Ok(None);
            };
            (one.count, one.size) = (count, size);
            return Ok(Some(one));
        }
        // A row from before the pieces: the whole report, sealed or not.
        let whole = if row.bytes.starts_with(SEALED.as_bytes()) {
            let text = String::from_utf8_lossy(&row.bytes).into_owned();
            let opened = self.unsealed(&text, realm);
            let Some(whole) =
                opened.and_then(|text| STANDARD.decode(text).ok())
            else {
                tracing::error!(
                    "{}report: a stored report would not open under the \
                     keys this process holds; it is answered as gone.",
                    tag(codes::STS_REPORT_0043)
                );
                return Ok(None);
            };
            whole
        } else {
            row.bytes
        };
        one.size = whole.len() as u64;
        one.whole = Some(Arc::new(whole));
        Ok(Some(one))
    }

    fn unsealed(&self, text: &str, realm: &str) -> Option<String> {
        let ask = OpenAs {
            realm: Some(partition(realm)),
            ..OpenAs::default()
        };
        (self.keys)().open_as(text, LABEL, ask)
    }

    /// One piece of a stored report, `seq` from 0 and below its `count`.
    ///
    /// # Errors
    /// It is missing or does not open, or the store could not be asked.
    // Hot path (every piece of a download): no span.
    pub async fn piece(
        &self,
        one: &Artifact,
        seq: i32,
    ) -> Result<Vec<u8>, Refusal> {
        if let Some(whole) = &one.whole {
            return Ok(whole.to_vec());
        }
        let key = ArtifactKey {
            realm: &one.realm,
            job: &one.job,
        };
        let Some(rows) = self.rows() else {
            return Err(gone("there is no store"));
        };
        let stored = rows.piece(key, seq).await;
        let stored = stored.map_err(|e| gone(&e.to_string()))?;
        let stored = stored.ok_or_else(|| gone("it is not there"))?;
        let text =
            String::from_utf8(stored).map_err(|_| gone("it is not sealed"))?;
        let opened = self.unsealed(&text, &one.realm);
        let piece: Json = opened
            .and_then(|text| serde_json::from_str(&text).ok())
            .ok_or_else(|| gone("it did not open"))?;
        if piece["j"] != json!(one.job) || piece["s"] != json!(seq) {
            return Err(gone("it is another piece"));
        }
        piece["b"]
            .as_str()
            .and_then(|b| STANDARD.decode(b).ok())
            .ok_or_else(|| gone("it holds no bytes"))
    }

    /// `deleteArtifact()`.
    ///
    /// # Errors
    /// The store could not be asked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn remove(&self, realm: &str, job: &str) -> Result<(), String> {
        self.here().remove(&(realm.into(), job.into()));
        match self.rows() {
            Some(rows) => rows
                .remove(ArtifactKey { realm, job })
                .await
                .map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }
}

/// The realm as the keystore names it: '' for the default.
// A hot path, a comparison: no span.
fn partition(realm: &str) -> &str {
    match partition_id(realm) {
        sts_core::realm::DEFAULT_ID => "",
        other => other,
    }
}
