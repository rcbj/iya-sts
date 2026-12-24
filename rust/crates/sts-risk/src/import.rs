// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A VERSION OF A DATASET, LOADED AND PUT IN USE (`importVersion()` of
//! `risk/risk_datasets.ts`).
//!
//! The rows go in beside the version in use, which answers until the last
//! of them is there. A load that ends badly is a version `refused`, with
//! why, and nobody reads its rows.
//!
//! **THE FILE IS READ ON A BLOCKING THREAD**, which hands over a batch of
//! rows at a time and waits while two are unwritten: a file of gigabytes
//! takes the memory of three batches.
//!
//! **A NAME IS TAKEN ONCE.** `begin_version()` gives a version's name to
//! one importer of all the nodes; the others are told it is recorded.

use std::io::{BufReader, Cursor, Read};
use std::path::{Path, PathBuf};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::content_hash::{sha256_hex, sha256_of_file};
use sts_store::risk::{
    Acceptance, Finished, Rows, VersionName, VersionRow, OLDER,
};
use tokio::sync::{mpsc, oneshot};

use crate::catalogue::{dataset, format, Dataset, Kind, DATASETS};
use crate::datasets::{Act, Datasets};
use crate::expand::{self, Limits};
use crate::formats::{next_line, Line, Reader, Row};
use crate::properties::{BATCH_ROWS, DELETE_BATCH, MINUTE_MS, VERSION_MAX};
use crate::refusal::Refusal;
use crate::terms::{provider, Accepting, Provider, PROVIDERS};

/// What is loaded.
#[derive(Clone, Debug)]
pub enum Content {
    Text(String),
    /// A file, and its SHA-256 where whoever wrote it counted it.
    File {
        path: PathBuf,
        sha256: Option<String>,
    },
}

/// A load asked for.
#[derive(Debug)]
pub struct Import {
    pub dataset: String,
    pub format: String,
    pub realm: String,
    pub content: Content,
    /// Empty: the beginning of the content's SHA-256.
    pub version: String,
    /// The SHA-256 the content must have; empty: none was named.
    pub sha256: String,
    pub published_at: i64,
    /// Empty: the dataset's or the format's.
    pub provider: String,
    pub licence: String,
    pub attribution: Option<String>,
    pub source: String,
    pub source_uri: String,
    pub actor: String,
    pub activate: bool,
    pub accept_terms: bool,
    pub override_signature: bool,
    /// Loads a version again whose rows were deleted.
    pub reload_deleted: bool,
    /// Told once the version's name is taken, before its rows are read.
    pub begun: Option<oneshot::Sender<Begun>>,
}

impl Import {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(dataset: &str, format: &str, content: Content) -> Import {
        Import {
            dataset: dataset.to_string(),
            format: format.to_string(),
            realm: String::new(),
            content,
            version: String::new(),
            sha256: String::new(),
            published_at: 0,
            provider: String::new(),
            licence: String::new(),
            attribution: None,
            source: "upload".to_string(),
            source_uri: String::new(),
            actor: String::new(),
            activate: true,
            accept_terms: false,
            override_signature: false,
            reload_deleted: false,
            begun: None,
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn act(&self) -> Act {
        Act {
            actor: self.actor.clone(),
            source: self.source.clone(),
            realm: self.realm.clone(),
            dataset: self.dataset.clone(),
            format: self.format.clone(),
        }
    }
}

/// A load whose version's name is taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Begun {
    pub dataset: String,
    pub realm: String,
    pub version: String,
    pub sha256: String,
}

/// A load that ended well.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub dataset: String,
    pub realm: String,
    pub version: String,
    pub sha256: String,
    pub rows: i64,
    pub skipped: i64,
    pub activated: bool,
    /// The version was recorded before; nothing was loaded.
    pub duplicate: bool,
    /// A metadata BLOB's number.
    pub serial: Option<i64>,
    /// Why its signature had to be overridden; empty: it had not.
    pub overridden: String,
    pub message: String,
}

impl Imported {
    /// What whoever asked for it is answered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        let mut out = json!({
            "ok": true, "dataset": self.dataset, "version": self.version,
            "message": self.message,
        });
        if self.duplicate {
            out["duplicate"] = json!(true);
            return out;
        }
        let state = if self.activated { "active" } else { "ready" };
        out["realm"] = json!(self.realm);
        out["state"] = json!(state);
        out["rows"] = json!(self.rows);
        out["skipped"] = json!(self.skipped);
        out["activated"] = json!(self.activated);
        out["sha256"] = json!(self.sha256);
        if let Some(serial) = self.serial {
            out["serial"] = json!(serial);
        }
        if !self.overridden.is_empty() {
            out["overridden"] = json!(self.overridden);
        }
        out
    }
}

/// Why a version's name could not be one (`versionProblem()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn version_problem(version: &str) -> Option<String> {
    // Counted as Node counts it, in UTF-16.
    let long = version.encode_utf16().count();
    if version.is_empty() {
        return Some("Name the version.".to_string());
    }
    if long > VERSION_MAX {
        return Some(format!(
            "A version is at most {VERSION_MAX} characters; this one is \
             {long}, so no version by that name is recorded."
        ));
    }
    version.chars().any(char::is_control).then(|| {
        "A version holds no control character and no half of a surrogate \
         pair, so no version by that name is recorded."
            .to_string()
    })
}

/// What an import may go ahead under.
struct Admitted {
    of: &'static Dataset,
    provider: &'static Provider,
    acceptance: Option<Acceptance>,
}

/// What the reading thread hands over.
struct Batch {
    rows: Rows,
}

/// How a file ended: the lines that were no rows.
type Ended = Result<i64, Refusal>;

impl Datasets {
    /// Why an import names nothing this service can load (`refusalOf()`).
    fn wrongly_asked(&self, o: &Import) -> Option<String> {
        let Some(of) = dataset(&o.dataset) else {
            let all: Vec<&str> = DATASETS.iter().map(|d| d.id).collect();
            return Some(format!(
                "There is no dataset \"{}\". The {} are: {}.",
                o.dataset,
                all.len(),
                all.join(", ")
            ));
        };
        if !of.formats.contains(&o.format.as_str()) {
            return Some(format!(
                "The dataset \"{}\" is not read from \"{}\". It takes: {}.",
                o.dataset,
                o.format,
                of.formats.join(", ")
            ));
        }
        if of.per_realm && o.realm.is_empty() {
            return Some(format!(
                "\"{}\" is a list per realm; name the realm.",
                o.dataset
            ));
        }
        if of.per_realm
            && o.realm != "default"
            && !self.ports.realm_exists(&o.realm)
        {
            return Some(format!(
                "There is no realm \"{}\" to hold this list.",
                o.realm
            ));
        }
        if !of.per_realm && !o.realm.is_empty() {
            return Some(format!(
                "\"{}\" is the whole service's, not a realm's.",
                o.dataset
            ));
        }
        None
    }

    fn text_problem(o: &Import) -> Option<String> {
        if !o.version.is_empty() {
            if let Some(why) = version_problem(&o.version) {
                return Some(why);
            }
        }
        let fields = [
            ("licence", o.licence.as_str()),
            ("attribution", o.attribution.as_deref().unwrap_or("")),
            ("sourceUri", &o.source_uri),
            ("sha256", &o.sha256),
            ("provider", &o.provider),
        ];
        let bad = fields.iter().find(|(_, text)| text.contains('\0'))?;
        Some(format!(
            "The {} holds a NUL or half of a surrogate pair, which no record \
             can store.",
            bad.0
        ))
    }

    /// Whether the import may be tried, and under whose terms
    /// (`admission()`). With `record`, an acceptance that comes with it is
    /// kept.
    async fn admit(
        &self,
        o: &Import,
        record: bool,
    ) -> Result<Admitted, Refusal> {
        let refuse = |code, why: String| Err(Refusal::new(code, why));
        if let Some(why) = Datasets::text_problem(o) {
            return refuse(codes::STS_RISK_0057, why);
        }
        if let Some(why) = self.wrongly_asked(o) {
            return refuse(codes::STS_RISK_0001, why);
        }
        let (Some(of), Some(form)) = (dataset(&o.dataset), format(&o.format))
        else {
            return refuse(codes::STS_RISK_0001, o.dataset.clone());
        };
        if o.override_signature && of.kind != Kind::Fido {
            return refuse(
                codes::STS_RISK_0001,
                format!(
                    "The signature override is for the FIDO MDS3 BLOB \
                     (fido.mds3) only; {} carries no signature to override.",
                    o.dataset
                ),
            );
        }
        let id = [o.provider.as_str(), of.provider, form.provider]
            .into_iter()
            .find(|p| !p.is_empty())
            .unwrap_or("");
        let by = match provider(id) {
            Some(by) if by.supported => by,
            Some(by) => {
                let why =
                    format!("{} is not supported yet: {}", by.title, by.terms);
                return refuse(codes::STS_RISK_0001, why);
            }
            None => {
                let all: Vec<&str> = PROVIDERS
                    .iter()
                    .filter(|p| p.supported)
                    .map(|p| p.id)
                    .collect();
                let why = format!(
                    "There is no provider \"{id}\". The supported ones are: \
                     {}.",
                    all.join(", ")
                );
                return refuse(codes::STS_RISK_0001, why);
            }
        };
        let mut out = Admitted {
            of,
            provider: by,
            acceptance: None,
        };
        if !by.needs_acceptance() {
            return Ok(out);
        }
        out.acceptance = self.terms.current(by).await?;
        if out.acceptance.is_none() && o.accept_terms {
            if !record {
                return Ok(out);
            }
            let ask = Accepting {
                provider: id.to_string(),
                by: o.actor.clone(),
                via: o.source.clone(),
                page_digest: String::new(),
            };
            out.acceptance = Some(self.terms.accept(&ask).await?.0);
        }
        if out.acceptance.is_some() {
            return Ok(out);
        }
        let since = if self.terms.accepted_once(by).await? {
            " since they changed"
        } else {
            ""
        };
        refuse(
            codes::STS_RISK_0014,
            format!(
                "The terms of {} have not been accepted{since}. {} Accept \
                 them on Monitoring → Risk, through POST \
                 /admin-api/risk/accept-terms, or with the install-time \
                 loader's --accept-terms {id}.",
                by.title, by.terms
            ),
        )
    }

    /// Why the import would be refused before its content is read, if it
    /// would (`precheck()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn precheck(&self, o: &Import) -> Result<(), Refusal> {
        match self.admit(o, false).await {
            Ok(_) => Ok(()),
            Err(why) => Err(self.refused(o, "", why)),
        }
    }

    /// A refusal, in the audit log (`refused()`).
    fn refused(&self, o: &Import, version: &str, why: Refusal) -> Refusal {
        let what = if o.dataset.is_empty() {
            "?"
        } else {
            &o.dataset
        };
        self.audit(
            "risk.dataset.import",
            &o.act(),
            version,
            Some(why.code),
            format!("importing {what} was refused: {}", why.why),
        );
        why.of(&o.dataset, version)
    }

    /// Loads a version (`importVersion()`). It runs to its end or its
    /// refusal: a caller that may go away runs it on a task of its own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn import(&self, mut o: Import) -> Result<Imported, Refusal> {
        let admitted = match self.admit(&o, true).await {
            Ok(admitted) => admitted,
            Err(why) => return Err(self.refused(&o, "", why)),
        };
        let record = match self.record_of(&o, &admitted).await {
            Ok(record) => record,
            Err(why) => return Err(self.refused(&o, "", why)),
        };
        let done = match admitted.of.kind {
            Kind::Fido => self.import_mds(&mut o, record).await,
            Kind::AndroidStatus => self.import_android(&mut o, record).await,
            _ => self.import_lines(&mut o, admitted.of, record).await,
        };
        match done {
            Ok(done) => Ok(done),
            Err((version, why)) => Err(self.refused(&o, &version, why)),
        }
    }

    /// The version's record as it begins.
    async fn record_of(
        &self,
        o: &Import,
        under: &Admitted,
    ) -> Result<VersionRow, Refusal> {
        let (sha256, byte_count) = match &o.content {
            Content::Text(text) => {
                (sha256_hex(text.as_bytes()), text.len() as i64)
            }
            Content::File { path, sha256 } => {
                let path = path.clone();
                let known = sha256.clone();
                self.off_thread(move || {
                    let size = std::fs::metadata(&path)
                        .map_err(|e| unread(&e.to_string()))?
                        .len();
                    let sha256 = match known {
                        Some(known) => known,
                        None => {
                            sha256_of_file(&path, 0).map_err(|e| unread(&e))?
                        }
                    };
                    Ok((sha256, i64::try_from(size).unwrap_or(i64::MAX)))
                })
                .await?
            }
        };
        let or = |text: &str, other: &str| {
            if text.is_empty() {
                other.to_string()
            } else {
                text.to_string()
            }
        };
        let by = under.provider;
        let now = self.ports.now_ms();
        let accepted = under.acceptance.as_ref();
        Ok(VersionRow {
            realm: o.realm.clone(),
            dataset: o.dataset.clone(),
            version: or(&o.version, &sha256[..sha256.len().min(16)]),
            format: o.format.clone(),
            provider: by.id.to_string(),
            licence: or(&o.licence, by.licence),
            attribution: match &o.attribution {
                Some(own) if by.id == "operator" => own.clone(),
                _ => by.attribution.to_string(),
            },
            source: or(&o.source, "upload"),
            source_uri: o.source_uri.clone(),
            byte_count,
            parameters: json!({
                "attributionUrl": by.url,
                "termsAcceptance": accepted.map_or("", |a| &a.id),
                "termsDigest": accepted.map_or("", |a| &a.terms_digest)
            }),
            verification: if o.sha256.is_empty() {
                "none"
            } else {
                "checksum"
            }
            .to_string(),
            published_at: if o.published_at == 0 {
                now
            } else {
                o.published_at
            },
            fetched_at: now,
            sha256,
            ..VersionRow::default()
        })
    }

    /// Work that waits for a disk, off the request's threads.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn off_thread<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        match self.threads.run(work).await {
            Ok(done) => done,
            Err(e) => Err(unread(&e.to_string())),
        }
    }

    /// Takes the version's name. `None`: it is recorded already.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn begin(
        &self,
        o: &mut Import,
        row: &VersionRow,
    ) -> Result<Option<VersionName>, Refusal> {
        let tables = self.store.datasets();
        let began = tables.begin_version(row, o.reload_deleted).await;
        if !began.map_err(Refusal::store)? {
            return Ok(None);
        }
        if let Some(begun) = o.begun.take() {
            let told = begun.send(Begun {
                dataset: row.dataset.clone(),
                realm: row.realm.clone(),
                version: row.version.clone(),
                sha256: row.sha256.clone(),
            });
            if told.is_err() {
                tracing::debug!("nobody waits for the load to begin");
            }
        }
        Ok(Some(VersionName {
            realm: row.realm.clone(),
            dataset: row.dataset.clone(),
            version: row.version.clone(),
        }))
    }

    /// Whether the content is the one that was named.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn checksum(
        o: &Import,
        row: &VersionRow,
    ) -> Result<(), Refusal> {
        if o.sha256.is_empty() || o.sha256.to_lowercase() == row.sha256 {
            return Ok(());
        }
        Err(Refusal::new(
            codes::STS_RISK_0002,
            format!(
                "The file's SHA-256 is {}, not the {} that was named. Nothing \
                 was loaded.",
                row.sha256, o.sha256
            ),
        ))
    }

    async fn import_lines(
        &self,
        o: &mut Import,
        of: &'static Dataset,
        row: VersionRow,
    ) -> Result<Imported, (String, Refusal)> {
        let version = row.version.clone();
        let failed = |why: Refusal| (version.clone(), why);
        let name = match self.begin(o, &row).await.map_err(failed)? {
            Some(name) => name,
            None => {
                return Ok(recorded(
                    &row,
                    format!(
                        "Version {} of {} is already recorded; nothing was \
                         loaded again.",
                        row.version, row.dataset
                    ),
                ))
            }
        };
        if let Err(why) = Datasets::checksum(o, &row) {
            return Err(failed(self.end_badly(&name, of, 0, why, 0).await));
        }
        let (rows, skipped) = match self.load(o, of, &name).await {
            Ok(counted) => counted,
            Err(why) => {
                tracing::error!(
                    "{}risk: importing {} {} failed: {}",
                    sts_core::log::tag(why.code),
                    name.dataset,
                    name.version,
                    why.why
                );
                let rest = if why.code == codes::STS_RISK_0005 {
                    format!("the store failed: {}", why.why)
                } else {
                    why.why.clone()
                };
                let kept = Refusal {
                    why: rest,
                    ..why.clone()
                };
                self.end_badly(&name, of, 0, kept, 0).await;
                let told = if why.code == codes::STS_RISK_0005 {
                    "The store failed part-way through; nothing of this \
                     version is kept. "
                } else {
                    "The file was refused part-way through; nothing of this \
                     version is kept: "
                };
                return Err(failed(Refusal {
                    why: format!("{told}{}", why.why),
                    ..why
                }));
            }
        };
        if let Err(why) = self.believable(&name, &row, rows, skipped).await {
            let why = self.end_badly(&name, of, rows, why, skipped).await;
            return Err(failed(why));
        }
        let end = Finished {
            state: "ready",
            row_count: rows,
            loaded_at: self.ports.now_ms(),
            refusal: String::new(),
            error_code: String::new(),
            parameters: json!({ "skippedLines": skipped }),
        };
        self.end_well(&name, &end).await.map_err(failed)?;
        let activated = match o.activate {
            true => {
                let tables = self.store.datasets();
                let now = self.ports.now_ms();
                let kind = of.kind.rows_name();
                let done = tables.activate(&name, kind, now, false).await;
                self.forget();
                done.map_err(|e| failed(Refusal::store(e)))?.activated
            }
            false => false,
        };
        if let Err(why) = self.trim_versions(&name.realm, of).await {
            // The version is in use; the retention job trims.
            tracing::debug!("the versions were not trimmed: {}", why.why);
        }
        let used = if activated { " and activated" } else { "" };
        self.audit(
            "risk.dataset.import",
            &o.act(),
            &name.version,
            None,
            format!(
                "{rows} row(s) of {} {} loaded{used}",
                name.dataset, name.version
            ),
        );
        let within = if name.realm.is_empty() {
            String::new()
        } else {
            format!(" (realm {})", name.realm)
        };
        tracing::info!(
            "risk: {}{within} version {}: {rows} row(s) loaded, {skipped} \
             line(s) skipped{}",
            name.dataset,
            name.version,
            if activated {
                "; it is now active."
            } else {
                "."
            }
        );
        let mut message = format!(
            "{rows} row(s) of {} loaded as version {}{}",
            name.dataset,
            name.version,
            if activated { ", now active." } else { "." }
        );
        if skipped > 0 {
            message.push_str(&format!(
                " {skipped} line(s) were not rows and were skipped."
            ));
        }
        Ok(Imported {
            dataset: name.dataset,
            realm: name.realm,
            version: name.version,
            sha256: row.sha256,
            rows,
            skipped,
            activated,
            message,
            ..Imported::default()
        })
    }

    /// Whether what was loaded can be the dataset it is said to be.
    async fn believable(
        &self,
        name: &VersionName,
        row: &VersionRow,
        rows: i64,
        skipped: i64,
    ) -> Result<(), Refusal> {
        if rows == 0 {
            return Err(Refusal::new(
                codes::STS_RISK_0004,
                format!(
                    "No line of the file was a row of {} ({skipped} line(s) \
                     were not).",
                    row.format
                ),
            ));
        }
        let tolerated = self.number("risk.maxSkippedLinesPercent");
        let all = rows.saturating_add(skipped);
        if skipped.saturating_mul(100) > tolerated.saturating_mul(all) {
            return Err(Refusal::new(
                codes::STS_RISK_0056,
                format!(
                    "{skipped} of {all} lines are not rows of {}, more than \
                     risk.maxSkippedLinesPercent allows.",
                    row.format
                ),
            ));
        }
        let limit = self.number("risk.datasetShrinkLimitPercent");
        let tables = self.store.datasets();
        let held = tables.list_versions(&name.realm, &name.dataset).await;
        let mut held = held.map_err(Refusal::store)?.into_iter();
        let Some(active) = held.find(|v| v.state == "active") else {
            return Ok(());
        };
        let most = active.row_count.saturating_mul(100 - limit);
        let floor = most.saturating_add(99) / 100;
        if limit >= 100 || rows >= floor {
            return Ok(());
        }
        Err(Refusal::new(
            codes::STS_RISK_0003,
            format!(
                "This version has {rows} row(s) and the active one ({}) has \
                 {}; more than {limit}% fewer is refused \
                 (risk.datasetShrinkLimitPercent), because that is what a \
                 truncated download looks like. The active version stays.",
                active.version, active.row_count
            ),
        ))
    }

    /// The end of a load that did not fail. One that another node gave up
    /// on ends as a refusal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn end_well(
        &self,
        name: &VersionName,
        end: &Finished,
    ) -> Result<(), Refusal> {
        let ended = self.store.datasets().finish_version(name, end).await;
        if ended.map_err(Refusal::store)? {
            Ok(())
        } else {
            Err(given_up())
        }
    }

    /// Records a load as refused and drops what it wrote. The answer is the
    /// refusal: that the store cannot record it is only logged.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn end_badly(
        &self,
        name: &VersionName,
        of: &Dataset,
        rows: i64,
        why: Refusal,
        skipped: i64,
    ) -> Refusal {
        let end = Finished {
            state: "refused",
            row_count: rows,
            loaded_at: self.ports.now_ms(),
            refusal: why.why.clone(),
            error_code: why.code.to_string(),
            parameters: json!({ "skippedLines": skipped }),
        };
        let ended = self.store.datasets().finish_version(name, &end).await;
        if let Err(e) = ended {
            // The stalled-imports job refuses it when it has not moved.
            tracing::warn!(
                "{}risk: the refusal of {} {} could not be recorded: {e}",
                sts_core::log::tag(codes::STS_RISK_0005),
                name.dataset,
                name.version
            );
        }
        self.drop_rows(of, name).await;
        why
    }

    /// Reads the file and writes its rows. Answers how many there are, and
    /// how many lines were none.
    async fn load(
        &self,
        o: &mut Import,
        of: &'static Dataset,
        name: &VersionName,
    ) -> Result<(i64, i64), Refusal> {
        let (give, mut take) = mpsc::channel::<Batch>(2);
        let reader = Reader::new(&o.format, of);
        let limits = Limits::from_settings(&self.settings);
        // The text is not needed after it is read.
        let content =
            std::mem::replace(&mut o.content, Content::Text(String::new()));
        let reading = self
            .threads
            .run(move || read_rows(&content, limits, reader, of.kind, &give));
        let mut rows = 0;
        while let Some(batch) = take.recv().await {
            let tables = self.store.datasets();
            let put = tables.insert_rows(name, &batch.rows).await;
            let put = put.map_err(Refusal::store)?;
            rows += i64::try_from(put).unwrap_or(i64::MAX);
            self.still_loading(name, rows).await?;
        }
        let skipped = match reading.await {
            Ok(ended) => ended?,
            Err(e) => return Err(unread(&e.to_string())),
        };
        self.still_loading(name, rows).await?;
        Ok((rows, skipped))
    }

    /// Says the load is alive, and hears whether it was given up
    /// (`progress()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn still_loading(
        &self,
        name: &VersionName,
        rows: i64,
    ) -> Result<(), Refusal> {
        let now = self.ports.now_ms();
        let still = self.store.datasets().touch_version(name, now, rows).await;
        if still.map_err(Refusal::store)? {
            Ok(())
        } else {
            Err(given_up())
        }
    }

    /// Drops a version's rows, a part at a time (`dropRows()`). Only one
    /// nobody can use any more has any dropped; what is left when the store
    /// fails is the retention job's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn drop_rows(
        &self,
        of: &Dataset,
        name: &VersionName,
    ) -> i64 {
        let mut total = 0;
        loop {
            let tables = self.store.datasets();
            match tables.delete_rows(of.kind.rows(), name, DELETE_BATCH).await {
                Ok(0) => return total,
                Ok(gone) => total += i64::try_from(gone).unwrap_or(i64::MAX),
                Err(e) => {
                    tracing::debug!(
                        "the rows of {} {} were not all dropped: {e}",
                        name.dataset,
                        name.version
                    );
                    return total;
                }
            }
        }
    }

    /// Refuses the loads whose process stopped part-way
    /// (`abandonStalled()`). Answers how many, and the rows dropped.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn abandon_stalled(&self) -> Result<(i64, i64), Refusal> {
        let now = self.ports.now_ms();
        let before = now - self.number("risk.importStallMinutes") * MINUTE_MS;
        let since = chrono_iso(before);
        let why = format!(
            "no progress since {since} (risk.importStallMinutes): the process \
             loading it stopped"
        );
        let code = codes::STS_RISK_0035;
        let tables = self.store.datasets();
        let gone = tables
            .abandon_stalled(before, now, &why, code.as_str())
            .await
            .map_err(Refusal::store)?;
        let mut rows = 0;
        for name in &gone {
            if let Some(of) = dataset(&name.dataset) {
                rows += self.drop_rows(of, name).await;
            }
            let within = if name.realm.is_empty() {
                String::new()
            } else {
                format!(" (realm {})", name.realm)
            };
            tracing::warn!(
                "{}risk: {}{within} version {} was left loading and is \
                 refused: {why}.",
                sts_core::log::tag(code),
                name.dataset,
                name.version
            );
            let act = Act {
                actor: "the risk.stalled-imports job".into(),
                source: "scheduler".into(),
                realm: name.realm.clone(),
                dataset: name.dataset.clone(),
                format: String::new(),
            };
            let said = format!(
                "{} version {} refused: {why}",
                name.dataset, name.version
            );
            let version = &name.version;
            self.audit("risk.dataset.import", &act, version, Some(code), said);
        }
        Ok((gone.len() as i64, rows))
    }

    /// Imports what an operator put in `risk.datasetsDirectory`
    /// (`importDirectory()`): a manifest for each file, beside it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn import_directory(&self) -> Result<Json, Refusal> {
        let dir = self.text("risk.datasetsDirectory");
        let place = PathBuf::from(&dir);
        let read = self.off_thread(move || {
            manifests(&place).map_err(|e| unread(&e.to_string()))
        });
        let found = match read.await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(
                    "{}risk: the dataset directory {dir} could not be read: \
                     {}",
                    sts_core::log::tag(codes::STS_RISK_0008),
                    e.why
                );
                return Err(Refusal {
                    code: codes::STS_RISK_0008,
                    ..e
                });
            }
        };
        let [mut imported, mut duplicates, mut refused, mut skipped] = [0; 4];
        for (name, manifest) in found {
            let Some(ask) = manifest else {
                tracing::warn!(
                    "{}risk: the manifest {name} in {dir} is not JSON naming \
                     a dataset, a format and a file beside it; skipped.",
                    sts_core::log::tag(codes::STS_RISK_0008)
                );
                skipped += 1;
                continue;
            };
            match self.import(ask).await {
                Ok(done) if done.duplicate => duplicates += 1,
                Ok(_) => imported += 1,
                Err(_) => refused += 1,
            }
        }
        Ok(json!({ "imported": imported, "duplicates": duplicates,
            "refused": refused, "skipped": skipped }))
    }

    /// Puts a version whose serial number only rises in use, and drops the
    /// rows of the ones before it: only the latest is kept. Answers whether
    /// it is in use, and the rows dropped. An older one is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn activate_latest(
        &self,
        of: &Dataset,
        name: &VersionName,
        newer: bool,
    ) -> Result<(bool, i64), Refusal> {
        let tables = self.store.datasets();
        let now = self.ports.now_ms();
        let done = tables.activate(name, of.kind.rows_name(), now, newer);
        let done = done.await.map_err(Refusal::store)?;
        self.forget();
        if done.state == OLDER {
            return Err(Refusal::new(
                codes::STS_RISK_0024,
                format!(
                    "{} was put in use while this one was being loaded, and \
                     is newer.",
                    done.previous
                ),
            ));
        }
        if !done.activated {
            return Ok((false, 0));
        }
        let mut dropped = 0;
        let all = tables.list_versions(&name.realm, &name.dataset).await;
        for v in all.map_err(Refusal::store)? {
            let ended = ["superseded", "ready"].contains(&v.state.as_str());
            if v.version == name.version || !ended {
                continue;
            }
            let old = VersionName {
                version: v.version,
                ..name.clone()
            };
            dropped += self.retire(of, &old).await?;
        }
        Ok((true, dropped))
    }

    /// Ends a version for good: nobody may activate it, and then its rows
    /// go. In that order, so that one being activated keeps them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn retire(
        &self,
        of: &Dataset,
        name: &VersionName,
    ) -> Result<i64, Refusal> {
        let now = self.ports.now_ms();
        let tables = self.store.datasets();
        let marked = tables.mark_rows_deleted(name, now).await;
        if !marked.map_err(Refusal::store)? {
            return Ok(0);
        }
        Ok(self.drop_rows(of, name).await)
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn recorded(row: &VersionRow, message: String) -> Imported {
    Imported {
        dataset: row.dataset.clone(),
        realm: row.realm.clone(),
        version: row.version.clone(),
        sha256: row.sha256.clone(),
        duplicate: true,
        message,
        ..Imported::default()
    }
}

fn given_up() -> Refusal {
    Refusal::new(
        codes::STS_RISK_0035,
        "the version stopped being `loading` while it was being loaded — the \
         risk.stalled-imports job took it for one whose process had stopped \
         (no progress for risk.importStallMinutes) and refused it",
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn unread(why: &str) -> Refusal {
    Refusal {
        fault: true,
        ..Refusal::new(codes::STS_RISK_0005, why)
    }
}

/// The instant as Node writes one.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn chrono_iso(at: i64) -> String {
    chrono::DateTime::from_timestamp_millis(at)
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

/// The reading thread's work. A receiver that is gone has had enough: the
/// load failed elsewhere, and says why itself.
fn read_rows(
    content: &Content,
    limits: Limits,
    mut reader: Reader,
    kind: Kind,
    give: &mpsc::Sender<Batch>,
) -> Ended {
    let from: Box<dyn Read + Send + '_> = match content {
        Content::Text(text) => Box::new(Cursor::new(text.as_bytes())),
        Content::File { path, .. } => expand::open(path, limits)?,
    };
    let mut from = BufReader::with_capacity(64 * 1024, from);
    let mut skipped = 0;
    let mut held: Vec<Row> = Vec::with_capacity(BATCH_ROWS);
    while let Some(line) = next_line(&mut from).map_err(expand::refusal_of)? {
        match reader.line(&line) {
            Line::Row(row) => held.push(row),
            Line::Skipped => skipped += 1,
            Line::Header | Line::Blank => {}
        }
        if held.len() >= BATCH_ROWS {
            let rows = std::mem::take(&mut held);
            if give.blocking_send(batch(kind, rows)).is_err() {
                return Ok(skipped);
            }
        }
    }
    if !held.is_empty() && give.blocking_send(batch(kind, held)).is_err() {
        tracing::debug!("the load ended before its file did");
    }
    Ok(skipped)
}

fn batch(kind: Kind, rows: Vec<Row>) -> Batch {
    let mut geo = Vec::new();
    let mut asn = Vec::new();
    let mut list = Vec::new();
    for row in rows {
        match row {
            Row::Geo(row) => geo.push(row),
            Row::Asn(row) => asn.push(row),
            Row::List(row) => list.push(row),
        }
    }
    Batch {
        rows: match kind {
            Kind::Asn => Rows::Asn(asn),
            Kind::IpList => Rows::IpList(list),
            _ => Rows::Geo(geo),
        },
    }
}

/// The manifests of a directory by name, and the import each asks for; none
/// for one that asks for nothing.
fn manifests(dir: &Path) -> std::io::Result<Vec<(String, Option<Import>)>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.to_lowercase().ends_with(".json") {
            names.push(name);
        }
    }
    names.sort();
    let read = |name: String| {
        let ask = std::fs::read(dir.join(&name))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Json>(&bytes).ok())
            .and_then(|manifest| asked_by(dir, &manifest));
        (name, ask)
    };
    Ok(names.into_iter().map(read).collect())
}

fn asked_by(dir: &Path, manifest: &Json) -> Option<Import> {
    let text = |name: &str| manifest[name].as_str().unwrap_or("").to_string();
    // The file is one beside its manifest, whatever path is written.
    let file = text("file");
    let path = dir.join(Path::new(&file).file_name()?);
    if text("dataset").is_empty() || text("format").is_empty() || !path.exists()
    {
        return None;
    }
    let mut out = Import::new(
        &text("dataset"),
        &text("format"),
        Content::File {
            path: path.clone(),
            sha256: None,
        },
    );
    out.realm = text("realm");
    out.version = text("version");
    out.published_at = published(&manifest["publishedAt"]);
    out.provider = text("provider");
    out.licence = text("licence");
    out.attribution = manifest["attribution"].as_str().map(str::to_string);
    out.sha256 = text("sha256");
    out.source = "directory".into();
    out.source_uri = path.display().to_string();
    out.actor = "the dataset directory".into();
    Some(out)
}

/// When a version was published, as an instant or a date is written; 0 for
/// neither (`Date.parse(x) || Number(x)`).
#[tracing::instrument(level = "debug")]
pub fn published(value: &Json) -> i64 {
    let text = match value {
        Json::String(text) => text.trim(),
        other => return other.as_f64().map_or(0, |n| n as i64),
    };
    let parsed = sts_credentials::webauthn::metadata::date_parse(text);
    if parsed.is_nan() || parsed == 0.0 {
        return text.parse::<f64>().map_or(0, |n| n as i64);
    }
    parsed as i64
}
