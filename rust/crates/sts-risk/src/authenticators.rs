// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TWO LISTS ABOUT AUTHENTICATORS (`importMds()`,
//! `importAndroidStatus()` and their lookups in `risk/risk_datasets.ts`):
//! the FIDO Metadata Service's BLOB, and Google's list of the Android
//! attestation certificates it revoked or suspended.
//!
//! Both are documents rather than files of lines: each is checked whole
//! before a row of it is kept, and only the latest of each is.

use serde::Deserialize;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::webauthn::metadata::{AndroidStatusList, FidoMetadata};
use sts_store::risk::{FidoRow, Finished, Rows, VersionName, VersionRow};

use crate::catalogue::{dataset, download, Dataset, ANDROID_STATUS, MDS};
use crate::datasets::{Active, Datasets, Usable};
use crate::expand::{read_text, Limits};
use crate::import::{recorded, unread, Content, Import, Imported};
use crate::properties::BATCH_ROWS;
use crate::refusal::Refusal;

/// A serial of a chain that Google's list names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialHit {
    pub serial: String,
    /// `REVOKED` or `SUSPENDED`.
    pub status: String,
    pub reason: String,
    pub compromised: bool,
}

/// What Google's list said of a chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SerialLookup {
    /// `false`: there is no list to ask, and `why` says so.
    pub checked: bool,
    pub version: String,
    pub hits: Vec<SerialHit>,
    pub why: String,
}

/// An authenticator's model, and the version of the metadata naming it.
#[derive(Clone, Debug, PartialEq)]
pub struct Model {
    pub row: FidoRow,
    pub version: String,
}

impl Model {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({ "model": self.row, "version": self.version })
    }
}

/// What a download came to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Refreshed {
    pub fetched: bool,
    pub imported: bool,
    pub duplicate: bool,
    pub version: String,
    pub rows: i64,
    pub why: String,
}

impl Refreshed {
    /// The run's result, as the scheduler keeps it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({ "fetched": self.fetched, "imported": self.imported,
            "duplicate": self.duplicate, "version": self.version,
            "rows": self.rows, "why": self.why })
    }
}

type Failed = (String, Refusal);

/// The number a BLOB says it is, read before it is verified: only to
/// decide that one already held is not worth verifying.
#[derive(Deserialize)]
struct Serial {
    no: Option<f64>,
}

fn serial_of(blob: &str) -> Option<i64> {
    let payload = blob.split('.').nth(1)?;
    let bytes = sts_crypto::secrets::node_base64(payload);
    let said: Serial = serde_json::from_slice(&bytes).ok()?;
    said.no.filter(|n| n.is_finite()).map(|n| n as i64)
}

/// The rows of [`FidoMetadata`] and [`AndroidStatusList`], as the store
/// takes them.
fn stored(rows: Vec<Json>) -> Result<Vec<FidoRow>, Refusal> {
    let read = |row| serde_json::from_value(row);
    let all: Result<Vec<FidoRow>, _> = rows.into_iter().map(read).collect();
    all.map_err(|e| unread(&e.to_string()))
}

impl Datasets {
    /// The document of an import, of at most as many bytes as a setting
    /// allows it.
    async fn document(
        &self,
        o: &mut Import,
        cap: &str,
    ) -> Result<String, Refusal> {
        let held =
            std::mem::replace(&mut o.content, Content::Text(String::new()));
        match held {
            Content::Text(text) => Ok(text),
            Content::File { path, .. } => {
                let most = u64::try_from(self.number(cap)).unwrap_or(0);
                let limits = Limits::from_settings(&self.settings);
                self.off_thread(move || read_text(&path, most, limits))
                    .await
            }
        }
    }

    /// Records a document that was refused, under the name its content
    /// gives it, so that the page shows what was tried.
    async fn refuse_document(
        &self,
        of: &Dataset,
        mut row: VersionRow,
        why: Refusal,
    ) -> Failed {
        let version = row.version.clone();
        if why.fault {
            return (version, why);
        }
        if let Some(status) = row.parameters.get("revocation") {
            tracing::debug!("the signing chain is {status}");
        }
        row.next_update_at = 0;
        let name = VersionName {
            realm: String::new(),
            dataset: row.dataset.clone(),
            version: version.clone(),
        };
        // One recorded under the name already stays as it is.
        match self.store.datasets().begin_version(&row, false).await {
            Ok(true) => (version, self.end_badly(&name, of, 0, why, 0).await),
            Ok(false) => (version, why),
            Err(e) => {
                tracing::debug!("the refusal was not recorded: {e}");
                (version, why)
            }
        }
    }

    /// Writes a document's rows and puts it in use.
    async fn keep_document(
        &self,
        o: &mut Import,
        of: &Dataset,
        row: &VersionRow,
        rows: Vec<FidoRow>,
        newer: bool,
    ) -> Result<Option<(i64, bool, i64)>, Refusal> {
        let Some(name) = self.begin(o, row).await? else {
            return Ok(None);
        };
        let mut written = 0;
        let mut rows = rows.into_iter().peekable();
        while rows.peek().is_some() {
            let some: Vec<FidoRow> = rows.by_ref().take(BATCH_ROWS).collect();
            let tables = self.store.datasets();
            let put = tables.insert_rows(&name, &Rows::Fido(some)).await;
            let kept = match put {
                Ok(put) => {
                    written += i64::try_from(put).unwrap_or(i64::MAX);
                    self.still_loading(&name, written).await
                }
                Err(e) => Err(Refusal::store(e)),
            };
            if let Err(why) = kept {
                return Err(self.end_badly(&name, of, 0, why, 0).await);
            }
        }
        if of.id == MDS && written == 0 {
            let why = Refusal::new(
                codes::STS_RISK_0004,
                "The BLOB lists no authenticator.",
            );
            return Err(self.end_badly(&name, of, 0, why, 0).await);
        }
        let end = Finished {
            state: "ready",
            row_count: written,
            loaded_at: self.ports.now_ms(),
            refusal: String::new(),
            error_code: String::new(),
            parameters: json!({}),
        };
        self.end_well(&name, &end).await?;
        if !o.activate {
            return Ok(Some((written, false, 0)));
        }
        let (activated, dropped) =
            self.activate_latest(of, &name, newer).await?;
        Ok(Some((written, activated, dropped)))
    }

    /// Google's status list (`importAndroidStatus()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn import_android(
        &self,
        o: &mut Import,
        mut row: VersionRow,
    ) -> Result<Imported, Failed> {
        let Some(of) = dataset(ANDROID_STATUS) else {
            return Err((row.version, unread(ANDROID_STATUS)));
        };
        let read = match Datasets::checksum(o, &row) {
            Err(why) => Err(why),
            Ok(()) => {
                let text = self.document(o, "devices.androidStatusMaxBytes");
                match text.await {
                    Err(why) => Err(why),
                    Ok(text) => {
                        self.off_thread(move || android_rows(&text)).await
                    }
                }
            }
        };
        let rows = match read {
            Ok(rows) => rows,
            Err(why) => return Err(self.refuse_document(of, row, why).await),
        };
        if o.version.is_empty() {
            row.version = format!("sha-{}", &row.sha256[..16]);
        }
        if o.source == "url" {
            row.verification = "tls".to_string();
        }
        let version = row.version.clone();
        let kept = self.keep_document(o, of, &row, rows, false).await;
        let Some((rows, activated, dropped)) =
            kept.map_err(|why| (version.clone(), why))?
        else {
            let said = format!(
                "This list ({version}) is already recorded; nothing was \
                 loaded again."
            );
            return Ok(recorded(&row, said));
        };
        if activated {
            self.ports.android_list_activated(&version);
        }
        let used = if activated { ", now active" } else { "" };
        let gone = older(dropped);
        self.audit(
            "risk.dataset.import",
            &o.act(),
            &version,
            None,
            format!(
                "Android attestation status list {version}: {rows} revoked or \
                 suspended certificate(s){used}{gone}"
            ),
        );
        tracing::info!(
            "risk: Android attestation status list {version}: {rows} revoked \
             or suspended certificate(s){used}."
        );
        Ok(Imported {
            dataset: row.dataset,
            version,
            sha256: row.sha256,
            rows,
            activated,
            message: format!(
                "Android attestation status list loaded: {rows} revoked or \
                 suspended certificate(s){used}."
            ),
            ..Imported::default()
        })
    }

    /// The FIDO Metadata Service's BLOB (`importMds()`): verified to the
    /// FIDO root, its signing chain asked about, and newer than any before
    /// it, or nothing of it is kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn import_mds(
        &self,
        o: &mut Import,
        mut row: VersionRow,
    ) -> Result<Imported, Failed> {
        let Some(of) = dataset(MDS) else {
            return Err((row.version, unread(MDS)));
        };
        let text = match Datasets::checksum(o, &row) {
            Err(why) => Err(why),
            Ok(()) => self.document(o, "risk.mdsMaxBytes").await,
        };
        let text = match text {
            Ok(text) => text,
            Err(why) => return Err(self.refuse_document(of, row, why).await),
        };
        let verdict = self.ports.verify_mds(&text, o.override_signature).await;
        drop(text);
        if !verdict.revocation.is_empty() {
            row.parameters["revocation"] = json!(verdict.revocation);
        }
        let Some(payload) = verdict.payload else {
            let why = Refusal::new(
                codes::STS_RISK_0022,
                format!(
                    "The BLOB does not verify: {}. Nothing was loaded.",
                    verdict.why
                ),
            );
            return Err(self.refuse_document(of, row, why).await);
        };
        let mut overridden = verdict.overridden;
        let revoked = verdict.revocation == "revoked";
        if overridden.is_empty() && (verdict.revocation_refused || revoked) {
            if o.override_signature && !revoked {
                overridden = format!(
                    "the signing chain's revocation status could not be \
                     established under the policy ({}): {}",
                    verdict.revocation_policy, verdict.revocation_why
                );
            } else {
                let how = if revoked {
                    "REVOKED"
                } else {
                    "of unknown status"
                };
                let why = Refusal::new(
                    codes::STS_RISK_0023,
                    format!(
                        "The BLOB's signing chain is {how}, and the \
                         revocation policy ({}) refuses it: {}. Nothing was \
                         loaded.",
                        verdict.revocation_policy, verdict.revocation_why
                    ),
                );
                return Err(self.refuse_document(of, row, why).await);
            }
        }
        // Counted as the store counts it: a whole number, 0 for none.
        let serial = payload["no"].as_f64().map_or(0, |n| n as i64);
        let newest = match self.newest_serial().await {
            Ok(newest) => newest,
            Err(why) => return Err((row.version, why)),
        };
        if serial <= newest {
            let why = Refusal::new(
                codes::STS_RISK_0024,
                format!(
                    "This BLOB's serial number is {serial}, and {newest} has \
                     already been processed. MDS3 section 3.1.8 refuses a \
                     BLOB that is not newer: an older one is a rollback, \
                     however well it is signed."
                ),
            );
            return Err(self.refuse_document(of, row, why).await);
        }
        if o.version.is_empty() {
            row.version = format!("no-{serial}");
        }
        let short = |text: &str| text.chars().take(500).collect::<String>();
        row.verification = "signature".to_string();
        row.parameters["mdsNo"] = json!(serial);
        row.parameters["legalHeader"] =
            json!(short(payload["legalHeader"].as_str().unwrap_or("")));
        if !overridden.is_empty() {
            row.verification = "overridden".to_string();
            row.parameters["signatureOverride"] = json!(short(&overridden));
            row.parameters["signatureOverrideBy"] = json!(o.actor);
        }
        row.next_update_at = payload["nextUpdate"]
            .as_str()
            .map(sts_credentials::webauthn::metadata::date_parse)
            .filter(|at| at.is_finite())
            .map_or(0, |at| at as i64);
        let version = row.version.clone();
        let failed = |why: Refusal| (version.clone(), why);
        let rows = self
            .off_thread(move || {
                let all = payload["entries"].as_array();
                let all = all.into_iter().flatten();
                stored(all.flat_map(FidoMetadata::rows_of).collect())
            })
            .await
            .map_err(failed)?;
        let kept = self.keep_document(o, of, &row, rows, true).await;
        let Some((rows, activated, dropped)) = kept.map_err(failed)? else {
            let said = format!("BLOB {serial} is already recorded.");
            return Ok(recorded(&row, said));
        };
        let act = o.act();
        let how = if overridden.is_empty() {
            " verified".to_string()
        } else {
            // Loaded, and recorded under a code of its own: what it says is
            // only as good as whoever uploaded it.
            let by = if act.actor.is_empty() {
                "an administrator"
            } else {
                &act.actor
            };
            let how = format!(
                " WITHOUT A VERIFIED SIGNATURE (overridden by {by}: \
                 {overridden})"
            );
            tracing::warn!(
                "{}risk: FIDO MDS3 BLOB {serial} loaded{how}.",
                sts_core::log::tag(codes::STS_RISK_0043)
            );
            how
        };
        let mut event = json!({
            "action": "risk.dataset.import", "outcome": "success",
            "actor": act.actor, "protocol": "Risk scoring",
            "channel": act.source, "target": act.dataset,
            "summary": format!(
                "FIDO MDS3 BLOB {serial}{}: {rows} authenticator key(s) \
                 loaded{}{}",
                if overridden.is_empty() { "" } else { &how },
                if activated { " and activated" } else { "" },
                older(dropped)
            ),
            "detail": { "version": version, "realm": "",
                "format": act.format }
        });
        if !overridden.is_empty() {
            event["errorCode"] = json!(codes::STS_RISK_0043.to_string());
        }
        self.ports.audit(event);
        let used = if activated { ", now active" } else { "" };
        let loaded = if overridden.is_empty() { "" } else { " loaded" };
        let message = format!(
            "FIDO MDS3 BLOB {serial}{loaded}{how}: {rows} authenticator \
             key(s) loaded{used}."
        );
        tracing::info!("risk: {message}");
        Ok(Imported {
            dataset: row.dataset,
            version,
            sha256: row.sha256,
            rows,
            activated,
            serial: Some(serial),
            overridden,
            message,
            ..Imported::default()
        })
    }

    /// The highest serial number of the BLOBs held. One an administrator
    /// removed is not among them: it may be loaded again.
    async fn newest_serial(&self) -> Result<i64, Refusal> {
        let all = self.store.datasets().list_versions("", MDS).await;
        let used = ["active", "superseded"];
        Ok(all
            .map_err(Refusal::store)?
            .iter()
            .filter(|v| used.contains(&v.state.as_str()))
            .map(|v| sts_store::risk::serial_of(&v.parameters))
            .max()
            .unwrap_or(-1))
    }

    /// What Google's list says of a chain's serial numbers
    /// (`lookupAttestationSerials()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn attestation_serials(
        &self,
        serials: &[String],
    ) -> Result<SerialLookup, Refusal> {
        let active = match self.usable(ANDROID_STATUS).await? {
            Usable::Fresh(active) => active,
            Usable::None => {
                return Ok(SerialLookup {
                    why: "no Android attestation status list is loaded".into(),
                    ..SerialLookup::default()
                })
            }
            Usable::Stale(active) => {
                let version = active.version.version;
                return Ok(SerialLookup {
                    why: format!(
                        "the Android attestation status list {version} is \
                         stale (devices.androidStatusStaleHours)"
                    ),
                    version,
                    ..SerialLookup::default()
                });
            }
        };
        let version = active.version.version;
        let tables = self.store.datasets();
        let mut hits = Vec::new();
        for one in serials {
            let key = AndroidStatusList::serial_key(one);
            if key.is_empty() {
                continue;
            }
            let kind = "android-serial";
            let row = tables
                .lookup_fido(ANDROID_STATUS, &version, kind, &key)
                .await
                .map_err(Refusal::store)?;
            if let Some(row) = row {
                let reason = row.status_reports[0]["reason"].as_str();
                hits.push(SerialHit {
                    reason: reason.unwrap_or("").to_string(),
                    serial: key,
                    status: row.latest_status,
                    compromised: row.compromised,
                });
            }
        }
        // The rows of a version replaced meanwhile are gone, so what was
        // not found in it is not thereby good.
        let now = self.usable(ANDROID_STATUS).await?;
        if !matches!(&now, Usable::Fresh(a) if a.version.version == version) {
            return Ok(SerialLookup {
                why: format!(
                    "the Android attestation status list {version} was \
                     replaced while it was read"
                ),
                version,
                ..SerialLookup::default()
            });
        }
        Ok(SerialLookup {
            checked: true,
            version,
            hits,
            why: String::new(),
        })
    }

    /// The state of Google's list, for the devices' page
    /// (`androidStatusSnapshot()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn android_status(&self) -> Result<Json, Refusal> {
        let usable = self.usable(ANDROID_STATUS).await?;
        let stale = matches!(usable, Usable::Stale(_));
        let active: Option<Active> = match usable {
            Usable::None => None,
            Usable::Fresh(active) | Usable::Stale(active) => Some(active),
        };
        let v = active.as_ref().map(|a| &a.version);
        let required = "devices.androidRevocationRequired";
        Ok(json!({
            "active": v.map_or("", |v| &v.version),
            "loadedAt": v.map_or(0, |v| v.loaded_at),
            "rows": v.map_or(0, |v| v.row_count),
            "stale": stale,
            "staleAfterHours": self.number("devices.androidStatusStaleHours"),
            "url": self.text("devices.androidStatusUrl"),
            "required": self.settings.value_of(required).as_bool(),
            "job": "devices.android-status-refresh"
        }))
    }

    /// Downloads Google's list and loads it (`refreshAndroidStatus()`).
    /// Nothing is held while it is fetched.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn refresh_android(&self) -> Result<Refreshed, Refusal> {
        let (Some(how), Some(of)) =
            (download(ANDROID_STATUS), dataset(ANDROID_STATUS))
        else {
            return Err(unread(ANDROID_STATUS));
        };
        let url = self.text(how.setting);
        if url.is_empty() {
            return Ok(Refreshed {
                why: "devices.androidStatusUrl is empty".into(),
                ..Refreshed::default()
            });
        }
        let cap = u64::try_from(self.number(how.cap)).unwrap_or(0);
        let bytes = self.ports.fetch(how, &url, cap).await.map_err(|why| {
            tracing::warn!(
                "{}risk: the Android attestation status list could not be \
                 downloaded from {url}: {why}.",
                sts_core::log::tag(codes::STS_RISK_0046)
            );
            Refusal::new(
                codes::STS_RISK_0046,
                format!("the list could not be downloaded: {why}"),
            )
        })?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let job = "the devices.android-status-refresh job";
        self.refreshed(of, text, url, job).await
    }

    /// Loads what a job downloaded. A list that is refused is the job's
    /// answer and not its failure: the refusal is recorded already.
    async fn refreshed(
        &self,
        of: &Dataset,
        text: String,
        url: String,
        job: &str,
    ) -> Result<Refreshed, Refusal> {
        let mut ask = Import::new(of.id, of.formats[0], Content::Text(text));
        ask.source = "url".to_string();
        ask.source_uri = url;
        ask.actor = job.to_string();
        Ok(match self.import(ask).await {
            Ok(done) => Refreshed {
                fetched: true,
                imported: !done.duplicate,
                duplicate: done.duplicate,
                version: done.version,
                rows: done.rows,
                why: String::new(),
            },
            Err(why) if why.fault => return Err(why),
            Err(why) => Refreshed {
                fetched: true,
                version: why.version,
                why: why.why,
                ..Refreshed::default()
            },
        })
    }

    /// Downloads the FIDO metadata and loads it where it is newer
    /// (`refreshMds()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn refresh_mds(&self) -> Result<Refreshed, Refusal> {
        let (Some(how), Some(of)) = (download(MDS), dataset(MDS)) else {
            return Err(unread(MDS));
        };
        let url = self.text(how.setting);
        if url.is_empty() {
            return Ok(Refreshed {
                why: "risk.mdsUrl is empty".into(),
                ..Refreshed::default()
            });
        }
        let cap = u64::try_from(self.number(how.cap)).unwrap_or(0);
        let bytes = self.ports.fetch(how, &url, cap).await.map_err(|why| {
            tracing::warn!(
                "{}risk: the FIDO MDS3 BLOB could not be downloaded from \
                 {url}: {why}.",
                sts_core::log::tag(codes::STS_RISK_0027)
            );
            Refusal::new(
                codes::STS_RISK_0027,
                format!("the BLOB could not be downloaded: {why}"),
            )
        })?;
        let text = String::from_utf8_lossy(&bytes).trim().to_string();
        let held = match self.usable(MDS).await? {
            Usable::None => 0,
            Usable::Fresh(a) | Usable::Stale(a) => {
                sts_store::risk::serial_of(&a.version.parameters)
            }
        };
        let (text, offered) = self
            .off_thread(move || {
                let offered = serial_of(&text);
                Ok((text, offered))
            })
            .await?;
        if let Some(offered) = offered.filter(|n| *n <= held) {
            return Ok(Refreshed {
                fetched: true,
                why: format!(
                    "the published BLOB ({offered}) is not newer than the \
                     active one ({held})"
                ),
                ..Refreshed::default()
            });
        }
        self.refreshed(of, text, url, "the risk.mds-refresh job")
            .await
    }

    /// The model an authenticator's metadata is listed under
    /// (`lookupAuthenticatorBy()`), from a BLOB that is not too old.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn authenticator(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Option<Model>, Refusal> {
        let key = key.to_lowercase();
        let none = key.is_empty()
            || !["aaguid", "aaid", "acki"].contains(&kind)
            || (kind == "aaguid" && all_zero(&key));
        if none {
            return Ok(None);
        }
        let Usable::Fresh(active) = self.usable(MDS).await? else {
            return Ok(None);
        };
        let version = active.version.version;
        let tables = self.store.datasets();
        let row = tables.lookup_fido(MDS, &version, kind, &key).await;
        let row = row.map_err(Refusal::store)?;
        Ok(row.map(|row| Model { row, version }))
    }

    /// What the metadata says of a key an administrator typed
    /// (`describeAuthenticator()`).
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn describe_authenticator(&self, input: &str) -> Json {
        let typed = input.trim();
        let mut out = json!({ "input": typed, "keyKind": "", "key": "",
            "listed": false, "why": "", "version": "", "stale": false,
            "model": null, "attributions": [] });
        let Some((kind, key)) = key_of(typed) else {
            out["why"] = json!("not-a-key");
            return out;
        };
        out["keyKind"] = json!(kind);
        out["key"] = json!(key);
        if kind == "aaguid" && all_zero(&key) {
            out["why"] = json!("all-zero");
            return out;
        }
        let found = async {
            let usable = self.usable(MDS).await?;
            let stale = matches!(usable, Usable::Stale(_));
            let active = match usable {
                Usable::None => return Ok(None),
                Usable::Fresh(a) | Usable::Stale(a) => a.version,
            };
            let tables = self.store.datasets();
            let row = tables.lookup_fido(MDS, &active.version, kind, &key);
            let row = row.await.map_err(Refusal::store)?;
            Ok::<_, Refusal>(Some((active, stale, row)))
        };
        match found.await {
            Err(why) => {
                out["why"] = json!("unreadable");
                out["detail"] = json!(why.why);
            }
            Ok(None) => out["why"] = json!("no-blob"),
            Ok(Some((active, stale, row))) => {
                out["version"] = json!(active.version);
                out["stale"] = json!(stale);
                let by = crate::terms::provider(&active.provider);
                let credit = by.and_then(|p| p.credit());
                out["attributions"] = credit.into_iter().collect();
                if row.is_none() {
                    out["why"] = json!("not-listed");
                }
                out["listed"] = json!(row.is_some());
                out["model"] = json!(row);
            }
        }
        out
    }

    /// The state of the FIDO metadata (`mdsState()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn mds_state(&self) -> Result<Json, Refusal> {
        let usable = self.usable(MDS).await?;
        let stale = matches!(usable, Usable::Stale(_));
        let active = match usable {
            Usable::None => None,
            Usable::Fresh(a) | Usable::Stale(a) => Some(a.version),
        };
        let v = active.as_ref();
        Ok(json!({
            "known": true, "active": v.is_some(),
            "version": v.map_or("", |v| &v.version),
            "serial": v
                .map_or(0, |v| sts_store::risk::serial_of(&v.parameters)),
            "nextUpdateAt": v.map_or(0, |v| v.next_update_at),
            "loadedAt": v.map_or(0, |v| v.loaded_at),
            "rows": v.map_or(0, |v| v.row_count),
            "stale": stale, "url": self.text("risk.mdsUrl"),
            "job": "risk.mds-refresh"
        }))
    }
}

fn older(dropped: i64) -> String {
    if dropped == 0 {
        return String::new();
    }
    format!("; {dropped} older row(s) deleted")
}

/// The rows of Google's list, or why the text is not one.
fn android_rows(text: &str) -> Result<Vec<FidoRow>, Refusal> {
    let list: Option<Json> = serde_json::from_str(text).ok();
    match list.as_ref().and_then(AndroidStatusList::rows_of) {
        Some(rows) => stored(rows),
        None => Err(Refusal::new(
            codes::STS_RISK_0045,
            "This is not Google's attestation status list: a JSON object \
             whose `entries` are keyed by certificate serial. Nothing was \
             loaded.",
        )),
    }
}

fn all_zero(key: &str) -> bool {
    key.chars().all(|c| c == '0' || c == '-')
}

/// Which kind of key a text is, and the key as the metadata writes it: an
/// AAGUID with or without its hyphens and braces, an AAID, or the
/// identifier of an attestation certificate's key.
fn key_of(typed: &str) -> Option<(&'static str, String)> {
    let bare = typed.to_lowercase();
    let bare = bare.strip_prefix('{').unwrap_or(&bare);
    let bare = bare.strip_suffix('}').unwrap_or(bare);
    let groups: Vec<&str> = bare.split('-').collect();
    let sizes: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    let hex: String = groups.concat();
    let is_hex = |t: &str| t.bytes().all(|b| b.is_ascii_hexdigit());
    if is_hex(&hex) && (sizes == [32] || sizes == [8, 4, 4, 4, 12]) {
        let cut = [0..8, 8..12, 12..16, 16..20, 20..32];
        return Some(("aaguid", cut.map(|r| &hex[r]).join("-")));
    }
    if let Some((a, b)) = bare.split_once('#') {
        let both = a.len() == 4 && b.len() == 4 && is_hex(a) && is_hex(b);
        return both.then(|| ("aaid", bare.to_string()));
    }
    (sizes == [40] && is_hex(bare)).then(|| ("acki", bare.to_string()))
}
