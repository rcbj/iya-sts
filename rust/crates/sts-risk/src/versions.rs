// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A VERSION PUT IN USE, ROLLED BACK, REMOVED OR LOADED AGAIN, and how long
//! one is kept (`activateVersion()`, `rollback()`, `deleteVersion()`,
//! `reloadVersion()`, `trimVersions()` and `retainVersions()` of
//! `risk/risk_datasets.ts`).
//!
//! **ONE IS REMOVED BY ITS RECORD FIRST AND ITS ROWS AFTER**, where Node
//! does the rows first: from then on nobody can put it in use, so no node
//! ever reads a version that is losing its rows.

use std::collections::BTreeSet;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_crypto::content_hash::sha256_hex;
use sts_store::risk::{VersionName, VersionRow};

use crate::catalogue::{dataset, download, Dataset};
use crate::datasets::{Act, Datasets};
use crate::import::{version_problem, Content, Import, Imported};
use crate::properties::DAY_MS;
use crate::refusal::Refusal;

/// What an act on a version came to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Moved {
    pub dataset: String,
    pub version: String,
    /// The version that was in use before.
    pub previous: String,
    pub rows: i64,
    /// It was the version in use, and there is none now.
    pub unloaded: bool,
    pub message: String,
}

impl Moved {
    /// What whoever asked for it is answered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self, removed: bool) -> Json {
        let mut out = json!({
            "ok": true, "dataset": self.dataset, "version": self.version,
        });
        if removed {
            out["rows"] = json!(self.rows);
            out["unloaded"] = json!(self.unloaded);
        } else {
            out["previous"] = json!(self.previous);
        }
        out["message"] = json!(self.message);
        out
    }
}

fn name_of(realm: &str, dataset: &str, version: &str) -> VersionName {
    VersionName {
        realm: realm.to_string(),
        dataset: dataset.to_string(),
        version: version.to_string(),
    }
}

fn by_admin(name: &VersionName, actor: &str) -> Act {
    Act {
        actor: actor.to_string(),
        source: "admin".to_string(),
        realm: name.realm.clone(),
        dataset: name.dataset.clone(),
        format: String::new(),
    }
}

fn nameable(version: &str) -> Result<(), Refusal> {
    match version_problem(version) {
        Some(why) => Err(Refusal::new(codes::STS_RISK_0057, why)),
        None => Ok(()),
    }
}

impl Datasets {
    async fn version_row(
        &self,
        name: &VersionName,
    ) -> Result<Option<VersionRow>, Refusal> {
        let tables = self.store.datasets();
        let all = tables.list_versions(&name.realm, &name.dataset).await;
        let mut all = all.map_err(Refusal::store)?.into_iter();
        Ok(all.find(|v| v.version == name.version))
    }

    /// Puts a loaded version in use.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn activate_version(
        &self,
        realm: &str,
        id: &str,
        version: &str,
        actor: &str,
    ) -> Result<Moved, Refusal> {
        nameable(version)?;
        let Some(of) = dataset(id) else {
            return Err(Refusal::new(
                codes::STS_RISK_0001,
                format!("There is no dataset \"{id}\"."),
            ));
        };
        let name = name_of(realm, id, version);
        let act = by_admin(&name, actor);
        let tables = self.store.datasets();
        let now = self.ports.now_ms();
        let kind = of.kind.rows_name();
        let done = tables.activate(&name, kind, now, false).await;
        self.forget();
        let done = done.map_err(Refusal::store)?;
        let what = "risk.dataset.activate";
        if !done.activated {
            let state = if done.state.is_empty() {
                "not recorded"
            } else {
                &done.state
            };
            let why = format!(
                "Version \"{version}\" of {id} cannot be made active: it is \
                 {state}."
            );
            let code = codes::STS_RISK_0007;
            self.audit(what, &act, version, Some(code), why.clone());
            return Err(Refusal::new(code, why).of(id, version));
        }
        let mut said = format!("{id} version {version} is active");
        if !done.previous.is_empty() {
            said.push_str(&format!(", replacing {}", done.previous));
        }
        self.audit(what, &act, version, None, said);
        if let Err(why) = self.trim_versions(realm, of).await {
            tracing::debug!("the versions were not trimmed: {}", why.why);
        }
        let end = if done.unchanged { " already." } else { "." };
        Ok(Moved {
            message: format!("{id} version {version} is active{end}"),
            dataset: name.dataset,
            version: name.version,
            previous: done.previous,
            ..Moved::default()
        })
    }

    /// Puts the version before the one in use back.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn rollback(
        &self,
        realm: &str,
        id: &str,
        actor: &str,
    ) -> Result<Moved, Refusal> {
        let all = self.store.datasets().list_datasets().await;
        let all = all.map_err(Refusal::store)?;
        let row = all.iter().find(|d| d.realm == realm && d.dataset == id);
        match row.map(|d| d.previous_version.as_str()) {
            Some(previous) if !previous.is_empty() => {
                self.activate_version(realm, id, previous, actor).await
            }
            _ => Err(Refusal::new(
                codes::STS_RISK_0007,
                format!("{id} has no previous version to roll back to."),
            )),
        }
    }

    /// Whether a removed version can be downloaded again: its dataset is
    /// one this service downloads, from the address it came from.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reloadable(&self, id: &str, v: &VersionRow) -> bool {
        let url = download(id)
            .map(|how| self.text(how.setting))
            .unwrap_or_default();
        !url.is_empty()
            && v.state == "deleted"
            && v.source == "url"
            && v.source_uri == url
    }

    /// Downloads a removed version again. The address may serve a newer
    /// file by now, which is another version and not this one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn reload_version(
        &self,
        realm: &str,
        id: &str,
        version: &str,
        actor: &str,
    ) -> Result<Imported, Refusal> {
        nameable(version)?;
        let refuse = |code, why: String| Err(Refusal::new(code, why));
        let row = match dataset(id) {
            Some(_) => self.version_row(&name_of(realm, id, version)).await?,
            None => None,
        };
        let how = download(id);
        let (row, how) = match (row, how) {
            (Some(row), Some(how)) if self.reloadable(id, &row) => (row, how),
            (row, _) => {
                let because = match row {
                    None => "it is not recorded.".to_string(),
                    Some(row) if row.state != "deleted" => {
                        format!("it is {}, not removed.", row.state)
                    }
                    Some(_) => "this service downloads it from no configured \
                                address, or not from the one it came from. \
                                Upload the file again."
                        .to_string(),
                };
                return refuse(
                    codes::STS_RISK_0051,
                    format!(
                        "Version \"{version}\" of {id} cannot be downloaded \
                         again: {because}"
                    ),
                );
            }
        };
        let url = self.text(how.setting);
        let cap = u64::try_from(self.number(how.cap)).unwrap_or(0);
        let bytes = match self.ports.fetch(how, &url, cap).await {
            Ok(bytes) => bytes,
            Err(why) => {
                return refuse(
                    codes::STS_RISK_0052,
                    format!("{id} could not be downloaded from {url}: {why}."),
                )
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let text = if how.trim { text.trim() } else { &text };
        let sha256 = sha256_hex(text.as_bytes());
        if sha256 != row.sha256 {
            return refuse(
                codes::STS_RISK_0053,
                format!(
                    "{url} now serves a different file (SHA-256 {sha256}, not \
                     the removed version's {}), which is a new version rather \
                     than \"{version}\"; the scheduled download loads it. \
                     Nothing was loaded.",
                    row.sha256
                ),
            );
        }
        let content = Content::Text(text.to_string());
        let mut ask = Import::new(id, &row.format, content);
        ask.realm = realm.to_string();
        ask.version = version.to_string();
        ask.source = "url".to_string();
        ask.source_uri = url;
        ask.reload_deleted = true;
        ask.actor = actor.to_string();
        self.import(ask).await
    }

    /// Removes a version, the one in use too: its record stays.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn delete_version(
        &self,
        realm: &str,
        id: &str,
        version: &str,
        actor: &str,
    ) -> Result<Moved, Refusal> {
        nameable(version)?;
        let cannot = |why: String| {
            Err(Refusal::new(codes::STS_RISK_0007, why).of(id, version))
        };
        let name = name_of(realm, id, version);
        let of = dataset(id);
        let row = match of {
            Some(_) => self.version_row(&name).await?,
            None => None,
        };
        let (Some(of), Some(row)) = (of, row.as_ref()) else {
            return cannot(format!(
                "Version \"{version}\" of {id} cannot be deleted: it is not \
                 recorded."
            ));
        };
        if row.state == "loading" {
            return cannot(format!(
                "Version \"{version}\" of {id} cannot be deleted: it is \
                 loading."
            ));
        }
        let unloaded = row.state == "active";
        if unloaded {
            let tables = self.store.datasets();
            let off = tables.deactivate(&name, self.ports.now_ms()).await;
            self.forget();
            if !off.map_err(Refusal::store)? {
                return cannot(format!(
                    "Version \"{version}\" of {id} stopped being the active \
                     version while it was being removed; look again."
                ));
            }
        }
        let rows = self.retire(of, &name).await?;
        let mut said = format!("{rows} row(s) of {id} {version} deleted");
        let mut message = format!(
            "{rows} row(s) of {id} version {version} deleted; its record \
             stays."
        );
        if unloaded {
            said.push_str(&format!(
                "; it was the active version, and {id} has none now"
            ));
            message.push_str(&format!(
                " It was the active version, so {id} has no active version \
                 now and risk scores stop reading it."
            ));
        }
        let act = by_admin(&name, actor);
        self.audit("risk.dataset.delete", &act, version, None, said);
        Ok(Moved {
            dataset: name.dataset,
            version: name.version,
            rows,
            unloaded,
            message,
            ..Moved::default()
        })
    }

    /// Holds a dataset to `risk.maxVersionsKept`: the superseded go first,
    /// then the ones never used, the oldest first of each.
    #[tracing::instrument(level = "debug", skip(self, of))]
    pub async fn trim_versions(
        &self,
        realm: &str,
        of: &Dataset,
    ) -> Result<(), Refusal> {
        let cap = self.number("risk.maxVersionsKept");
        let tables = self.store.datasets();
        let all = tables.list_versions(realm, of.id).await;
        let all = all.map_err(Refusal::store)?;
        let mut held = 0;
        let mut old: Vec<&VersionRow> = Vec::new();
        for state in ["superseded", "ready", "active"] {
            let some = all.iter().rev().filter(|v| v.state == state);
            let some: Vec<&VersionRow> = some.collect();
            held += some.len();
            if state != "active" {
                old.extend(some);
            }
        }
        let over = match usize::try_from(cap) {
            Ok(cap) if cap > 0 => held.saturating_sub(cap),
            _ => 0,
        };
        for v in old.into_iter().take(over) {
            self.retire(of, &name_of(realm, of.id, &v.version)).await?;
        }
        Ok(())
    }

    /// Drops what is past its keeping (`retainVersions()`): the versions
    /// superseded for `risk.supersededRetentionDays`, and any row left of
    /// one refused or removed. Answers the versions and the rows.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn retain_versions(&self) -> Result<(i64, i64), Refusal> {
        let keep = self.number("risk.supersededRetentionDays") * DAY_MS;
        let now = self.ports.now_ms();
        let tables = self.store.datasets();
        let mut realms = BTreeSet::from([String::new()]);
        let known = tables.list_datasets().await.map_err(Refusal::store)?;
        realms.extend(known.into_iter().map(|d| d.realm));
        let (mut versions, mut rows) = (0, 0);
        for realm in realms {
            let all = tables.list_versions(&realm, "").await;
            let mut seen: Vec<&'static Dataset> = Vec::new();
            for v in all.map_err(Refusal::store)? {
                let Some(of) = dataset(&v.dataset) else {
                    continue;
                };
                if !seen.iter().any(|s| s.id == of.id) {
                    seen.push(of);
                }
                let name = name_of(&realm, of.id, &v.version);
                match v.state.as_str() {
                    "superseded" if now - v.superseded_at >= keep => {
                        rows += self.retire(of, &name).await?;
                        versions += 1;
                    }
                    "refused" => rows += self.drop_rows(of, &name).await,
                    // What a process that stopped while removing one left.
                    "deleted" if now - v.rows_deleted_at < DAY_MS => {
                        rows += self.drop_rows(of, &name).await;
                    }
                    _ => {}
                }
            }
            for of in seen {
                self.trim_versions(&realm, of).await?;
            }
        }
        Ok((versions, rows))
    }
}
