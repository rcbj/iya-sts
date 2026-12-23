// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DATASETS OF THE SERVICE (`RiskDatasets`), and which version of each
//! is in use.
//!
//! What is in use is read once and kept until some node changes it. A
//! change that arrives while it is being read wins: what was read is used
//! for the question asked and not kept.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value as Json};
use sts_cache::{BoundedLru, CacheRegistry};
use sts_core::errors::ErrorCode;
use sts_core::settings::Settings;
use sts_store::risk::VersionRow;
use sts_threads::blocking::BlockingThreads;

use crate::catalogue::{dataset, Dataset, Kind, Stale, DATASETS};
use crate::lookup::Known;
use crate::ports::DatasetPorts;
use crate::properties::{DAY_MS, HOUR_MS};
use crate::refusal::Refusal;
use crate::store::RiskStore;
use crate::terms::Terms;

/// A dataset's version in use.
#[derive(Clone, Debug)]
pub struct Active {
    pub version: VersionRow,
    pub previous: String,
}

/// By realm and dataset; the service's own under no realm.
pub type Actives = HashMap<(String, String), Active>;

/// Who did something to a dataset, and where they asked.
#[derive(Clone, Debug, Default)]
pub struct Act {
    pub actor: String,
    /// `upload`, `import`, `url`, `directory`, `admin` or `scheduler`.
    pub source: String,
    pub realm: String,
    pub dataset: String,
    pub format: String,
}

/// The datasets.
pub struct Datasets {
    pub(crate) settings: Arc<Settings>,
    pub(crate) store: Arc<RiskStore>,
    pub(crate) ports: Arc<dyn DatasetPorts>,
    pub(crate) threads: BlockingThreads,
    pub terms: Terms,
    active: Mutex<Option<Arc<Actives>>>,
    /// Counts the changes heard of, so that a read begun before one is not
    /// kept after it.
    moved: AtomicU64,
    pub(crate) lookups: BoundedLru<(String, String), Arc<Known>>,
}

impl Datasets {
    /// The cache of [`Datasets::lookup`] is described in `caches`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        store: Arc<RiskStore>,
        ports: Arc<dyn DatasetPorts>,
        threads: BlockingThreads,
        caches: Option<&CacheRegistry>,
    ) -> Arc<Datasets> {
        Arc::new(Datasets {
            terms: Terms::new(store.clone(), ports.clone()),
            settings,
            store,
            ports,
            threads,
            active: Mutex::new(None),
            moved: AtomicU64::new(0),
            lookups: BoundedLru::new(Datasets::lookup_cache(), caches),
        })
    }

    // A hot path (every lookup): no span.
    pub(crate) fn number(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    // A hot path (every lookup): no span.
    pub(crate) fn text(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    fn held(&self) -> MutexGuard<'_, Option<Arc<Actives>>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Another version is in use, here or on another node (`forget()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget(&self) {
        let mut held = self.held();
        self.moved.fetch_add(1, Ordering::SeqCst);
        *held = None;
    }

    /// What is in use, as far as this process has read it.
    // Hot path: no span.
    pub fn seen(&self) -> Option<Arc<Actives>> {
        self.held().clone()
    }

    /// The version of each dataset in use (`activeVersions()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn actives(&self) -> Result<Arc<Actives>, Refusal> {
        if let Some(held) = self.seen() {
            return Ok(held);
        }
        let before = self.moved.load(Ordering::SeqCst);
        let tables = self.store.datasets();
        let mut out = Actives::new();
        for row in tables.list_datasets().await.map_err(Refusal::store)? {
            if row.active_version.is_empty() || dataset(&row.dataset).is_none()
            {
                continue;
            }
            let all = tables.list_versions(&row.realm, &row.dataset).await;
            let mut all = all.map_err(Refusal::store)?.into_iter();
            // Replaced since: the next question reads it again.
            let Some(version) = all.find(|v| v.version == row.active_version)
            else {
                continue;
            };
            let previous = row.previous_version;
            let key = (row.realm, row.dataset);
            out.insert(key, Active { version, previous });
        }
        let out = Arc::new(out);
        let mut held = self.held();
        if self.moved.load(Ordering::SeqCst) == before {
            *held = Some(out.clone());
        }
        Ok(out)
    }

    /// The service's own version of a dataset in use, if it may be read.
    // A hot path (every lookup): no span.
    pub(crate) async fn usable(&self, id: &str) -> Result<Usable, Refusal> {
        let key = (String::new(), id.to_string());
        let Some(active) = self.actives().await?.get(&key).cloned() else {
            return Ok(Usable::None);
        };
        let of = dataset(id);
        Ok(
            match of.is_some_and(|of| self.is_stale(of, &active.version)) {
                true => Usable::Stale(active),
                false => Usable::Fresh(active),
            },
        )
    }

    /// How long after it was published a version is read
    /// (`staleAfterMs()`); 0 for one that ends otherwise or never.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stale_after_ms(&self, of: &Dataset) -> i64 {
        match of.stale {
            Stale::Geo => self.number("risk.geoStaleAfterDays") * DAY_MS,
            Stale::IpList => {
                self.number("risk.ipListStaleAfterHours") * HOUR_MS
            }
            Stale::Android => {
                self.number("devices.androidStatusStaleHours") * HOUR_MS
            }
            Stale::Fido | Stale::Never => 0,
        }
    }

    /// Whether a version is too old to be read (`isStale()`). A metadata
    /// BLOB says itself when the next is due.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_stale(&self, of: &Dataset, version: &VersionRow) -> bool {
        let now = self.ports.now_ms();
        if of.stale == Stale::Fido {
            let grace = self.number("risk.mdsStaleGraceDays") * DAY_MS;
            let due = version.next_update_at;
            return due == 0 || now > due.saturating_add(grace);
        }
        let limit = self.stale_after_ms(of);
        limit > 0 && now - version.published_at > limit
    }

    /// Whether the BLOB in use is past the day it says the next is due: the
    /// download then asks more often.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mds_overdue(&self) -> bool {
        let key = (String::new(), crate::catalogue::MDS.to_string());
        let seen = self.seen();
        let due = seen
            .as_ref()
            .and_then(|all| all.get(&key))
            .map_or(0, |a| a.version.next_update_at);
        due > 0 && self.ports.now_ms() > due
    }

    /// An audit row of an act on a dataset (`auditRow()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn audit(
        &self,
        action: &str,
        act: &Act,
        version: &str,
        code: Option<ErrorCode>,
        summary: String,
    ) {
        let mut event = json!({
            "action": action,
            "outcome": if code.is_some() { "failure" } else { "success" },
            "actor": act.actor, "protocol": "Risk scoring",
            "channel": act.source, "target": act.dataset,
            "summary": summary,
            "detail": { "version": version, "realm": act.realm,
                "format": act.format }
        });
        if let Some(code) = code {
            event["errorCode"] = json!(code.to_string());
        }
        self.ports.audit(event);
    }

    /// Everything Monitoring → Risk shows of the datasets (`registry()`), a
    /// realm's own lists being this realm's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn registry(&self, realm: &str) -> Result<Json, Refusal> {
        let actives = self.actives().await?;
        let tables = self.store.datasets();
        let all = tables.list_datasets().await.map_err(Refusal::store)?;
        let (providers, acceptances) = self.terms.status().await?;
        let mut credits: Vec<Json> = Vec::new();
        let mut rows = Vec::new();
        for of in &DATASETS {
            let within = if of.per_realm { realm } else { "" };
            let key = (within.to_string(), of.id.to_string());
            let active = actives.get(&key);
            let previous = active.map_or_else(
                || {
                    let row = all
                        .iter()
                        .find(|d| d.realm == within && d.dataset == of.id);
                    row.map(|d| d.previous_version.clone()).unwrap_or_default()
                },
                |a| a.previous.clone(),
            );
            let versions = tables.list_versions(within, of.id).await;
            let shown: Vec<Json> = versions
                .map_err(Refusal::store)?
                .iter()
                .map(|v| {
                    let mut one = json!(v);
                    if let Some(one) = one.as_object_mut() {
                        // The code is an operator's, in the log and the
                        // audit row; no page draws it.
                        one.shift_remove("errorCode");
                        one.insert(
                            "reloadable".into(),
                            json!(self.reloadable(of.id, v)),
                        );
                    }
                    one
                })
                .collect();
            let v = active.map(|a| &a.version);
            let state = match v {
                None => "empty",
                Some(v) if self.is_stale(of, v) => "stale",
                Some(_) => "active",
            };
            rows.push(json!({
                "dataset": of.id, "realm": within, "kind": of.kind.as_str(),
                "title": of.title, "what": of.what, "formats": of.formats,
                "perRealm": of.per_realm,
                "staleAfterMs": self.stale_after_ms(of),
                "state": state,
                "activeVersion": v.map_or("", |v| &v.version),
                "previousVersion": previous,
                "publishedAt": v.map_or(0, |v| v.published_at),
                "rows": v.map_or(0, |v| v.row_count),
                "provider": v.map_or(of.provider, |v| &v.provider),
                "attribution": v.map_or("", |v| &v.attribution),
                "attributionUrl": v
                    .and_then(|v| v.parameters["attributionUrl"].as_str())
                    .unwrap_or(""),
                "versions": shown
            }));
        }
        // In the catalogue's order, every realm's: whoever's data the
        // service holds is credited wherever any of it is shown.
        for of in &DATASETS {
            for ((_, id), active) in actives.iter() {
                let by = crate::terms::provider(&active.version.provider);
                let credit =
                    by.filter(|_| id == of.id).and_then(|p| p.credit());
                credits.extend(credit.filter(|c| !credits.contains(c)));
            }
        }
        let formats: Vec<Json> = crate::catalogue::FORMATS
            .iter()
            .map(|f| {
                json!({ "format": f.id, "provider": f.provider,
                    "what": f.what })
            })
            .collect();
        Ok(json!({
            "store": self.store.describe(), "datasets": rows,
            "formats": formats, "providers": providers,
            "acceptances": acceptances, "attributions": credits,
            "redistribution": "iya-sts distributes no third-party dataset. \
                Every dataset here was supplied by this deployment's \
                administrator under its provider's terms.",
            "directory": self.text("risk.datasetsDirectory")
        }))
    }

    /// Whether anything is known of addresses by place.
    // A hot path (every lookup): no span.
    pub(crate) fn is_place(of: &Dataset) -> bool {
        of.kind == Kind::Geo
    }
}

/// Whether a dataset can be read now.
#[derive(Clone, Debug)]
pub enum Usable {
    None,
    Stale(Active),
    Fresh(Active),
}
