// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADDRESS IS KNOWN AS (`lookup()` of `risk/risk_datasets.ts`):
//! where it is, whose network it is of and which lists name it, each from
//! the version in use, and which version that was.
//!
//! An answer is kept until another version is in use. It is kept with the
//! versions it was read from and compared with those in use at the hit, so
//! a dataset that has become too old since stops being read here too.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_cache::LruOptions;
use sts_store::risk::address::{address, prefix};
use sts_store::risk::{AsnRow, GeoRow, ListRow, RangeRow, VersionName};

use crate::catalogue::{Dataset, Kind, DATASETS};
use crate::datasets::{Actives, Datasets};
use crate::properties::MAX_CACHED_LOOKUPS;
use crate::refusal::Refusal;
use crate::terms::provider;

/// A list that names the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub dataset: &'static str,
    pub category: String,
}

/// What is known of an address.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Known {
    pub address: String,
    /// The network it is of, `192.0.2.0/24`; empty: it is no address.
    pub prefix: String,
    /// The dataset that placed it, and the place.
    pub geo: Option<(&'static str, GeoRow)>,
    pub asn: Option<AsnRow>,
    pub lists: Vec<Listed>,
    /// The version read of each dataset, by its name.
    pub datasets: Map<String, Json>,
    /// The datasets too old to be read.
    pub stale: Vec<&'static str>,
    /// Whose data it is.
    pub credits: Vec<Json>,
    /// What was to be read when it was read.
    from: Vec<(&'static str, String)>,
}

impl Known {
    /// What the page's lookup draws.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        let named = |dataset: &str, row: Json| {
            let mut out = json!({ "dataset": dataset });
            if let (Some(out), Json::Object(row)) = (out.as_object_mut(), row) {
                out.extend(row);
            }
            out
        };
        let lists: Vec<Json> = self
            .lists
            .iter()
            .map(|l| json!({ "dataset": l.dataset, "category": l.category }))
            .collect();
        json!({
            "address": self.address, "prefix": self.prefix,
            "geo": self.geo.as_ref().map(|(of, row)| named(of, json!(row))),
            "asn": self.asn.as_ref().map(|row| named("asn", json!(row))),
            "lists": lists, "datasets": self.datasets, "stale": self.stale,
            "attributions": self.credits,
        })
    }
}

/// What may be read for a realm, and what is too old to be.
struct Readable {
    from: Vec<(&'static str, String)>,
    stale: Vec<&'static str>,
}

impl Datasets {
    /// The cache of [`Datasets::lookup`].
    #[tracing::instrument(level = "debug")]
    pub(crate) fn lookup_cache() -> LruOptions<(String, String), Arc<Known>> {
        LruOptions {
            title: Some("Risk dataset lookups".into()),
            description: Some(
                "What the active geolocation, ASN and IP-list datasets said \
                 about an address, per realm. An answer is used only while \
                 the versions it was read from are the ones in use."
                    .into(),
            ),
            owner: Some("risk/risk_datasets.ts".into()),
            lifetime: Some(
                "Until a dataset version is activated, or the bound drops \
                 it."
                .into(),
            ),
            bound: Some(format!(
                "Enforced: {MAX_CACHED_LOOKUPS} lookups, the least recently \
                 read dropped first."
            )),
            row_of: Some(Arc::new(|(address, realm)| {
                (Some(realm.clone()), format!("{address} in realm {realm}"))
            })),
            ..LruOptions::new("risk.dataset-lookups", || MAX_CACHED_LOOKUPS)
        }
    }

    fn readable(&self, actives: &Actives, realm: &str) -> Readable {
        let mut out = Readable {
            from: Vec::new(),
            stale: Vec::new(),
        };
        for of in &DATASETS {
            if !(Datasets::is_place(of)
                || matches!(of.kind, Kind::Asn | Kind::IpList))
                || (of.per_realm && realm.is_empty())
            {
                continue;
            }
            let key = (within(of, realm).to_string(), of.id.to_string());
            let Some(active) = actives.get(&key) else {
                continue;
            };
            if self.is_stale(of, &active.version) {
                out.stale.push(of.id);
            } else {
                out.from.push((of.id, active.version.version.clone()));
            }
        }
        out
    }

    /// What is known of an address in a realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn lookup(
        &self,
        text: &str,
        realm: &str,
    ) -> Result<Arc<Known>, Refusal> {
        let actives = self.actives().await?;
        let readable = self.readable(&actives, realm);
        let key = (text.to_string(), realm.to_string());
        if let Some(held) = self.lookups.get(&key) {
            if held.from == readable.from && held.stale == readable.stale {
                return Ok(held);
            }
        }
        let mut out = Known {
            address: text.to_string(),
            prefix: prefix(text),
            stale: readable.stale,
            from: readable.from,
            ..Known::default()
        };
        // What is no address is nobody's, and is not worth remembering.
        let Some(at) = address(text) else {
            return Ok(Arc::new(out));
        };
        let tables = self.store.datasets();
        for (id, version) in out.from.clone() {
            let Some(of) = DATASETS.iter().find(|d| d.id == id) else {
                continue;
            };
            // The country's dataset is asked where the city's knew nothing.
            if Datasets::is_place(of) && out.geo.is_some() {
                continue;
            }
            let name = VersionName {
                realm: within(of, realm).to_string(),
                dataset: id.to_string(),
                version,
            };
            let row = tables.lookup_range(of.kind.rows(), &name, at).await;
            match row.map_err(Refusal::store)? {
                Some(RangeRow::Geo(row)) => out.geo = Some((id, row)),
                Some(RangeRow::Asn(row)) => out.asn = Some(row),
                Some(RangeRow::IpList(ListRow { category, .. })) => {
                    out.lists.push(Listed {
                        dataset: id,
                        category,
                    });
                }
                None => {}
            }
            out.datasets.insert(id.to_string(), name.version.into());
            let by = actives
                .get(&(name.realm, name.dataset))
                .and_then(|a| provider(&a.version.provider));
            let credit = by.and_then(|p| p.credit());
            let new = credit.filter(|c| !out.credits.contains(c));
            out.credits.extend(new);
        }
        let out = Arc::new(out);
        self.lookups.insert(key, out.clone());
        Ok(out)
    }
}

fn within<'a>(of: &Dataset, realm: &'a str) -> &'a str {
    if of.per_realm {
        realm
    } else {
        ""
    }
}
