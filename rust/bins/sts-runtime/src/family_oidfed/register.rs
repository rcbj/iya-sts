// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM'S FEDERATION REGISTER IN THE EMBEDDED DIRECTORY
//! (`oidfed/oidfed_store.ts` over `ldap/ldap_server.js`): one entry
//! `cn=<kind and digest>,ou=oidfed,<base>` for each thing a realm knows as a
//! federation entity.
//!
//! It is read and written in the live directory itself, never through the
//! registers' copy: a realm's creation is recorded in ANOTHER realm's
//! register while the management request that makes it holds that copy.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, Realm, RealmRegistry};
use sts_core::settings::Settings;
use sts_directory::{Directory, LiveIndex};
use sts_oidfed::store::{Change, Held, Kind, Row, Snapshot, What};
use sts_store::model::StoredEntry;
use sts_store::persistence::{LiveDirectory, MemoryDirectory, Persistence};

const CONTAINER: &str = "ou=oidfed";
const ORIGIN: &str = "oidfed";
/// How often an entry somebody else changed meanwhile is read again.
const TRIES: usize = 8;

pub struct Register {
    pub live: Arc<MemoryDirectory>,
    pub index: Arc<LiveIndex>,
    pub persistence: Arc<Persistence>,
    pub registry: Arc<RealmRegistry>,
    pub settings: Arc<Settings>,
}

/// `OidfedStore.timeOf()`: a generalized time in milliseconds, or 0.
fn time_of(entry: &StoredEntry, name: &str) -> f64 {
    let text = entry.attributes.get(name).and_then(|all| all.first());
    text.and_then(|text| text.get(..14))
        .and_then(|text| {
            chrono::NaiveDateTime::parse_from_str(text, "%Y%m%d%H%M%S").ok()
        })
        .map_or(0.0, |at| at.and_utc().timestamp_millis() as f64)
}

fn now() -> String {
    chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string()
}

impl Register {
    /// The realm of an id, and its base DN. A realm that is gone has none.
    fn realm(&self, id: &str) -> Option<(Arc<Realm>, String)> {
        let one = self.registry.get(id)?;
        let base = self.registry.base_dn_of(&one);
        Some((one, base))
    }

    /// A realm's register as it stands.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn read(&self, id: &str) -> Snapshot {
        let Some((_, base)) = self.realm(id) else {
            return Snapshot::default();
        };
        let suffix = format!(",{CONTAINER},{base}").to_lowercase();
        let rows: Vec<Arc<StoredEntry>> = self
            .live
            .rows_of(id)
            .into_iter()
            .filter(|(key, _)| key.ends_with(&suffix))
            .map(|(_, entry)| entry)
            .collect();
        let read: Vec<_> = rows
            .iter()
            .map(|entry| {
                let entry = entry.clone();
                move |name: &str| {
                    entry.attributes.get(name).cloned().unwrap_or_default()
                }
            })
            .collect();
        Snapshot::of(rows.iter().zip(&read).map(|(entry, values)| {
            let first = entry.dn.split(',').next().unwrap_or("");
            Held {
                cn: first.split_once('=').map_or("", |(_, cn)| cn),
                values,
                created_ms: time_of(entry, "createtimestamp"),
                updated_ms: time_of(entry, "modifytimestamp"),
            }
        }))
    }

    /// Makes the changes, in the realm each names or in `ambient`.
    #[tracing::instrument(level = "debug", skip(self, changes))]
    pub fn apply(
        &self,
        ambient: &str,
        changes: &[Change],
    ) -> Result<(), String> {
        for change in changes {
            let id = change.realm.as_deref().unwrap_or(ambient);
            let Some((one, base)) = self.realm(id) else {
                return Err(format!("there is no realm \"{id}\""));
            };
            match &change.what {
                What::Put(row) => {
                    self.put(&one, &base, &row.cn, |_| Some(row.clone()))?
                }
                What::Event {
                    key,
                    entity_id,
                    value,
                } => {
                    let cn = Kind::Events.cn_of(key);
                    self.put(&one, &base, &cn, |held| {
                        let held = held
                            .and_then(|e| e.attributes.get("stsoidfedevent"))
                            .map_or(&[][..], Vec::as_slice);
                        Some(Row::events(key, entity_id, held, value))
                    })?;
                }
                What::Remove { cn } => self.remove(&one, &base, cn),
            }
        }
        Ok(())
    }

    /// The realm's key table, replaced by what `next` makes of the rows
    /// held: `None` leaves them. Whether it was replaced.
    #[tracing::instrument(level = "debug", skip(self, next))]
    pub fn change_keys(
        &self,
        id: &str,
        mut next: impl FnMut(&[Json]) -> Option<Row>,
    ) -> Result<bool, String> {
        let Some((one, base)) = self.realm(id) else {
            return Err(format!("there is no realm \"{id}\""));
        };
        let mut changed = false;
        self.put(&one, &base, &Kind::Keys.cn_of(""), |held| {
            let rows: Vec<Json> = held
                .and_then(|e| e.attributes.get("stsoidfedkeys"))
                .into_iter()
                .flatten()
                .filter_map(|row| serde_json::from_str(row).ok())
                .collect();
            let row = next(&rows);
            changed = row.is_some();
            row
        })?;
        Ok(changed)
    }

    /// The entry a realm's key table is on.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn keys_entry(&self, id: &str) -> Option<Arc<StoredEntry>> {
        let (one, base) = self.realm(id)?;
        let dn = Register::dn_of(&Kind::Keys.cn_of(""), &base);
        self.live.row(&one.id, &dn.to_lowercase())
    }

    /// Makes that entry `was` again, or none, while it is still `now`;
    /// whether it did.
    #[tracing::instrument(level = "debug", skip(self, now, was))]
    pub fn put_back_keys(
        &self,
        id: &str,
        now: Option<&StoredEntry>,
        was: Option<&StoredEntry>,
    ) -> bool {
        let Some((one, base)) = self.realm(id) else {
            return false;
        };
        let dn = Register::dn_of(&Kind::Keys.cn_of(""), &base);
        let key = dn.to_lowercase();
        let done = self.live.swap_entry(&one.id, &key, now, was.cloned());
        if done {
            self.persistence.directory_changed(Some(&key));
        }
        done
    }

    fn dn_of(cn: &str, base: &str) -> String {
        format!("cn={cn},{CONTAINER},{base}")
    }

    fn put(
        &self,
        one: &Realm,
        base: &str,
        cn: &str,
        mut next: impl FnMut(Option<&StoredEntry>) -> Option<Row>,
    ) -> Result<(), String> {
        let dn = Register::dn_of(cn, base);
        let key = dn.to_lowercase();
        for _ in 0..TRIES {
            let held = self.live.row(&one.id, &key);
            let Some(row) = next(held.as_deref()) else {
                return Ok(());
            };
            if held.is_none() {
                self.room_for(&dn)?;
            }
            let entry = self.made(one, base, &dn, held.as_deref(), &row)?;
            let wrote = self.live.swap_entry(
                &one.id,
                &key,
                held.as_deref(),
                Some(entry),
            );
            if wrote {
                self.persistence.directory_changed(Some(&key));
                return Ok(());
            }
        }
        Err(format!("{dn} went on changing, so it was not written"))
    }

    fn room_for(&self, dn: &str) -> Result<(), String> {
        let max = self.settings.value_of("ldap.maxEntries").as_int();
        let all = self.registry.list();
        let held: usize = all.iter().map(|r| self.index.count(&r.id)).sum();
        if i64::try_from(held).unwrap_or(i64::MAX) < max {
            return Ok(());
        }
        tracing::warn!(
            "{}ldap: not creating {dn}; the directory holds its maximum of \
             {max} entries.",
            tag(codes::STS_LDAP_0007)
        );
        Err(format!("the directory holds its maximum of {max} entries"))
    }

    /// The entry, whole, by the directory's own rules: its `entryUUID` and
    /// when it was made are kept.
    fn made(
        &self,
        one: &Realm,
        base: &str,
        dn: &str,
        held: Option<&StoredEntry>,
        row: &Row,
    ) -> Result<StoredEntry, String> {
        let domain = self.settings.value_of("global.domain");
        let mut tree =
            Directory::new(&realm::base_dn_of_domain(domain.as_str()));
        let mut at = 0;
        if !one.is_default() {
            tree.add_realm(&one.id, base);
            let found = tree.realms().iter().position(|t| t.id == one.id);
            at = found.ok_or("the realm has no directory")?;
        }
        if let Some(held) = held {
            tree.restore(&one.id, vec![held.clone()]);
        }
        let values: Vec<(String, Vec<String>)> = row
            .attributes
            .iter()
            .map(|(name, values)| (name.to_lowercase(), values.clone()))
            .collect();
        let origin = held.and_then(|e| e.origin.as_deref()).unwrap_or(ORIGIN);
        let key = tree
            .put_entry(at, dn, &values, Some(origin), None)
            .map_err(|e| {
                tracing::warn!(
                    "{}ldap: refused to store {dn}: {}",
                    tag(e.code.unwrap_or(codes::STS_LDAP_0008)),
                    e.message
                );
                e.message
            })?;
        let mut entry = tree
            .get(at, &key)
            .cloned()
            .ok_or_else(|| format!("{dn} was not stored"))?;
        let stamp = now();
        let created = held
            .and_then(|e| e.attributes.get("createtimestamp"))
            .and_then(|all| all.first().cloned())
            .unwrap_or_else(|| stamp.clone());
        entry.created_at = Some(created.clone());
        entry.modified_at = Some(stamp.clone());
        let mut stamped = |name: &str, value: String| {
            entry.attributes.insert(name.to_string(), vec![value]);
        };
        stamped("createtimestamp", created);
        stamped("modifytimestamp", stamp);
        Ok(entry)
    }

    fn remove(&self, one: &Realm, base: &str, cn: &str) {
        let dn = Register::dn_of(cn, base);
        let key = dn.to_lowercase();
        if self.live.row(&one.id, &key).is_none() {
            return;
        }
        self.live.apply_entry(&one.id, &key, None);
        self.persistence.directory_changed(Some(&key));
    }
}
