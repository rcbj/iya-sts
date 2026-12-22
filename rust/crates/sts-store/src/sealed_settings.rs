// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SECRET SETTING IS SEALED WHERE IT IS WRITTEN DOWN
//! (`persistence/sealed_settings.js`, #222): the ones that are secret and
//! may change while the service runs, so are ever saved. Sealed under the
//! `setting-secret` data key of the realm that set it (the default realm's
//! for the service's own), in the batch a flush sends and nowhere before:
//! the shadow compares values, and a sealed value is a fresh ciphertext
//! every time. Every reader of a setting sees plaintext, as it always did.
//!
//! * Where nothing durable seals (development, or a key that dies with the
//!   process), nothing is sealed.
//! * **A value that cannot be sealed is not written**, in the clear or at
//!   all (STS-KEYS-0245): the flush fails and is tried again.
//! * **A stored value that does not open is left out** (STS-STORE-0071), and
//!   the setting has its configured value until it is set again. The row
//!   stays in the store.
//!
//! No sentence here carries a value.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::secrets::is_encrypted_with_kek;

use crate::batch::FlushBatch;
use crate::keystore::DataKeys;

/// The label, and so the data key's class.
pub const LABEL: &str = "setting-secret";

/// `adoptDataKeysFor()`: how often the data-key rows are read for a key
/// another process made a moment ago, and the pause between two reads.
const ADOPT_TRIES: u32 = 3;
const ADOPT_PAUSE: Duration = Duration::from_millis(500);

/// `secretSettingKeys()`: whether a setting is sealed at rest.
// Hot path (every setting of every realm a flush carries): no span.
pub fn is_secret(key: &str) -> bool {
    sts_core::settings::row(key).is_some_and(|r| r.secret && r.runtime)
}

/// Seals and opens the settings of one process.
pub struct SealedSettings {
    keys: Arc<DataKeys>,
}

/// `sealMap()`, in place: every secret setting not sealed already handed to
/// `seal`, whose `None` refuses the whole map.
fn seal_secrets(
    map: &mut Map<String, Json>,
    seal: impl Fn(&str) -> Option<String>,
) -> Result<(), String> {
    for (key, value) in map.iter_mut() {
        let Json::String(text) = value else {
            continue;
        };
        if text.is_empty() || !is_secret(key) || is_encrypted_with_kek(text) {
            continue;
        }
        let Some(sealed) = seal(text) else {
            return Err(format!(
                "{}the secret setting {} was not saved: it could not be \
                 sealed; the stored value is unchanged",
                tag(codes::STS_KEYS_0245),
                key
            ));
        };
        *text = sealed;
    }
    Ok(())
}

impl SealedSettings {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(keys: Arc<DataKeys>) -> SealedSettings {
        SealedSettings { keys }
    }

    /// `sealing()`: a key-encryption key that outlives the process.
    fn sealing(&self) -> bool {
        self.keys.stores_deks() && self.keys.sealed()
    }

    fn seal_map(
        &self,
        map: &mut Map<String, Json>,
        realm: &str,
    ) -> Result<(), String> {
        seal_secrets(map, |text| self.keys.seal(text, LABEL, realm))
    }

    fn seal_row(&self, row: &mut Json, realm: &str) -> Result<(), String> {
        match row.get_mut("overrides").and_then(Json::as_object_mut) {
            Some(map) => self.seal_map(map, realm),
            None => Ok(()),
        }
    }

    /// `saveTogether()`'s half: the settings and the realms' overrides of
    /// one flush sealed, whole and delta both. The caller settles the data
    /// keys before it stores the batch, so no other process meets a value
    /// before its key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn seal_batch(&self, batch: &mut FlushBatch) -> Result<(), String> {
        if !self.sealing() {
            return Ok(());
        }
        if let Some(part) = batch.overrides.as_mut() {
            self.seal_map(&mut part.live, "")?;
            self.seal_map(&mut part.delta.set, "")?;
        }
        if let Some(part) = batch.realms.as_mut() {
            for row in &mut part.rows {
                let id = id_of(row);
                self.seal_row(row, &id)?;
            }
            for one in &mut part.delta.upserts {
                let id = id_of(&one.row);
                self.seal_row(&mut one.row, &id)?;
                self.seal_map(&mut one.set, &id)?;
            }
        }
        Ok(())
    }

    /// `openMap()`: every sealed value opened, whatever its key, and one
    /// that does not open left out.
    fn open_map(
        &self,
        map: Map<String, Json>,
        place: &str,
    ) -> Map<String, Json> {
        let mut out = Map::new();
        for (key, value) in map {
            let opened = match value.as_str() {
                Some(text) if is_encrypted_with_kek(text) => {
                    self.keys.open(text, LABEL)
                }
                _ => {
                    out.insert(key, value);
                    continue;
                }
            };
            match opened {
                Some(text) => {
                    out.insert(key, Json::String(text));
                }
                None => tracing::error!(
                    "{}persistence: the saved value of {} ({}) is sealed and \
                     did not open; it is ignored, and the setting has its \
                     configured value until it is set again.",
                    tag(codes::STS_STORE_0071),
                    key,
                    place
                ),
            }
        }
        out
    }

    /// `adoptDataKeysFor()`: the first secret a realm saves makes its data
    /// key, and another process first meets that key in the value itself.
    /// The key's row is committed first, so a fresh read finds it.
    async fn adopt_for(&self, maps: &[&Map<String, Json>]) {
        for n in 0..ADOPT_TRIES {
            let unheld = maps.iter().flat_map(|m| m.values()).any(|v| {
                v.as_str().is_some_and(|text| {
                    is_encrypted_with_kek(text) && self.keys.names_unheld(text)
                })
            });
            if !unheld {
                return;
            }
            if n > 0 {
                crate::commit::pause(ADOPT_PAUSE).await;
            }
            if let Err(e) = self.keys.load(false).await {
                tracing::debug!("the data keys could not be read again: {}", e);
            }
        }
    }

    /// `loadOverrides()`'s half: the service's settings as stored, opened.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn open_overrides(
        &self,
        saved: Map<String, Json>,
    ) -> Map<String, Json> {
        self.adopt_for(&[&saved]).await;
        self.open_map(saved, "the service settings")
    }

    /// `loadRealms()`'s half: the realm rows as stored, their overrides
    /// opened.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn open_realms(&self, mut rows: Vec<Json>) -> Vec<Json> {
        let maps: Vec<&Map<String, Json>> = rows
            .iter()
            .filter_map(|r| r.get("overrides").and_then(Json::as_object))
            .collect();
        self.adopt_for(&maps).await;
        for row in &mut rows {
            let place = format!("the realm \"{}\"", id_of(row));
            if let Some(map) =
                row.get_mut("overrides").and_then(Json::as_object_mut)
            {
                *map = self.open_map(std::mem::take(map), &place);
            }
        }
        rows
    }
}

fn id_of(row: &Json) -> String {
    row.get("id")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seal_that_fails_refuses_the_map_and_names_no_value() {
        let Json::Object(mut map) = serde_json::json!({
            "scim.maxResults": 77,
            "scim.digestPassword": "the-value-itself",
        }) else {
            unreachable!()
        };
        let why = seal_secrets(&mut map, |_| None).err().unwrap_or_default();
        assert!(why.contains("scim.digestPassword"), "{why}");
        assert!(why.contains(codes::STS_KEYS_0245.as_str()), "{why}");
        assert!(!why.contains("the-value-itself"), "{why}");
    }
}
