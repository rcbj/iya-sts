// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PASSKEY'S ATTESTATION IS HELD TO OUTSIDE ITSELF (#444): the FIDO
//! metadata and Google's Android status list, read from the datasets the
//! store holds (`risk_datasets.ts`: `lookupAuthenticatorBy()`,
//! `lookupAttestationSerials()`), and the chain's revocation
//! (`revocation_status.verdictFor()`).
//!
//! **A list that is missing or out of date decides nothing and says so; a
//! store or a revocation check that FAILS is an error, and the attestation
//! is refused on it.** Loading a dataset is not in this runtime: a store the
//! Node service loaded one into is read, and any other has none.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use serde_json::{json, Value as Json};
use sts_core::settings::Settings;
use sts_credentials::webauthn::metadata::AndroidStatusList;
use sts_credentials::webauthn::trust::{AndroidStatus, Metadata, Revocation};
use sts_store::driver::RiskModels;
use sts_store::persistence::Persistence;
use sts_trust::revocation::{Options, Presented};

const MDS: &str = "fido.mds3";
const ANDROID: &str = "android.attestation-status";
const HOUR_MS: f64 = 3_600_000.0;

/// The lists and the revocation door of this process.
pub struct PasskeyTrust {
    pub settings: Arc<Settings>,
    pub persistence: Arc<Persistence>,
    pub trust: Arc<crate::trust::Trust>,
}

/// The answer of a read asked for by code that cannot wait. What is ready
/// at once (a store that keeps none of it) costs the thread nothing.
fn waited<T>(work: impl Future<Output = T>) -> T {
    let mut work = pin!(work);
    let mut now = Context::from_waker(Waker::noop());
    if let Poll::Ready(done) = work.as_mut().poll(&mut now) {
        return done;
    }
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(work)
    })
}

impl PasskeyTrust {
    fn number(&self, key: &str) -> f64 {
        self.settings.value_of(key).as_int() as f64
    }

    fn models(
        &self,
        dataset: &str,
        kind: &str,
        keys: &[String],
    ) -> Result<Option<RiskModels>, String> {
        let Some(driver) = self.persistence.driver() else {
            return Ok(None);
        };
        waited(driver.risk_models(dataset, kind, keys))
            .map_err(|e| e.to_string())
    }
}

impl Metadata for PasskeyTrust {
    fn lookup_authenticator_by(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Option<Json>, String> {
        let wanted = key.to_lowercase();
        let zero = wanted.chars().all(|c| c == '0' || c == '-');
        if wanted.is_empty()
            || !["aaguid", "aaid", "acki"].contains(&kind)
            || kind == "aaguid" && zero
        {
            return Ok(None);
        }
        let Some(list) = self.models(MDS, kind, &[wanted])? else {
            return Ok(None);
        };
        let grace = self.number("risk.mdsStaleGraceDays") * 24.0 * HOUR_MS;
        Ok(listed(list, sts_core::time::now_ms_f64(), grace))
    }
}

/// What a BLOB says of the one model asked for. It says itself when the
/// next one is due; past that and the grace it says nothing.
// Hot path: no span.
fn listed(list: RiskModels, now: f64, grace: f64) -> Option<Json> {
    let due = list.next_update_at as f64;
    if due == 0.0 || now > due + grace {
        return None;
    }
    let model = list.rows.into_iter().next()?;
    Some(json!({ "model": model, "version": list.version }))
}

impl AndroidStatus for PasskeyTrust {
    fn lookup_attestation_serials(
        &self,
        serials: &[String],
    ) -> Result<Json, String> {
        let keys: Vec<String> = serials
            .iter()
            .map(|one| AndroidStatusList::serial_key(one))
            .filter(|key| !key.is_empty())
            .collect();
        let list = self.models(ANDROID, "android-serial", &keys)?;
        let limit = self.number("devices.androidStatusStaleHours") * HOUR_MS;
        Ok(android(list, sts_core::time::now_ms_f64(), limit))
    }
}

/// What Google's list says of the serials asked for: nothing, and why,
/// where there is none or it is older than `limit`.
// Hot path: no span.
fn android(list: Option<RiskModels>, now: f64, limit: f64) -> Json {
    let unchecked = |version: &str, why: String| json!({ "checked": false, "version": version, "hits": [], "why": why });
    let Some(list) = list else {
        return unchecked(
            "",
            "no Android attestation status list is loaded".into(),
        );
    };
    if limit > 0.0 && now - list.published_at as f64 > limit {
        return unchecked(
            &list.version,
            format!(
                "the Android attestation status list {} is stale \
                 (devices.androidStatusStaleHours)",
                list.version
            ),
        );
    }
    let hit = |row: &Json| {
        json!({ "serial": row["key"], "status": row["latestStatus"],
                "reason": row["statusReports"][0]["reason"]
                    .as_str().unwrap_or(""),
                "compromised": row["compromised"] })
    };
    let hits: Vec<Json> = list.rows.iter().map(hit).collect();
    json!({ "checked": true, "version": list.version, "hits": hits,
            "why": "" })
}

impl Revocation for PasskeyTrust {
    fn verdict_for(
        &self,
        leaf_pem: &str,
        chain_pems: &[String],
    ) -> Result<Json, String> {
        let der = |pem: &String| {
            sts_pki::listener::der_of_pem(pem).map_err(|e| {
                format!("a certificate of the chain could not be read: {e}")
            })
        };
        let presented = Presented {
            leaf: der(&leaf_pem.to_string())?,
            chain: chain_pems.iter().map(der).collect::<Result<_, _>>()?,
            verified: true,
        };
        let revocation = self.trust.door.revocation();
        let asked = Options::default();
        waited(revocation.verdict_for(&presented, &asked))
            .map_err(|fault| fault.why)
            .and_then(|v| serde_json::to_value(v).map_err(|e| e.to_string()))
    }
}

#[cfg(test)]
#[path = "passkey_trust_tests.rs"]
mod tests;
