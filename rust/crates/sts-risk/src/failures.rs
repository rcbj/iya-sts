// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! EVERY REFUSED PASSWORD, ATTRIBUTED (`risk/risk_failures.ts`): recorded
//! once, where every door meets, so that one account tried from many
//! networks and one network trying many accounts are both seen.
//!
//! **What is kept**: the person, or a keyed digest of a name that is
//! nobody's, and never the name, since people type a password there; the
//! network; and the address only where it can be sealed. Without a key the
//! rows stay in this process.
//!
//! Two doors here refused nothing, or not a password
//! ([`TOTP_REPLAY_DOOR`], [`FEDERATED_SIGNUP_DOOR`]), and are counted apart.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_core::{realm, unit};
use sts_store::risk::{
    address::prefix, FailureFilter, FailureRow, History, HistoryTables,
};

use crate::datasets::Datasets;
use crate::engine::{
    fingerprint, network_or_none, not_password_doors, FEDERATED_SIGNUP_DOOR,
    TOTP_REPLAY_DOOR,
};
use crate::properties::{DAY_MS, PURGE_BATCH};
use crate::refusal::Refusal;
use crate::store::RiskStore;

/// The service, as the register asks it.
pub trait FailurePorts: Send + Sync {
    fn now_ms(&self) -> i64;
    fn sealed(&self) -> bool;
    fn keyed_digest(&self, label: &str, text: &str) -> Option<String>;
    fn seal_address(&self, address: &str) -> String;
    /// The subject of a name that is somebody's; empty for nobody's.
    fn subject_of(&self, name: &str) -> String;
    fn name_of(&self, subject: &str) -> String;
    /// Whether a person could be told by e-mail now.
    fn tells_refusals(&self) -> bool;
    fn refused_attempts(
        &self,
        name: &str,
        count: i64,
        minutes: i64,
    ) -> Result<(), String>;
}

/// The register of refusals.
pub struct Failures {
    settings: Arc<Settings>,
    store: Arc<RiskStore>,
    datasets: Arc<Datasets>,
    ports: Arc<dyn FailurePorts>,
}

impl Failures {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        store: Arc<RiskStore>,
        datasets: Arc<Datasets>,
        ports: Arc<dyn FailurePorts>,
    ) -> Arc<Failures> {
        Arc::new(Failures {
            settings,
            store,
            datasets,
            ports,
        })
    }

    fn recording(&self) -> bool {
        self.settings.value_of("risk.recordFailures").as_bool()
    }

    fn history(&self) -> &dyn HistoryTables {
        self.store.history(self.ports.sealed())
    }

    /// `recordFailure(name, door, code)`, in the ambient realm: written in
    /// the background, outside the unit of the attempt, which is refused
    /// whatever becomes of its record.
    #[tracing::instrument(level = "debug", skip(self, name, address))]
    pub fn record(
        self: &Arc<Self>,
        name: &str,
        door: &str,
        code: Option<ErrorCode>,
        address: &str,
    ) {
        if !self.recording() {
            return;
        }
        let register = self.clone();
        let (name, door) = (name.trim().to_string(), door.to_string());
        let address = address.to_string();
        let at = self.ports.now_ms();
        unit::background(
            "the record of a refusal outlives what was refused",
            realm::run(realm::current(), async move {
                let done = register.write(&name, &door, code, &address, at);
                if let Err(e) = done.await {
                    tracing::warn!(
                        "{}risk: a refused password at {door} could not be \
                         recorded: {}. The refusal stands.",
                        tag(codes::STS_RISK_0010),
                        e.why
                    );
                }
            }),
        );
    }

    /// What [`Failures::record`] does, waited for.
    #[tracing::instrument(level = "debug", skip(self, name, address))]
    pub async fn write(
        &self,
        name: &str,
        door: &str,
        code: Option<ErrorCode>,
        address: &str,
        at: i64,
    ) -> Result<(), Refusal> {
        let realm = realm::current_id();
        let sealing = self.ports.sealed();
        let typed = name.to_lowercase();
        let subject = if typed.is_empty() {
            String::new()
        } else {
            self.ports.subject_of(name)
        };
        let name_hmac = if subject.is_empty() && !typed.is_empty() {
            let keyed = sealing
                .then(|| self.ports.keyed_digest("risk-name", &typed))
                .flatten();
            // Without a key the row stays in this process.
            keyed
                .filter(|digest| !digest.is_empty())
                .unwrap_or_else(|| fingerprint(&format!("risk-name:{typed}")))
        } else {
            String::new()
        };
        let known = self.datasets.lookup(address, &realm).await;
        let asn = known
            .inspect_err(|e| tracing::debug!("risk: no network: {}", e.why))
            .ok()
            .and_then(|known| known.asn.as_ref().map(|row| row.asn))
            .unwrap_or(0);
        let row = FailureRow {
            realm: realm.clone(),
            at,
            door: match door {
                "" => "unstated",
                door => door,
            }
            .to_string(),
            subject: subject.clone(),
            name_hmac,
            address_sealed: if sealing && !address.is_empty() {
                self.ports.seal_address(address)
            } else {
                String::new()
            },
            address_prefix: network_or_none(&prefix(address)),
            asn,
            error_code: code.unwrap_or(codes::STS_AUTHN_0054).to_string(),
            ..FailureRow::default()
        };
        let kept = self.history().record_failure(&row).await;
        kept.map_err(Refusal::store)?;
        self.note_run(&realm, &subject, door).await;
        Ok(())
    }

    /// `noteRun()`: a run of refused passwords is told to the person, at
    /// the count the sign-in limit itself stops at.
    async fn note_run(&self, realm: &str, subject: &str, door: &str) {
        let told = self.settings.value_of("mail.signInAlerts").as_bool();
        if subject.is_empty()
            || [TOTP_REPLAY_DOOR, FEDERATED_SIGNUP_DOOR].contains(&door)
            || !told
            || !self.ports.tells_refusals()
        {
            return;
        }
        let number = |key: &str| self.settings.value_of(key).as_int();
        let window = number("security.rateLimitWindowS");
        let filter = FailureFilter {
            since: self.ports.now_ms() - window * 1000,
            subject: subject.to_string(),
            exclude_doors: not_password_doors(),
            limit: 1,
            ..FailureFilter::default()
        };
        let total = match self.history().list_failures(realm, &filter).await {
            Ok(found) => found.total,
            Err(e) => {
                tracing::debug!("risk: refusals not counted: {}", e.message);
                return;
            }
        };
        if total < number("security.rateLimitPerIdentity") {
            return;
        }
        let name = self.ports.name_of(subject);
        if name.is_empty() {
            return;
        }
        let minutes = window.saturating_add(59) / 60;
        if let Err(e) = self.ports.refused_attempts(&name, total, minutes) {
            tracing::debug!("risk: a person was not told: {e}");
        }
    }

    /// `list()`: a page of the ambient realm's refusals since a moment:
    /// `{ total, rows }`, with a network and never an address.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn list(
        &self,
        since: i64,
        limit: i64,
        offset: i64,
    ) -> Result<(i64, Vec<Json>), Refusal> {
        let filter = FailureFilter {
            since,
            limit,
            offset,
            ..FailureFilter::default()
        };
        let realm = realm::current_id();
        let found = self.history().list_failures(&realm, &filter).await;
        let found = found.map_err(Refusal::store)?;
        let rows = found.rows.into_iter().map(|row| {
            let name = if row.subject.is_empty() {
                let short: String = row.name_hmac.chars().take(12).collect();
                format!("digest {short}")
            } else {
                String::new()
            };
            json!({ "id": row.id, "at": row.at, "door": row.door,
                    "subject": row.subject, "name": name,
                    "prefix": row.address_prefix, "asn": row.asn,
                    "errorCode": row.error_code })
        });
        Ok((found.total, rows.collect()))
    }

    /// `purge()`: the refusals past `risk.failureRetentionDays`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn purge(&self) -> Result<u64, Refusal> {
        let days = self.settings.value_of("risk.failureRetentionDays");
        let before = self.ports.now_ms() - days.as_int() * DAY_MS;
        let mut total = 0;
        loop {
            let gone = self
                .history()
                .purge_history(History::Failures, before, PURGE_BATCH)
                .await
                .map_err(Refusal::store)?;
            total += gone;
            if gone < PURGE_BATCH.unsigned_abs() {
                return Ok(total);
            }
        }
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn describe(&self) -> Json {
        let database = self.store.in_database() && self.ports.sealed();
        let why = if database {
            "Held in the database, the address sealed under the \
             key-encryption key."
        } else if self.store.in_database() {
            "Held in this process: there is no key-encryption key to seal an \
             address under, so nothing personal is written to the database."
        } else {
            "Held in this process: the store has no risk tables."
        };
        json!({ "recording": self.recording(), "database": database,
                "why": why })
    }
}
