// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which store holds the datasets and which the history
//! (`RiskStore.setDriver()`, `failuresInDatabase()`): the deployment's
//! database where it has the tables, this process otherwise.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_store::risk::memory::MemoryRisk;
use sts_store::risk::RiskTables;
use sts_store::Driver;

/// The service's risk tables.
pub struct RiskStore {
    driver: Option<Arc<dyn Driver>>,
    memory: MemoryRisk,
    mode: String,
}

impl RiskStore {
    /// `mode` is the name of the store (`persistence.mode`); a driver with
    /// no risk tables is no driver here.
    #[tracing::instrument(level = "debug", skip(driver))]
    pub fn new(driver: Option<Arc<dyn Driver>>, mode: &str) -> RiskStore {
        RiskStore {
            driver: driver.filter(|d| d.risk().is_some()),
            memory: MemoryRisk::default(),
            mode: mode.to_string(),
        }
    }

    fn database(&self) -> Option<&dyn RiskTables> {
        self.driver.as_ref().and_then(|d| d.risk())
    }

    /// Whether every node reads the same datasets.
    // Hot path: no span.
    pub fn in_database(&self) -> bool {
        self.driver.is_some()
    }

    /// Where the datasets and the acceptances are.
    // Hot path (every lookup): no span.
    pub fn datasets(&self) -> &dyn RiskTables {
        self.database().unwrap_or(&self.memory)
    }

    /// Where the history is. It names people's addresses, so it reaches a
    /// database only sealed: with `sealing` false it stays in this process.
    // Hot path (every assessment): no span.
    pub fn history(&self, sealing: bool) -> &dyn RiskTables {
        match self.database() {
            Some(tables) if sealing => tables,
            _ => &self.memory,
        }
    }

    /// Drops what this process holds of a realm that is gone. A database's
    /// rows end by their age, as Node leaves them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_realm(&self, realm: &str) {
        self.memory.forget_realm(realm);
    }

    /// `describe()`, for the page and the API.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe(&self) -> Json {
        let database = self.in_database();
        let why = if database {
            format!(
                "The {} store holds every dataset version and the failure \
                 history in its sts_risk_* tables; every node reads the same \
                 rows.",
                self.mode
            )
        } else {
            format!(
                "The {} store has no risk tables, so datasets and the \
                 failure history are held in this process and are gone at \
                 the next restart. Postgres is where they are kept.",
                self.mode
            )
        };
        json!({ "mode": self.mode, "database": database, "why": why })
    }
}
