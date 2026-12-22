// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whether paranoid PKI mode holds a purpose to its full checks
//! (`certificate_trust.ts`'s `inForce()`, `rowOn()` and `applies()`), and
//! the realm a question is asked in.
//!
//! Apart from the door because the revocation engine asks it too — a CRL's
//! signer is a certificate with a purpose — and the door asks the engine.

use std::future::Future;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::{SettingValue, Settings, WriteRule};
use sts_pki::path::accept;
use sts_pki::path::rules::RuleOptions;

use crate::{locked, purposes};

/// The realm asked about does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSuchRealm;

/// Whether paranoid PKI mode is in force, and what decided it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InForce {
    pub master: String,
    pub in_force: bool,
    pub decided_by: String,
}

/// The settings, the mode and the realms, as every rule here reads them.
pub struct Rules {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub realms: Arc<RealmRegistry>,
    announced: Mutex<Vec<String>>,
}

impl Rules {
    // Hot path: a constructor.
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        realms: Arc<RealmRegistry>,
    ) -> Rules {
        Rules {
            settings,
            mode,
            realms,
            announced: Mutex::new(Vec::new()),
        }
    }

    /// The realm meant: the ambient one where none is named.
    // Hot path: asked at every certificate.
    pub fn realm_id(&self, realm: Option<&str>) -> String {
        match realm {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => realm::current_id(),
        }
    }

    /// `inRealm()`: a question asked with a realm ambient.
    // Hot path: as `realm_id()`.
    pub fn within<R>(
        &self,
        realm: Option<&str>,
        ask: impl FnOnce() -> R,
    ) -> Result<R, NoSuchRealm> {
        let id = self.realm_id(realm);
        if id == realm::current_id() {
            return Ok(ask());
        }
        let held = self.realms.get(&id).ok_or(NoSuchRealm)?;
        Ok(realm::run_sync(held, ask))
    }

    /// The same for work that waits.
    // Hot path: as `realm_id()`.
    pub async fn within_async<F: Future>(
        &self,
        realm: &str,
        work: F,
    ) -> Result<F::Output, NoSuchRealm> {
        if realm.is_empty() || realm == realm::current_id() {
            return Ok(work.await);
        }
        let held = self.realms.get(realm).ok_or(NoSuchRealm)?;
        Ok(realm::run(held, work).await)
    }

    /// A setting as a realm has it; a realm that does not exist has the
    /// process's (`realms.run()` given an id nobody defined).
    // Hot path: as `realm_id()`.
    pub fn setting(&self, realm: &str, key: &str) -> SettingValue {
        let held = self
            .realms
            .get(realm)
            .unwrap_or_else(|| self.realms.default_realm());
        realm::run_sync(held, || self.settings.value_of(key))
    }

    /// `noSuchRealm()`.
    // Hot path: as `realm_id()`.
    pub fn missing(&self, realm: Option<&str>) -> bool {
        self.within(realm, || ()).is_err()
    }

    /// `inForce()`: `pki.paranoid`, whose `auto` is on in product mode. A
    /// realm that does not exist is held to everything.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn in_force(&self, realm: Option<&str>) -> InForce {
        self.within(realm, || {
            let master = self.master();
            if master == "on" || master == "off" {
                return InForce {
                    in_force: master == "on",
                    decided_by: format!("pki.paranoid={}", master),
                    master,
                };
            }
            let product = self.mode.enforces_paranoid_pki();
            InForce {
                master: "auto".to_string(),
                in_force: product,
                decided_by: format!(
                    "pki.paranoid=auto in {} mode",
                    if product { "product" } else { "development" }
                ),
            }
        })
        .unwrap_or_else(|_| InForce {
            master: "on".to_string(),
            in_force: true,
            decided_by: "no such realm".to_string(),
        })
    }

    fn master(&self) -> String {
        let held = self.settings.text_named("pki.paranoid");
        if held.is_empty() {
            "auto".to_string()
        } else {
            held
        }
    }

    /// `rowOn()`: whether the purpose's own setting leaves it in.
    // Hot path: as `realm_id()`.
    pub fn row_on(&self, purpose: &str, realm: Option<&str>) -> bool {
        let Some(row) = purposes::get(purpose) else {
            return true;
        };
        self.within(realm, || {
            self.settings.value_of(&row.setting) != SettingValue::Bool(false)
        })
        .unwrap_or(true)
    }

    /// `applies()`: whether the full checks hold for a purpose.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn applies(&self, purpose: &str, realm: Option<&str>) -> bool {
        let on = self.in_force(realm).in_force && self.row_on(purpose, realm);
        self.announce_if_off(purpose, realm);
        on
    }

    fn announce_if_off(&self, purpose: &str, realm: Option<&str>) {
        let setting = self.within(realm, || {
            if !self.mode.enforces_paranoid_pki() {
                return None;
            }
            if self.master() == "off" {
                return Some("pki.paranoid".to_string());
            }
            if self.row_on(purpose, None) {
                return None;
            }
            purposes::get(purpose).map(|row| row.setting.clone())
        });
        if let Ok(Some(setting)) = setting {
            self.announce(&setting);
        }
    }

    /// Says once per process that product mode is running without a check.
    fn announce(&self, setting: &str) {
        {
            let mut said = locked(&self.announced);
            if said.iter().any(|one| one == setting) {
                return;
            }
            said.push(setting.to_string());
        }
        tracing::warn!(
            "{}pki: {} is off in product mode, so that use case is not held to the checks of paranoid PKI mode. /admin/pki/trust draws it red. Said once per process.",
            tag(codes::STS_PKI_0239),
            setting
        );
    }

    /// `announcedSettings()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn announced(&self) -> Vec<String> {
        locked(&self.announced).clone()
    }

    /// The ambient realm's `pki.acceptedSignatureAlgorithms`, which every
    /// path rule asks first (#1368).
    // Hot path: as `realm_id()`.
    pub fn accepted_algorithms(&self) -> Vec<String> {
        let held = self.settings.value_of("pki.acceptedSignatureAlgorithms");
        match &held {
            SettingValue::List(rows) => rows.clone(),
            other => accept::parse_list(other.as_str()),
        }
    }

    /// The path rules with nothing asked beyond RFC 5280 and the accepted
    /// algorithms.
    // Hot path: as `realm_id()`.
    pub fn path_rules(&self) -> RuleOptions {
        RuleOptions {
            accepted_signature_algorithms: self.accepted_algorithms(),
            ..RuleOptions::default()
        }
    }
}

/// `writeRule()`: turning a check off in product mode is allowed, and said.
pub struct ParanoidWriteRule(pub Arc<Rules>);

impl WriteRule for ParanoidWriteRule {
    #[tracing::instrument(level = "debug", skip(self, parsed))]
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let off = match parsed {
            SettingValue::Bool(on) => !on,
            SettingValue::Text(text) => text == "off",
            _ => false,
        };
        if key.starts_with("pki.paranoid")
            && off
            && self.0.mode.enforces_paranoid_pki()
        {
            self.0.announce(key);
        }
        None
    }
}
