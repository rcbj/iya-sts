// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the user portal does with this family's stores: a Credential Offer
//! made (`vc_offers.ts`'s `makeOffer()`), and a person's own credentials
//! listed and taken back. It holds the stores and not the family, which
//! holds what the portal is handed it through.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::mode::Mode as Running;
use sts_core::settings::Settings;
use sts_oid4vc::algorithms::Algorithms;
use sts_oid4vc::issued::Issued;
use sts_oid4vc::offers::{Ask, Made, Mode, Offers};
use sts_oid4vc::ports::SystemRandom;
use sts_oid4vc::status::Statuses;
use sts_oid4vc::VcResult;

use super::now_ms;
use super::ports::{ByStatus, Issues};
use super::stores::{Once, Stores};

pub struct Wallet {
    pub(super) settings: Arc<Settings>,
    pub(super) mode: Arc<Running>,
    pub(super) stores: Arc<Stores>,
    pub(super) once: Once,
    pub(super) algorithms: Algorithms,
    pub(super) issues: Issues,
}

impl Wallet {
    fn offers(&self) -> Offers<'_> {
        Offers {
            settings: &*self.settings,
            store: &*self.stores,
            once: &self.once,
            random: &SystemRandom,
            // One cell: there is no other to name.
            stamp: &|value| value,
            verifies_credentials: self.mode.verifies_credentials(),
            now_ms: now_ms(),
        }
    }

    /// `offerTtlMs()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ttl_ms(&self) -> i64 {
        self.offers().ttl_ms()
    }

    /// `configuredWalletUrl()`: where the wallet takes an offer, or ''.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn url(&self) -> String {
        let text = |key: &str| self.settings.value_of(key).as_str().to_string();
        let at = text("oid4vci.walletUrl");
        match at.trim_end_matches('/') {
            "" => String::new(),
            at => format!("{at}{}", text("oid4vci.walletIssuancePath")),
        }
    }

    /// `vciSigningAlgsFor()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signing_algs(&self, id: &str) -> Vec<String> {
        sts_oid4vc::configs::signing_algs(&self.algorithms, id)
    }

    /// `makeOffer()`, by reference and by value.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn make(
        &self,
        base: &str,
        id: &str,
        mode: Mode,
        user: Json,
        signing_alg: &str,
        session_id: &str,
    ) -> VcResult<Made> {
        let ask = Ask {
            configuration_ids: &[id.to_string()],
            mode,
            user,
            signing_alg,
            session_id,
        };
        self.offers().make(base, &ask, &self.url(), true)
    }

    /// The register of what was issued, for one reading or one change.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issued<T>(&self, work: impl FnOnce(&Issued<'_>) -> T) -> T {
        let withdrawn = ByStatus(
            Statuses {
                settings: &*self.settings,
                entries: &*self.stores,
                artifacts: &self.issues,
                now_ms: now_ms(),
            },
            &self.issues.0,
        );
        work(&Issued {
            store: &*self.stores,
            withdrawn: &withdrawn,
            now_ms: now_ms(),
        })
    }
}
