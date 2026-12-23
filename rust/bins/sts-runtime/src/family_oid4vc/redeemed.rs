// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Credential Offers as the token endpoint redeems them
//! (`vc_offers.ts`'s `checkTxCode()` and `spendPreAuthorizedCode()`): what
//! this family fills `TokenEndpoint::offers` with. It holds the stores and
//! not the family, which holds the token endpoint.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_oauth::token_endpoint::pre_authorized::{CredentialOffers, Offered};
use sts_oauth::token_endpoint::Awaited;
use sts_oid4vc::claims;
use sts_oid4vc::configs::config;
use sts_oid4vc::offers::{key_of, Offers};
use sts_oid4vc::ports::SystemRandom;
use sts_oid4vc::VcError;

use super::now_ms;
use super::stores::{Once, Stores};

pub struct Redeemed {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub stores: Arc<Stores>,
    pub once: Once,
}

fn failed(what: &str, why: &VcError) -> (ErrorCode, String) {
    tracing::error!(
        "{}openid4vc: {what} could not be done: {why}",
        sts_core::log::tag(codes::STS_VC_0051)
    );
    let said = "The issuer could not confirm this pre-authorized code is \
                unused; ask the issuer for a new Credential Offer.";
    (codes::STS_VC_0051, said.to_string())
}

impl Redeemed {
    async fn redeem_one(
        &self,
        code: &str,
        tx_code: &str,
    ) -> Result<Offered, (ErrorCode, String)> {
        let offers = Offers {
            settings: &*self.settings,
            store: &*self.stores,
            once: &self.once,
            random: &SystemRandom,
            // Nothing is made here, so nothing is stamped.
            stamp: &|value| value,
            verifies_credentials: self.mode.verifies_credentials(),
            now_ms: now_ms(),
        };
        let checked = offers.check_tx_code(code, Some(tx_code)).await;
        let checked = checked
            .map_err(|e| failed("the check of a Transaction Code", &e))?
            .map_err(|r| (r.code, r.description))?;
        let spent = offers.spend(checked).await;
        let spent = spent
            .map_err(|e| failed("the spending of a pre-authorized code", &e))?
            .map_err(|r| (r.code, r.description))?;
        let record = spent.record();
        let mut scopes: Vec<String> = Vec::new();
        for id in &record.configuration_ids {
            let scope = config(id).map_or("", |one| one.scope);
            if !scope.is_empty() && !scopes.iter().any(|s| s == scope) {
                scopes.push(scope.to_string());
            }
        }
        Ok(Offered {
            configurations: record.configuration_ids.clone(),
            scopes,
            user: record.user.clone(),
            session_id: record.session_id.clone(),
            with_tx_code: !record.tx_code_digest.is_empty(),
            deferred: record.deferred,
            signing_alg: record.signing_alg.clone(),
        })
    }
}

impl CredentialOffers for Redeemed {
    fn redeem<'a>(
        &'a self,
        code: &'a str,
        tx_code: &'a str,
    ) -> Awaited<'a, Result<Offered, (ErrorCode, String)>> {
        Box::pin(self.redeem_one(code, tx_code))
    }

    fn detail(&self, asked: &Json) -> Result<Json, String> {
        let named = &asked["credential_configuration_id"];
        let id = match named.as_str() {
            Some(id) if !id.is_empty() => id,
            _ => "IdentityCredential",
        };
        let Some(configuration) = config(id) else {
            return Err(format!(
                "credential_configuration_id \"{id}\" is not one this \
                 issuer offers."
            ));
        };
        let mut out = json!({ "type": "openid_credential",
                              "credential_configuration_id": id });
        let rows = claims::selected(&self.stores.selected());
        let advertised = claims::advertised(&rows, configuration.format);
        let wanted = claims::asked_for(&asked["claims"], &advertised, id)?;
        if !wanted.is_null() {
            out["claims"] = wanted;
        }
        Ok(out)
    }

    fn answered(&self, offered: &Offered, access_token: &str) {
        let key = match key_of(access_token) {
            Ok(key) => key,
            Err(e) => {
                failed("the note of an access token", &e);
                return;
            }
        };
        let now = now_ms();
        if offered.deferred {
            self.stores.deferred_tokens.set(&key, json!({ "at": now }));
        }
        if !offered.signing_alg.is_empty() {
            let row = json!({ "alg": offered.signing_alg, "at": now });
            self.stores.token_algs.set(&key, row);
        }
    }
}
