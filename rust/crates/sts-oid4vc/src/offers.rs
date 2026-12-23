// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_offers.ts`: Credential Offers, and the pre-authorized codes and
//! Transaction Codes some carry.
//!
//! EVERY VALUE HANDED OUT IS KEPT AS ITS DIGEST. A store is given
//! [`key_of`] and a record, never the offer's id, the `issuer_state` or the
//! code; the Transaction Code's own digest is in the record.
//!
//! A CODE IS REDEEMED ONCE. [`Offers::check_tx_code`] answers the one value
//! [`Offers::spend`] takes, and `spend` is a single atomic claim: of any
//! number of requests that saw the code unused, one is answered a
//! [`Redeemed`].

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::secrets::{constant_time_equals, credential_digest};
use sts_oauth::js::encode_uri_component;

use crate::js;
use crate::ports::{Claimed, OneTimeValues, Randomness, Settings};
use crate::properties::{CLAIM_SKEW_MS, OFFER_TTL_MS};
use crate::VcResult;

/// The scope of the claim that spends a pre-authorized code: only who won it
/// takes the row out (`StoreSpec::spent_by`).
pub const CODE_CLAIM: &str = "oid4vci.pre-authorized-code";

pub const PRE_AUTHORIZED_GRANT: &str =
    "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/// `DigestKeyedStore.keyOf()`: what a store is keyed by.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_of(presented: &str) -> VcResult<String> {
    Ok(credential_digest(presented)?)
}

/// `helpers.randomId(bytes)`.
#[tracing::instrument(level = "debug", skip(random))]
pub fn random_id(random: &dyn Randomness, bytes: usize) -> VcResult<String> {
    Ok(sts_crypto::b64::encode(&random.bytes(bytes)?))
}

/// An offer passed by reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferRecord {
    pub offer: Json,
    #[serde(rename = "expires")]
    pub expires_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuerState {
    pub configuration_ids: Vec<String>,
    #[serde(rename = "expires")]
    pub expires_ms: i64,
}

/// What a pre-authorized code stands for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreAuthorized {
    pub configuration_ids: Vec<String>,
    /// Empty for a code that needs none.
    pub tx_code_digest: String,
    pub tx_code_failures: i64,
    /// The person the credential will be about.
    pub user: Json,
    /// Whether the credential is collected later.
    pub deferred: bool,
    /// What a portal chose to sign it with, or empty.
    pub signing_alg: String,
    /// The session it was made in, whose sign-out discards it.
    pub session_id: String,
    #[serde(rename = "expires")]
    pub expires_ms: i64,
}

/// The realm's offers, keyed by [`key_of`]. A write is a private write of
/// the caller's unit of work: nothing here reads one back.
pub trait OfferStore: Send + Sync {
    fn put_offer(&self, key: &str, record: OfferRecord);
    fn offer(&self, key: &str) -> Option<OfferRecord>;
    fn put_issuer_state(&self, key: &str, record: IssuerState);
    fn put_code(&self, key: &str, record: PreAuthorized);
    fn code(&self, key: &str) -> Option<PreAuthorized>;
    fn remove_code(&self, key: &str);
    /// The same for a code past its life, which is no unit's of work:
    /// two that find it expired do not refuse each other.
    fn expire_code(&self, key: &str);
}

/// How the wallet will get the credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// By the authorization code flow, in this browser.
    SameDevice,
    CrossDevice,
    Deferred,
}

/// The grant an offer carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Grant {
    AuthorizationCode {
        issuer_state: String,
    },
    /// The Transaction Code is shown to the person and is not in the offer.
    PreAuthorized {
        code: String,
        tx_code: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Built {
    pub offer: Json,
    pub grant: Grant,
    pub expires_ms: i64,
}

/// An offer as a link: its query, and the two URLs that carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub query: String,
    pub offer_uri: String,
    /// At the wallet named, or empty.
    pub wallet_url: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Made {
    pub built: Built,
    pub by_value: Link,
    /// The link, and the `credential_offer_uri` in it.
    pub by_reference: Option<(Link, String)>,
}

/// What an offer is made for.
pub struct Ask<'a> {
    pub configuration_ids: &'a [String],
    pub mode: Mode,
    pub user: Json,
    pub signing_alg: &'a str,
    pub session_id: &'a str,
}

/// A refusal of the token endpoint's: `invalid_grant`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRefusal {
    pub description: String,
    pub code: ErrorCode,
}

fn refuse<T>(
    code: ErrorCode,
    description: impl Into<String>,
) -> Result<T, GrantRefusal> {
    Err(GrantRefusal {
        description: description.into(),
        code,
    })
}

/// A live code whose Transaction Code was right, or that needs none. Only
/// [`Offers::check_tx_code`] makes one.
#[derive(Debug)]
pub struct Checked {
    code: String,
    record: PreAuthorized,
}

/// A code that was redeemed, by this request and no other.
#[derive(Debug, PartialEq)]
pub struct Redeemed {
    record: PreAuthorized,
}

impl Redeemed {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn record(&self) -> &PreAuthorized {
        &self.record
    }
}

/// `VcOffers`, over the ambient realm.
pub struct Offers<'a> {
    pub settings: &'a dyn Settings,
    pub store: &'a dyn OfferStore,
    pub once: &'a dyn OneTimeValues,
    pub random: &'a dyn Randomness,
    /// `cellLocator.stamp()`: marks a value with the cell that holds it.
    pub stamp: &'a (dyn Fn(String) -> String + Send + Sync),
    /// `mode.verifiesCredentials()`.
    pub verifies_credentials: bool,
    pub now_ms: i64,
}

impl Offers<'_> {
    /// `offerTtlMs()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ttl_ms(&self) -> i64 {
        match self.settings.number("oid4vci.offerTtlS") {
            seconds if seconds > 0 => seconds.saturating_mul(1000),
            _ => OFFER_TTL_MS,
        }
    }

    /// `newTxCode()`: digits, the first of them not zero.
    fn new_tx_code(&self) -> VcResult<String> {
        let digits = match self.settings.number("oid4vci.txCodeLength") {
            // The settings table stops well short of the ceiling.
            digits if digits >= 4 => digits.min(18) as u32,
            _ => 5,
        };
        let low = 10u64.pow(digits - 1);
        Ok(self.random.integer(low, low * 10)?.to_string())
    }

    /// `buildCredentialOffer()`.
    #[tracing::instrument(level = "debug", skip_all, fields(mode = ?ask.mode))]
    pub fn build(&self, base: &str, ask: &Ask) -> VcResult<Built> {
        let expires_ms = self.now_ms + self.ttl_ms();
        let configuration_ids = ask.configuration_ids.to_vec();
        let mut grants = Map::new();
        let grant = if ask.mode == Mode::SameDevice {
            let issuer_state = random_id(self.random, 18)?;
            self.store.put_issuer_state(
                &key_of(&issuer_state)?,
                IssuerState {
                    configuration_ids,
                    expires_ms,
                },
            );
            grants.insert(
                "authorization_code".to_string(),
                json!({ "issuer_state": issuer_state }),
            );
            Grant::AuthorizationCode { issuer_state }
        } else {
            let code = (self.stamp)(random_id(self.random, 24)?);
            let tx_code = self.new_tx_code()?;
            self.store.put_code(
                &key_of(&code)?,
                PreAuthorized {
                    configuration_ids,
                    tx_code_digest: key_of(&tx_code)?,
                    tx_code_failures: 0,
                    user: ask.user.clone(),
                    deferred: ask.mode == Mode::Deferred,
                    signing_alg: ask.signing_alg.to_string(),
                    session_id: ask.session_id.to_string(),
                    expires_ms,
                },
            );
            grants.insert(
                PRE_AUTHORIZED_GRANT.to_string(),
                json!({
                    "pre-authorized_code": code,
                    "tx_code": {
                        "input_mode": "numeric",
                        "length": tx_code.len(),
                        "description": format!(
                            "Type the {}-digit code shown by the issuer.",
                            tx_code.len()
                        ),
                    },
                }),
            );
            Grant::PreAuthorized { code, tx_code }
        };
        let offer = json!({
            "credential_issuer": base,
            "credential_configuration_ids": ask.configuration_ids,
            "grants": grants,
        });
        Ok(Built {
            offer,
            grant,
            expires_ms,
        })
    }

    fn link(&self, query: String, wallet: &str) -> Link {
        Link {
            offer_uri: format!("{}?{}", self.scheme(), query),
            wallet_url: if wallet.is_empty() {
                String::new()
            } else {
                format!("{}?{}", wallet, query)
            },
            query,
        }
    }

    /// `makeOffer()`, with `wallet` the URL of a wallet to send it to, or
    /// empty.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn make(
        &self,
        base: &str,
        ask: &Ask,
        wallet: &str,
        by_reference: bool,
    ) -> VcResult<Made> {
        let built = self.build(base, ask)?;
        let text = js::stringify(Some(&built.offer));
        let by_value = self.link(
            format!("credential_offer={}", encode_uri_component(&text)),
            wallet,
        );
        let by_reference = if by_reference {
            let id = (self.stamp)(random_id(self.random, 16)?);
            self.store.put_offer(
                &key_of(&id)?,
                OfferRecord {
                    offer: built.offer.clone(),
                    expires_ms: built.expires_ms,
                },
            );
            let uri = format!("{}/oid4vci/credential-offer/{}", base, id);
            let query =
                format!("credential_offer_uri={}", encode_uri_component(&uri));
            Some((self.link(query, wallet), uri))
        } else {
            None
        };
        Ok(Made {
            built,
            by_value,
            by_reference,
        })
    }

    /// `offerScheme()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn scheme(&self) -> &'static str {
        if self.settings.text("oid4vci.walletInvocation") == "haip-vci" {
            "haip-vci://"
        } else {
            "openid-credential-offer://"
        }
    }

    /// The offer behind a `credential_offer_uri`; `None` is a 404 and
    /// STS-VC-0029.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_id(&self, id: &str) -> VcResult<Option<Json>> {
        let record = self.store.offer(&key_of(id)?);
        Ok(record
            .filter(|record| record.expires_ms >= self.now_ms)
            .map(|record| record.offer))
    }

    /// `checkTxCode()`, and the token endpoint's words for each answer.
    /// Development counts no wrong attempt; product spends the code at
    /// `oid4vci.txCodeMaxAttempts`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn check_tx_code(
        &self,
        code: &str,
        tx_code: Option<&str>,
    ) -> VcResult<Result<Checked, GrantRefusal>> {
        let key = key_of(code)?;
        let Some(record) = self.store.code(&key) else {
            return Ok(refuse(
                codes::STS_OAUTH_0207,
                "Unknown or already-used pre-authorized code.",
            ));
        };
        if record.expires_ms < self.now_ms {
            self.store.expire_code(&key);
            return Ok(refuse(
                codes::STS_OAUTH_0208,
                "The pre-authorized code has expired.",
            ));
        }
        let checked = |record| {
            Ok(Ok(Checked {
                code: code.to_string(),
                record,
            }))
        };
        if record.tx_code_digest.is_empty() {
            return checked(record);
        }
        let given = tx_code.unwrap_or("");
        if given.is_empty() {
            return Ok(refuse(
                codes::STS_OAUTH_0209,
                "This pre-authorized code requires the Transaction Code \
                 shown by the issuer (tx_code).",
            ));
        }
        let given = key_of(given)?;
        if constant_time_equals(
            given.as_bytes(),
            record.tx_code_digest.as_bytes(),
        ) {
            return checked(record);
        }
        if !self.verifies_credentials {
            return Ok(refuse(
                codes::STS_OAUTH_0211,
                "The Transaction Code is not correct.",
            ));
        }
        self.wrong_tx_code(code, &key, record).await
    }

    async fn wrong_tx_code(
        &self,
        code: &str,
        key: &str,
        record: PreAuthorized,
    ) -> VcResult<Result<Checked, GrantRefusal>> {
        let limit = match self.settings.number("oid4vci.txCodeMaxAttempts") {
            0 => 5,
            limit => limit.max(1),
        };
        let Some(failures) = self.count_failure(code, &record, limit).await
        else {
            return Ok(refuse(
                codes::STS_VC_0051,
                "The Transaction Code could not be checked against this \
                 pre-authorized code's attempt limit. Try again shortly.",
            ));
        };
        if failures >= limit {
            // Whoever else held it is refused; an answer of "used" is the
            // same end, and that request took the row out.
            match self.claim(code, &record).await {
                Claimed::First => self.store.remove_code(key),
                Claimed::Used => {}
                Claimed::Unavailable(why) => {
                    // No more guesses, whatever becomes of this request:
                    // nobody is known to have won it.
                    self.store.expire_code(key);
                    tracing::error!(
                        "{}vc_offers: a pre-authorized code could not be \
                         spent ({}).",
                        tag(codes::STS_VC_0051),
                        why
                    );
                }
            }
            tracing::warn!(
                "{}vc_offers: a pre-authorized code was SPENT after {} wrong \
                 Transaction Code(s) (oid4vci.txCodeMaxAttempts = {}).",
                tag(codes::STS_VC_0030),
                failures,
                limit
            );
            return Ok(refuse(
                codes::STS_OAUTH_0210,
                "The Transaction Code is not correct, and that was the last \
                 attempt this pre-authorized code allowed \
                 (oid4vci.txCodeMaxAttempts), so the code has been spent. \
                 Ask the issuer for a new Credential Offer.",
            ));
        }
        self.store.put_code(
            key,
            PreAuthorized {
                tx_code_failures: failures.max(record.tx_code_failures),
                ..record
            },
        );
        Ok(refuse(
            codes::STS_OAUTH_0211,
            format!(
                "The Transaction Code is not correct. {} attempt(s) remain \
                 before this pre-authorized code is spent.",
                limit - failures
            ),
        ))
    }

    fn remaining_ms(&self, record: &PreAuthorized) -> i64 {
        if record.expires_ms > 0 {
            (record.expires_ms - self.now_ms).max(0)
        } else {
            self.ttl_ms()
        }
    }

    /// `countTxCodeFailure()`: each failure takes one numbered slot, so
    /// that guesses made at once on several nodes are each counted. `None`
    /// where the store could not be asked.
    async fn count_failure(
        &self,
        code: &str,
        record: &PreAuthorized,
        limit: i64,
    ) -> Option<i64> {
        let first = (record.tx_code_failures + 1).clamp(1, limit);
        let ttl_ms = self.remaining_ms(record) + CLAIM_SKEW_MS;
        for slot in first..=limit {
            let value = format!("{}#{}", code, slot);
            let scope = "oid4vci.tx-code-failure";
            match self.once.claim(scope, &value, ttl_ms).await {
                Claimed::First => return Some(slot),
                Claimed::Used => {}
                Claimed::Unavailable(why) => {
                    tracing::error!(
                        "{}vc_offers: a wrong Transaction Code could not be \
                         counted, because the claim store could not be asked \
                         ({}). The attempt is refused uncounted.",
                        tag(codes::STS_VC_0051),
                        why
                    );
                    return None;
                }
            }
        }
        Some(limit)
    }

    async fn claim(&self, code: &str, record: &PreAuthorized) -> Claimed {
        let ttl_ms = self.remaining_ms(record) + CLAIM_SKEW_MS;
        self.once.claim(CODE_CLAIM, code, ttl_ms).await
    }

    /// `spendPreAuthorizedCode()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn spend(
        &self,
        checked: Checked,
    ) -> VcResult<Result<Redeemed, GrantRefusal>> {
        let Checked { code, record } = checked;
        Ok(match self.claim(&code, &record).await {
            Claimed::First => {
                // The winner's to write, and nobody else's: a loser that
                // took the row out would undo the one that redeemed it.
                self.store.remove_code(&key_of(&code)?);
                Ok(Redeemed { record })
            }
            Claimed::Used => {
                tracing::warn!(
                    "{}vc_offers: a pre-authorized code this process still \
                     held was ALREADY REDEEMED (or spent by wrong Transaction \
                     Codes) on another node against the same store. Refused.",
                    tag(codes::STS_VC_0049)
                );
                refuse(
                    codes::STS_VC_0049,
                    "Unknown or already-used pre-authorized code.",
                )
            }
            Claimed::Unavailable(why) => {
                tracing::error!(
                    "{}vc_offers: whether a pre-authorized code was already \
                     redeemed could not be asked of the claim store ({}). It \
                     is refused.",
                    tag(codes::STS_VC_0051),
                    why
                );
                refuse(
                    codes::STS_VC_0051,
                    "The issuer could not confirm this pre-authorized code \
                     is unused; ask the issuer for a new Credential Offer.",
                )
            }
        })
    }
}
