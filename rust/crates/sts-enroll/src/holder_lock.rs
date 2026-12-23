// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE ISSUANCE PER HOLDER AT A TIME, ON EVERY NODE:
//! `common/holder_lock.js` (#2373).
//!
//! A cap on what one holder may hold is a count and a write, and two doors
//! that both read "four held" would both issue a fifth. So a door that adds
//! a credential a per-holder cap counts does both under this lock: a claim
//! every node asks, of the holder's name case-folded as the directory files
//! it. A second issuance meanwhile is refused, and so is one whose claim
//! store cannot be asked.
//!
//! The claim is given back once what the issuance wrote is stored, or is
//! known not to be, so the next holder's count includes it. One that ran
//! past [`TTL_MS`] less [`SAFETY_MS`] may no longer write: somebody else
//! may hold the claim by then.

use std::future::Future;
use std::sync::Arc;

use serde_json::Value as Json;
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::{realm, time, unit};

const SCOPE: &str = "pki.holder-issuance";
/// How long a claim lives (`CommonProperties.TTL_MS`).
pub const TTL_MS: f64 = 300_000.0;
/// How long before that its holder stops writing.
pub const SAFETY_MS: f64 = 60_000.0;

/// The store the lock's count is read from and written to.
pub trait Stored: Send + Sync {
    /// `persistence.syncNow()`: what other nodes have written, here.
    fn catch_up(&self) -> BoxFuture<'_, ()>;
    /// `persistence.commitThrough()`: what this process has written, there.
    fn commit(&self) -> BoxFuture<'_, Result<(), String>>;
}

/// Why an issuance was not made: the code, the HTTP status and the
/// sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRefused {
    pub code: ErrorCode,
    pub status: u16,
    pub why: String,
}

/// The credential and the holder a lock is for.
#[derive(Debug, Clone)]
pub struct Holder<'a> {
    /// `signing-key`, `tls` or `ssh`.
    pub kind: &'a str,
    pub purpose: &'a str,
    /// `person` or `application`.
    pub holder_kind: &'a str,
    pub name: &'a str,
    /// What the refusals call the credential.
    pub noun: &'a str,
}

/// A lock taken.
#[derive(Debug, Clone)]
pub struct Held {
    handle: Json,
    until_ms: f64,
    noun: String,
}

impl Held {
    /// `stillHeld()`, asked just before the write it is for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn still_held(&self) -> Result<(), LockRefused> {
        if time::now_ms_f64() < self.until_ms {
            return Ok(());
        }
        tracing::warn!(
            "{}holder lock: an issuance of a {} outlasted its holder's lock \
             and was not written.",
            tag(codes::STS_PKI_0319),
            self.noun
        );
        Err(LockRefused {
            code: codes::STS_PKI_0319,
            status: 503,
            why: format!(
                "Issuing the {} took longer than this service holds the \
                 holder's lock for, so it was not kept: what was made is \
                 revoked. Try again.",
                self.noun
            ),
        })
    }
}

pub struct HolderLock {
    pub claims: Arc<dyn Claims>,
    pub stored: Arc<dyn Stored>,
}

impl HolderLock {
    /// `withLock()`: `issue` run under the holder's lock.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn with<T, F>(
        &self,
        holder: Holder<'_>,
        issue: impl FnOnce(Held) -> F,
    ) -> Result<T, LockRefused>
    where
        F: Future<Output = T>,
    {
        let held = self.acquire(&holder).await?;
        self.stored.catch_up().await;
        let handle = held.handle.clone();
        // In a unit nothing is stored until the operation ends, so the claim
        // outlives this call, and is given back whichever way it ends.
        if unit::inside() {
            let (claims, undone) = (self.claims.clone(), handle.clone());
            unit::compensate(move || async move {
                claims.release(&undone).await;
                Ok(())
            });
            let claims = self.claims.clone();
            unit::after_commit(move || {
                drop(unit::background(
                    "a holder's lock given back",
                    async move { claims.release(&handle).await },
                ));
            });
            return Ok(issue(held).await);
        }
        let answer = issue(held).await;
        if let Err(why) = self.stored.commit().await {
            tracing::warn!(
                "{}holder lock: the writes of an issuance did not commit \
                 ({why}); the holder's lock is given back anyway, and the \
                 next issuance counts what the store holds.",
                tag(codes::STS_PKI_0323)
            );
        }
        self.claims.release(&handle).await;
        Ok(answer)
    }

    async fn acquire(&self, of: &Holder<'_>) -> Result<Held, LockRefused> {
        let name = of.name.trim().to_lowercase();
        let value =
            format!("{}|{}|{}|{}", of.kind, of.purpose, of.holder_kind, name);
        let began = time::now_ms_f64();
        let taken = self
            .claims
            .claim(SCOPE, &value, &realm::current_id(), TTL_MS)
            .await;
        let noun = of.noun;
        match taken {
            Ok(claim) => Ok(Held {
                handle: claim.handle,
                until_ms: began + TTL_MS - SAFETY_MS,
                noun: noun.to_string(),
            }),
            Err(ClaimRefused::Held) => Err(LockRefused {
                code: codes::STS_PKI_0317,
                status: 429,
                why: format!(
                    "A {noun} is being issued to this holder already. Try \
                     again when it is done."
                ),
            }),
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}holder lock: the issuance lock for {} {name} could \
                     not be taken: {why}",
                    tag(codes::STS_PKI_0318),
                    of.kind
                );
                Err(LockRefused {
                    code: codes::STS_PKI_0318,
                    status: 503,
                    why: format!(
                        "What this holder holds could not be counted, so no \
                         {noun} was issued. Try again shortly."
                    ),
                })
            }
        }
    }
}
