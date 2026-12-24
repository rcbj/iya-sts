// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the datasets need of the service around them.

use std::future::Future;
use std::pin::Pin;

use serde_json::Value as Json;

use crate::catalogue::Download;

pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the check of a FIDO metadata BLOB came to.
#[derive(Clone, Debug, Default)]
pub struct MdsVerdict {
    /// The verified payload; none is a refusal, and `why` its reason.
    pub payload: Option<Json>,
    pub why: String,
    /// Why an administrator's override was needed; empty: it was not.
    pub overridden: String,
    /// The signing chain's revocation status, and whether the policy
    /// refuses it.
    pub revocation: String,
    pub revocation_refused: bool,
    pub revocation_why: String,
    pub revocation_policy: String,
}

/// The service, as the datasets ask it.
pub trait DatasetPorts: Send + Sync {
    fn now_ms(&self) -> i64;
    /// This machine's name, which an acceptance records.
    fn host(&self) -> String;
    fn realm_exists(&self, id: &str) -> bool;
    /// An event of the audit log.
    fn audit(&self, event: Json);
    /// A dataset from the address its setting names, through the service's
    /// outbound door. `Err` is why not.
    fn fetch<'a>(
        &'a self,
        what: &'static Download,
        url: &'a str,
        cap: u64,
    ) -> PortFuture<'a, Result<Vec<u8>, String>>;
    /// A BLOB's signature to the FIDO root and its chain's revocation.
    /// `override_signature` lets one that does not verify through, and is
    /// said in the answer.
    fn verify_mds<'a>(
        &'a self,
        blob: &'a str,
        override_signature: bool,
    ) -> PortFuture<'a, MdsVerdict>;
    /// Another Android attestation status list is in use: the chains held
    /// are to be asked about again.
    fn android_list_activated(&self, version: &str);
}

/// Telling a person by e-mail. A service that sends no mail gives none.
pub trait PersonMail: Send + Sync {
    fn sign_in_alert(
        &self,
        username: &str,
        alert: &crate::engine::Alert,
    ) -> Result<(), String>;
    /// Whether a person could be told of refused sign-ins now.
    fn tells_refusals(&self) -> bool;
    fn refused_attempts(
        &self,
        name: &str,
        count: i64,
        minutes: i64,
    ) -> Result<(), String>;
}

/// Conditional access, told that a person's risk moved: it looks at their
/// sessions again, in the ambient realm. A service with no conditional
/// access gives none.
pub trait AccessReview: Send + Sync {
    fn reevaluate(&self, username: &str, reason: &str) -> Result<(), String>;
}
