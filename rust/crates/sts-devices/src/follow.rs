// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT FOLLOWS FROM AN ACT ON A DEVICE, in the order it is done: the event
//! and the audit row, the sessions and certificates that end, and what the
//! receivers are told. The act names the steps; the runtime takes them once
//! the act is kept ([`Follower`]).

use serde_json::Value as Json;

use crate::model::Object;

/// Which emitter of `ssf/account_signals.ts` a notice is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// `deviceEvent()`: a CAEP event about the device.
    Device,
    /// `credentialCompromised()`, about its owner.
    CredentialCompromised,
    /// `sessionsRevoked()`, about its owner.
    SessionsRevoked,
}

/// The names a grant or a token may be bound to a device's keys by.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bound {
    /// RFC 7638 thumbprints of its JWKs.
    pub jkt: Vec<String>,
    /// The key thumbprints of its JWKs and certificates, in their order.
    pub keys: Vec<String>,
    /// The thumbprints of its certificates, whole.
    pub x5t: Vec<String>,
    /// The thumbprints of its keys' SubjectPublicKeyInfo.
    pub spki: Vec<String>,
}

/// One step.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// A row of `devices.events`.
    Event(Json),
    Audit(Json),
    Signal(Signal, Object),
    /// `endSessionsFrom()`: the sign-on sessions the device authenticated.
    EndSessions {
        device: String,
        via: String,
        entity: String,
    },
    /// `revokeCertificates()`: those issued to the device over these keys.
    RevokeCertificates {
        device: String,
        keys: Vec<Json>,
        reason: &'static str,
        actor: String,
    },
    /// `endGrantsBoundTo()`.
    EndGrants {
        device: String,
        bound: Bound,
        entity: String,
        actor: String,
        why: String,
    },
    /// `noteAndroidRegistration()`: a chain to look up in Google's list.
    Android(String),
}

/// Whoever takes the steps. What cannot be done is logged there and counts
/// as nothing ended: the act stands.
pub trait Follower {
    fn event(&self, row: &Json);
    fn audit(&self, row: &Json);
    fn signal(&self, signal: Signal, notice: &Object);
    fn end_sessions(&self, device: &str, via: &str, entity: &str) -> usize;
    fn revoke_certificates(
        &self,
        device: &str,
        keys: &[Json],
        reason: &str,
        actor: &str,
    ) -> usize;
    /// The GNAP grants and the OAuth tokens ended.
    fn end_grants(
        &self,
        device: &str,
        bound: &Bound,
        entity: &str,
        actor: &str,
        why: &str,
    ) -> (usize, usize);
    fn android_registered(&self, what: &str);
}

/// How much the steps ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ended {
    pub sessions: usize,
    pub certificates: usize,
    pub grants: usize,
    pub tokens: usize,
}

/// Takes the steps in their order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn take(steps: &[Step], by: &dyn Follower) -> Ended {
    let mut ended = Ended::default();
    for step in steps {
        match step {
            Step::Event(row) => by.event(row),
            Step::Audit(row) => by.audit(row),
            Step::Signal(signal, notice) => by.signal(*signal, notice),
            Step::EndSessions {
                device,
                via,
                entity,
            } => ended.sessions += by.end_sessions(device, via, entity),
            Step::RevokeCertificates {
                device,
                keys,
                reason,
                actor,
            } => {
                ended.certificates +=
                    by.revoke_certificates(device, keys, reason, actor);
            }
            Step::EndGrants {
                device,
                bound,
                entity,
                actor,
                why,
            } => {
                let (grants, tokens) =
                    by.end_grants(device, bound, entity, actor, why);
                ended.grants += grants;
                ended.tokens += tokens;
            }
            Step::Android(what) => by.android_registered(what),
        }
    }
    ended
}
