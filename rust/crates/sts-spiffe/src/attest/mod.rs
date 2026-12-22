// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! NODE ATTESTATION IS A TABLE (`spiffe/spiffe_node_attestation.ts`, #40):
//! the attestors this build verifies, which of them a realm accepts, and
//! what an attestor is handed and answers. A type a realm does not name, or
//! names and nothing here verifies, has no attestor: there is no fallback
//! and there must not be one.
//!
//! Three rules bind every attestor:
//!
//! * a selector it answers is one IT established;
//! * evidence is spent when the SVID exists: [`Attested::evidence`] is
//!   committed after the agent is recorded and released on any failure after
//!   the attestor returned;
//! * `can_reattest: false` attests ONCE: the caller refuses it for an agent
//!   that already exists (STS-SPIFFE-0083).
//!
//! **CPU work.** An attestor verifies signatures and certificate paths in
//! line, a few checks for each attestation; a post-quantum path is the
//! slowest. The runtime runs the attestation of one agent on a crypto thread
//! (D22), and nothing here holds a lock while it waits.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde_json::{json, Value as Json};
use sts_core::errors::ErrorCode;

use crate::agent_path::AgentPathTemplate;
use crate::id::SpiffeId;
use crate::js;
use crate::ports::{list, number, Settings};
use crate::registry::Selector;

pub mod aws_iid;
pub mod azure_imds;
pub mod gcp_iit;
pub mod http_challenge;
pub mod join_token;
pub mod k8s_psat;
pub mod sshpop;
pub mod tpm_devid;
pub mod x509pop;

/// The gRPC status an attestation ends with. They are SPIRE's, even where
/// they look wrong, because a client may branch on one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Status {
    InvalidArgument = 3,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Internal = 13,
    Unavailable = 14,
}

/// An attestation refused. The code is recorded, never sent; the message is
/// what the agent is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub status: u32,
    pub message: String,
}

impl Refusal {
    /// A refusal under one of [`Status`]'s statuses.
    // A hot path, a constructor of three fields: no span.
    pub fn new(
        code: ErrorCode,
        status: Status,
        message: impl Into<String>,
    ) -> Refusal {
        Refusal {
            code,
            status: status as u32,
            message: message.into(),
        }
    }
}

/// The stream an attestation arrived on.
#[async_trait]
pub trait Conversation: Send + Sync {
    /// Sends a challenge and answers with the client's NEXT message. A time
    /// limit, a client that went away and a message that is no response are
    /// the stream's refusals (STS-SPIFFE-0080 to 0082).
    async fn challenge(&self, bytes: Vec<u8>) -> Result<Vec<u8>, Refusal>;
}

/// `NodeAttestationContext`.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub payload: &'a [u8],
    pub trust_domain: &'a str,
    /// The address the agent connected from, '' when it is not known.
    pub client_ip: &'a str,
    pub conversation: &'a dyn Conversation,
}

/// Evidence that can be used once.
#[async_trait]
pub trait Evidence: Send + Sync {
    /// The agent is recorded: the evidence is spent.
    async fn commit(&self) -> Result<(), String>;
    /// The attestation failed after all: the evidence may be used again.
    async fn release(&self);
}

/// `NodeAttestationResult`.
pub struct Attested {
    pub agent_id: String,
    pub selectors: Vec<Selector>,
    pub can_reattest: bool,
    pub method: String,
    pub note: String,
    /// `None` where a challenge proved possession and nothing is spent.
    pub evidence: Option<Box<dyn Evidence>>,
}

/// One attestor.
#[async_trait]
pub trait NodeAttestor: Send + Sync {
    /// SPIRE's name for it.
    fn kind(&self) -> &'static str;
    /// What it verifies, for the pages that list it.
    fn verifies(&self) -> &'static str;
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal>;
}

/// The attestors of a build, by type.
#[derive(Default)]
pub struct NodeAttestation<'a> {
    attestors: BTreeMap<&'static str, Box<dyn NodeAttestor + 'a>>,
}

impl<'a> NodeAttestation<'a> {
    /// Adds an attestor; one of its type already here is an error.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register(
        &mut self,
        attestor: Box<dyn NodeAttestor + 'a>,
    ) -> Result<(), String> {
        let kind = attestor.kind();
        if self.attestors.contains_key(kind) {
            return Err(format!(
                "The node attestor {kind} is registered twice."
            ));
        }
        self.attestors.insert(kind, attestor);
        Ok(())
    }

    /// Every type this build verifies, sorted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn known(&self) -> Vec<&'static str> {
        self.attestors.keys().copied().collect()
    }

    /// The configured types that something here verifies.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enabled(&self, settings: &dyn Settings) -> Vec<String> {
        let mut types = list(settings, "spiffe.nodeAttestors");
        types.retain(|kind| self.attestors.contains_key(kind.as_str()));
        types
    }

    /// The attestor of a type the realm accepts, `None` for any other.
    #[tracing::instrument(level = "debug", skip(self, settings))]
    pub fn attestor_for(
        &self,
        settings: &dyn Settings,
        kind: &str,
    ) -> Option<&(dyn NodeAttestor + 'a)> {
        if !self.enabled(settings).iter().any(|one| one == kind) {
            return None;
        }
        self.attestors.get(kind).map(|one| &**one)
    }

    /// `state()`, for the pages.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn state(&self, settings: &dyn Settings) -> Json {
        let enabled = self.enabled(settings);
        let mut unknown = list(settings, "spiffe.nodeAttestors");
        unknown.retain(|kind| !self.attestors.contains_key(kind.as_str()));
        let rows: Vec<Json> = self
            .attestors
            .iter()
            .map(|(kind, one)| {
                json!({ "type": kind,
                        "enabled": enabled.iter().any(|e| e == kind),
                        "verifies": one.verifies() })
            })
            .collect();
        json!({ "attestors": rows, "unknownConfigured": unknown,
                "challengeTimeoutSeconds":
                    number(settings, "spiffe.attestationChallengeTimeout") })
    }
}

/// `challengeTimeoutMs()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn challenge_timeout_ms(settings: &dyn Settings) -> i64 {
    number(settings, "spiffe.attestationChallengeTimeout") * 1000
}

/// A JSON object (or list, whose members are all absent) in a message.
fn object(bytes: &[u8]) -> Option<Json> {
    serde_json::from_str::<Json>(&String::from_utf8_lossy(bytes))
        .ok()
        .filter(|v| v.is_object() || v.is_array())
}

/// Base64 in a member, `None` where the member is not text.
fn bytes_of(value: &Json) -> Option<Vec<u8>> {
    value.as_str().map(sts_pki::foreign::node_base64)
}

fn base64(bytes: &[u8]) -> String {
    use ::base64::Engine;
    ::base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn selectors(kind: &'static str, values: Vec<String>) -> Vec<Selector> {
    values
        .into_iter()
        .map(|value| Selector::new(kind, value))
        .collect()
}

/// The agent id a template makes, `None` where it makes none that reads.
fn agent_from(
    template: &AgentPathTemplate,
    trust_domain: &str,
    data: &Json,
) -> Option<String> {
    let path = template.execute(data).ok()?;
    let id = SpiffeId::make(trust_domain, &format!("/spire/agent{path}"));
    id.ok().map(|id| id.id)
}

/// The template a setting holds, or the attestor's own.
fn template_of(text: &str, or: &str) -> Result<AgentPathTemplate, String> {
    AgentPathTemplate::parse(if text.is_empty() { or } else { text })
}

/// `String(value)` of a member a sentence quotes.
fn quoted(value: &Json) -> String {
    if value.is_null() {
        // An absent member; one that is null reads the same here.
        return "undefined".to_string();
    }
    js::string(Some(value))
}
