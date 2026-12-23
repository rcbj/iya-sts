// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a grant needs of the rest of the service, as traits the runtime
//! implements: settings, the application register, the policies, sessions,
//! consent, and where events go.

use std::future::Future;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::ErrorCode;
use sts_crypto::algorithms::SignaturePolicy;

use crate::application::Application;
use crate::approval::ApprovalPorts;
use crate::delegation::DelegationPorts;
use crate::keys::{CertificateRules, PresentedKey};
use crate::ownership::OwnershipPorts;
use crate::proof::{MtlsTrust, ProofHistory, TlsPeer};
use crate::push::{PushRefusal, PushSettings};
use crate::refusal::Refusal;
use crate::rights::{LeftOut, Nonconformance, Question, Verdict};
use crate::store::StorePorts;
use crate::subject::SubjectPorts;
use crate::token_biscuit::BiscuitEngine;
use crate::token_zcap::ZcapEngine;
use crate::tokens::{
    MintContext, MintError, Minted, TokenDoor, Tokens, Verified, VerifyContext,
};
use sts_crypto::httpsig::Request;

/// The realm's `gnap.*` settings, and what its mode allows.
#[derive(Debug, Clone)]
pub struct Settings {
    pub grant_lifetime_s: i64,
    pub interaction_lifetime_s: i64,
    pub access_token_lifetime_s: i64,
    pub signature_max_age_s: i64,
    pub continue_wait_s: i64,
    pub max_polls: i64,
    pub user_code_length: i64,
    pub interaction_start_modes: Vec<String>,
    pub finish_methods: Vec<String>,
    pub key_proofs: Vec<String>,
    pub sub_id_formats: Vec<String>,
    pub assertion_formats: Vec<String>,
    pub token_formats: Vec<String>,
    pub access_token_format: String,
    pub key_rotation: bool,
    pub unregistered_instances: bool,
    pub durable_tokens: bool,
    pub token_management: bool,
    pub token_derivation: bool,
    pub continue_after_approval: bool,
    pub revoke_on_modify: bool,
    pub remember_approvals: bool,
    pub consent_required: bool,
    pub instance_ids: bool,
    pub introspection: bool,
    pub resource_registration: bool,
    /// `gnap.mtlsTrust`.
    pub mtls_trust: MtlsTrust,
    pub push: PushSettings,
    /// `mode.acceptsUnregisteredAddresses()`.
    pub accepts_unregistered_addresses: bool,
    /// `mode.issuesToUnregisteredApplications()`.
    pub issues_to_unregistered: bool,
    /// `mode.autoCreates()`.
    pub auto_creates: bool,
}

/// A use of an application, for its entry.
#[derive(Debug, Clone, Default)]
pub struct Seen<'e> {
    pub identifier: &'e str,
    pub kind: Option<&'static str>,
    /// Attributes to write onto the entry.
    pub fields: Vec<(&'static str, String)>,
    /// Whether it counts as an issue.
    pub counts: bool,
    pub user: Option<&'e str>,
    pub session: Option<&'e str>,
    pub note: Option<&'static str>,
}

/// What is issued, as the issuance policy names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issued {
    AccessToken,
    IdToken,
    SamlAssertion,
}

/// A refusal of the issuance policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuanceRefused {
    /// `STS-CORE-0121` for a retiring application, or `STS-GNAP-0090`.
    pub code: ErrorCode,
    pub why: String,
}

/// How something ended, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Refused(ErrorCode),
    Failed(ErrorCode),
}

/// A row of the audit log. It never carries a token, a handle or a code.
#[derive(Debug, Clone)]
pub struct AuditRow {
    /// Empty for a failure, whose action is its code's.
    pub action: &'static str,
    pub outcome: Outcome,
    /// `http`, `portal` or `internal`.
    pub channel: &'static str,
    pub actor: String,
    pub target: String,
    pub summary: String,
    pub detail: Json,
}

/// A Shared Signals event about a grant.
#[derive(Debug, Clone)]
pub enum Signal<'e> {
    /// Somebody approved a client's grant, and may be told of it.
    Approver {
        client: &'e str,
        username: &'e str,
    },
    Modified {
        grant: &'e Json,
        rights: &'e [Json],
    },
    Revoked {
        grant: &'e Json,
        why: String,
        by: Option<&'e str>,
    },
    TokenRevoked {
        record: &'e Json,
        grant: Option<&'e Json>,
    },
}

/// Something the rest of the service is told.
#[derive(Debug, Clone)]
pub enum Event<'e> {
    /// A count on the monitoring page.
    Count {
        application: &'e str,
        what: &'e str,
        detail: Json,
    },
    Audit(AuditRow),
    Signal(Signal<'e>),
}

/// An interaction finish to push to a client (RFC 9635 section 4.2.2).
#[derive(Clone, PartialEq, Eq)]
pub struct Finish {
    pub grant: String,
    pub client: String,
    pub uri: String,
    pub hash: String,
    pub interact_ref: String,
}

/// Never the interaction reference.
impl std::fmt::Debug for Finish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Finish")
            .field("grant", &self.grant)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl Finish {
    /// The message, as it is sent.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn message(&self) -> Json {
        json!({ "hash": self.hash, "interact_ref": self.interact_ref })
    }
}

/// The policies about rights: the half of `RightsPorts` GNAP does not
/// answer itself.
pub trait RightsPolicy: Send + Sync {
    /// `authorizationDetails.typeOf()`.
    fn type_of(&self, name: &str) -> Option<Json>;
    /// `authorizationDetails.conformance()`.
    fn conformance(
        &self,
        right: &Json,
        definition: &Json,
        at: &str,
    ) -> Option<(Nonconformance, String)>;
    fn derivable_from(&self, name: &str, types: &[String]) -> Option<String>;
    fn introspection_view(
        &self,
        access: &Json,
        resource_server: &str,
        username: &str,
    ) -> Json;
    fn is_protected(&self, name: &str) -> bool;
    fn declares(&self, application: &str, scope: &str) -> bool;
    /// The Shared Signals read and write scopes.
    fn ssf_scopes(&self) -> (String, String);
    /// `issuanceGate.checkGnapRights()`.
    fn judge(&self, question: &Question) -> Vec<Verdict>;
    /// The audit row of a right left out of its token.
    fn left_out(&self, what: &LeftOut);
}

/// Everything a grant is decided and issued with.
pub trait Service:
    StorePorts
    + SubjectPorts
    + OwnershipPorts
    + DelegationPorts
    + ApprovalPorts
    + RightsPolicy
    + ProofHistory
{
    fn settings(&self) -> Settings;

    // -- the application register ------------------------------------------

    fn applications(&self) -> Vec<Application>;
    fn application(&self, identifier: &str) -> Option<Application>;
    /// Whether the register could be read; an application missing from one
    /// that could not is not one that is gone.
    fn register_readable(&self) -> bool;
    fn seen(&self, seen: &Seen);
    /// `gnap.accessTokenLifetimeS` as the application sets it.
    fn token_lifetime_s(&self, application: &str) -> i64;
    /// The shared key an entry holds, opened: `None` when it holds none, or
    /// one this process cannot open.
    fn symmetric_key(&self, app: &Application) -> Option<Vec<u8>>;
    /// `certificateSubject.registeredOf()`.
    fn certificate_subjects(&self, app: &Application) -> Vec<(String, String)>;
    /// Those of these locations that name no registered target
    /// (`RegisteredTargets.unregistered()`).
    fn unregistered_targets(&self, locations: &[String]) -> Vec<String>;
    /// `applications.typePresentation()`: a type's `description` and
    /// `descriptions`, as one of these declares it before anybody else.
    fn type_presentation(&self, name: &str, preferred: &[String]) -> Json;
    /// `authorizationServers.capabilitiesOf(id, defaults, 'gnap')`.
    fn capabilities_of(
        &self,
        server: &str,
        defaults: Map<String, Json>,
    ) -> Map<String, Json>;

    // -- keys ---------------------------------------------------------------

    fn signature_policy(&self) -> &dyn SignaturePolicy;
    fn certificate_rules(&self) -> &dyn CertificateRules;
    /// The SHA-256 of a certificate's public key.
    fn spki_thumbprint(&self, certificate: &[u8]) -> Option<String>;
    /// Every thumbprint a key goes by in the device register.
    fn device_thumbprints(&self, key: &PresentedKey) -> Vec<String>;
    /// A digest `sts-crypto` has no name for: SHA-3 and BLAKE2.
    fn digest(&self, name: &str, data: &[u8]) -> Option<Vec<u8>>;

    // -- policy, sessions and consent ---------------------------------------

    /// `issuanceGate.check()`.
    fn may_issue(
        &self,
        what: Issued,
        application: &str,
        username: Option<&str>,
        session: Option<&Json>,
    ) -> Result<(), IssuanceRefused>;
    /// `riskFactsOf()` and `deviceFactsOf()` of a person's session.
    fn session_facts(
        &self,
        username: &str,
        session: Option<&Json>,
    ) -> (Option<Json>, Option<Json>);
    fn session(&self, id: &str) -> Option<Json>;
    /// The scopes a person has consented to at a client.
    fn consents(&self, username: &str, client: &str) -> Vec<String>;
    fn consent(&self, username: &str, client: &str, scopes: &[String]);
    /// Whether an account is disabled.
    fn is_disabled(&self, username: &str) -> bool;
    /// `stats.holderKeyOf()`: what a person's register rows are found by.
    fn holder_key(&self, username: &str, subject: &str) -> String;
    fn note_activity(&self, username: &str);

    // -- what was issued ----------------------------------------------------

    /// `stats.revoke()`: a JWT's `jti`, on the revocation register until it
    /// expires.
    fn revoke_jti(&self, jti: &str, why: &str, exp: Option<i64>);
    fn is_revoked(&self, jti: &str) -> bool;

    // -- outside ------------------------------------------------------------

    /// Whether a push address may be dialled: [`crate::push::url_verdict`]
    /// and what its host resolves to.
    fn push_address(
        &self,
        uri: &str,
    ) -> impl Future<Output = Result<(), PushRefusal>> + Send;
    /// Push a finish once this operation has ended and been stored, and not
    /// at all if it comes to nothing.
    fn push_after_commit(&self, finish: Finish);
    fn tell(&self, event: Event);
}

/// The access token formats ([`Tokens`]): minting signs, so it is a step of
/// its own, awaited, and CPU work.
pub trait TokenMint: Send + Sync {
    fn mint(
        &self,
        format: &str,
        model: &Json,
        with: &MintContext,
    ) -> impl Future<Output = Result<Minted, MintError>> + Send;
    fn check(
        &self,
        format: &str,
        value: &str,
        with: &VerifyContext,
    ) -> impl Future<Output = Result<Verified, Refusal>> + Send;
    /// See [`TokenDoor::ensure_macaroon_key`].
    fn ensure_key(
        &self,
        resource_server: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

impl<D, B, Z> TokenMint for Tokens<'_, D, B, Z>
where
    D: TokenDoor,
    B: BiscuitEngine,
    Z: ZcapEngine,
{
    async fn mint(
        &self,
        format: &str,
        model: &Json,
        with: &MintContext,
    ) -> Result<Minted, MintError> {
        Tokens::mint(self, format, model, with).await
    }

    async fn check(
        &self,
        format: &str,
        value: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        self.verify(format, value, with).await
    }

    async fn ensure_key(&self, resource_server: &str) -> Result<(), String> {
        self.door.ensure_macaroon_key(resource_server).await
    }
}

/// A request that reached one of GNAP's endpoints.
#[derive(Clone, Copy)]
pub struct Incoming<'a> {
    pub request: Request<'a>,
    pub raw: &'a [u8],
    pub peer: Option<&'a TlsPeer>,
    /// The realm's base address as the request reached it, and the one
    /// GNAP's own endpoints are served at.
    pub base: &'a str,
    pub gnap_base: &'a str,
    /// The realm's OpenID Connect issuer.
    pub issuer: &'a str,
}
