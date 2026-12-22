// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this crate asks of the service around it. Nothing here opens,
//! dials or schedules anything; the composition root supplies each one.

use async_trait::async_trait;
use serde_json::Value as Json;
use sts_core::settings::Settings as CoreSettings;
use sts_crypto::algorithms::Cause;

use crate::VcResult;

/// The ambient realm's settings (`config.value(key)`), read at each
/// question and never copied.
pub trait Settings: Send + Sync {
    fn text(&self, key: &str) -> String;
    fn flag(&self, key: &str) -> bool;
    fn number(&self, key: &str) -> i64;
    fn list(&self, key: &str) -> Vec<String>;
}

impl Settings for CoreSettings {
    fn text(&self, key: &str) -> String {
        self.value_of(key).as_str().to_string()
    }

    fn flag(&self, key: &str) -> bool {
        self.value_of(key).as_bool()
    }

    fn number(&self, key: &str) -> i64 {
        self.value_of(key).as_int()
    }

    fn list(&self, key: &str) -> Vec<String> {
        self.value_of(key).as_list().to_vec()
    }
}

/// What `signature_policy.ts` answers about JOSE for the ambient realm.
pub trait JosePolicy: Send + Sync {
    /// `postQuantumSigningOn()`.
    fn post_quantum_on(&self) -> bool;
    /// `eddsaOn()`.
    fn eddsa_on(&self) -> bool;
    /// `signCause('jose', alg)`.
    fn sign_cause(&self, alg: &str) -> Option<Cause>;
    /// `defaultJoseAlg()`: the first algorithm the realm may sign with.
    fn default_alg(&self) -> String;
}

/// `resourceBytes(url)`: the bytes of a JSON-LD context this service holds.
/// It fetches none.
pub trait HeldResources: Send + Sync {
    fn bytes(&self, url: &str) -> Option<Vec<u8>>;
}

/// The key a COSE_Sign1 is signed with, wherever it is held. The signature
/// is CPU work or another machine's (D22), so it is awaited.
#[async_trait]
pub trait CoseSigner: Send + Sync {
    /// The signature over the Sig_structure of `protected` and `payload`
    /// (`sts_crypto::cose::sig_structure`, with no external data), r||s for
    /// ECDSA. The signer asks the realm's `cose` sign cause.
    async fn sign(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
    ) -> VcResult<Vec<u8>>;
}

/// A key that signs JWSs, wherever it is held.
#[async_trait]
pub trait HeldKey: Send + Sync {
    /// The JOSE algorithm it signs with.
    fn alg(&self) -> &str;
    fn kid(&self) -> &str;
    /// The signature a JWS carries over `input`. The realm's sign cause is
    /// the holder's to ask.
    async fn sign(&self, input: &[u8]) -> VcResult<Vec<u8>>;
}

/// An RSA key as the DID document publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublished {
    pub kid: String,
    pub n: String,
    pub e: String,
}

/// A key beside the one in use: the next one, or one still verified with
/// (`standbyOf()`).
#[derive(Debug, Clone, PartialEq)]
pub struct StandbyKey {
    /// `kind === 'rsa'`.
    pub rsa: bool,
    pub alg: String,
    pub crv: String,
    pub kid: String,
    /// `role === 'next'`.
    pub next: bool,
    /// When it stops being verified with; zero for no such time.
    pub retired_until_ms: i64,
    pub public_jwk: Json,
}

/// The realm's keys, as its DID document asks for them.
#[async_trait]
pub trait DidKeys: Send + Sync {
    /// `STS`: the RSA key in use.
    fn rsa(&self) -> RsaPublished;
    /// `ownRsaCertificates('jose')` less the current one.
    fn other_rsa(&self) -> Vec<RsaPublished>;
    /// The `kid` of the key credentials are signed with in `alg`, made if
    /// the realm has none yet (`signingKeyForAsync()`).
    async fn credential_kid(&self, alg: &str) -> VcResult<String>;
    /// The public JWKs of `extraKeys` and `pqKeys`, with their `alg`.
    fn held(&self) -> Vec<(String, Json)>;
    fn standby(&self) -> Vec<StandbyKey>;
    /// `credentialVerificationKeys()`.
    fn verification_keys(&self) -> Vec<Json>;
    /// `ownPublicJwkForAsync(alg, 'vp-request-object')`: the key OpenID4VP
    /// requests are signed with.
    async fn request_object_key(&self, alg: &str) -> VcResult<(String, Json)>;
    /// `bbsGenerations()`: each BLS12-381 G2 public key and its `kid`.
    async fn bbs(&self) -> VcResult<Vec<(String, Vec<u8>)>>;
}

/// An application's DID attributes, as its directory entry holds them.
#[derive(Debug, Clone, Default)]
pub struct DidApplication {
    /// Whether it is declared for the DID family.
    pub declared: bool,
    pub public_keys: Vec<String>,
    pub also_known_as: Vec<String>,
    pub services: Vec<String>,
    /// `didPrivateKeys`: a JSON array of private JWKs, unsealed.
    pub private_keys: String,
}

/// The realm's applications.
pub trait DidApplications: Send + Sync {
    fn get(&self, identifier: &str) -> Option<DidApplication>;
    /// Whether `didValueProblem(attribute, value)` finds nothing wrong.
    fn value_ok(&self, attribute: &str, value: &str) -> bool;
}

/// The version of a DID document asked for (DID Core section 7.1.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionAsked {
    pub version_id: Option<String>,
    pub version_time: Option<String>,
}

/// What this realm's register of published DIDs says of one.
#[derive(Debug, Clone, PartialEq)]
pub enum HostedDid {
    /// `document` is `None` for a deactivated DID.
    Document {
        document: Option<Json>,
        metadata: Json,
    },
    Error {
        error: String,
        message: String,
    },
}

/// The did:web identifiers this realm answers for. It fetches no other.
#[async_trait]
pub trait RealmDids: Send + Sync {
    /// The realm's own DID, as the request reached it.
    fn own(&self) -> String;
    async fn own_document(&self) -> VcResult<Json>;
    /// `person_did.resolve()`: `None` for a DID it does not publish.
    async fn hosted(
        &self,
        did: &str,
        asked: &VersionAsked,
    ) -> Option<HostedDid>;
}
