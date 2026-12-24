// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM'S ISSUING AUTHORITIES (`spiffe/spiffe_ca.ts`): what it signs
//! X509-SVIDs and JWT-SVIDs with, how they are established, and when they
//! are rotated. [`svid`] mints and validates, [`bundle`] publishes.
//!
//! **The X.509 authority is the realm's SPIFFE Issuing CA** under this
//! service's Root (`sts_pki::authority`), and the bundle publishes the Root.
//! A realm with no hierarchy has a self-signed authority, which is its own
//! trust anchor. The JWT authority is always the realm's own.
//!
//! **An authority is established once for every node**: two would be two
//! trust anchors for one trust domain. Where several nodes share the store
//! the making is claimed first ([`OneTimeValues`]); everywhere, what is
//! written is written only where nothing is held yet, and whoever comes
//! second uses the first's.
//!
//! **A rotation keeps the old authority published**
//! (`spiffe.retainedAuthorities`), so what it signed goes on verifying.
//!
//! Generating a key and signing are CPU work. Every function here that does
//! either says so, and a runtime awaits it off its event threads.

pub mod bundle;
pub mod svid;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::DateTime;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::keys::JwsKey;
use sts_pki::authority::hierarchy::{ms_of, thumbprint_of};
use sts_pki::authority::{catalog, Authority};
use sts_pki::x509::{keys, time};

use crate::attest::join_token::{Claim, OneTimeValues};
use crate::id::{trust_domain_id, SpiffeId};
use crate::js;
use crate::ports::{Clock, Random};

/// The certificate authority's use case that signs X509-SVIDs.
pub const USE_CASE: &str = "spiffe";
/// The scope an authority's making is claimed in.
pub const ESTABLISH_SCOPE: &str = "spiffe.authority";
const ESTABLISH_CLAIM_MS: i64 = 60_000;
const ESTABLISH_WAIT_MS: i64 = 120_000;
const BRANCH_WAIT_MS: i64 = 20_000;
const POLL_MS: u64 = 250;

/// A key an authority may hold (`KEY_TYPES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyType {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: &'static str,
    pub sig_alg: &'static str,
    /// `None` for one a JWT authority cannot use.
    pub jwt_alg: Option<&'static str>,
    pub what: &'static str,
}

/// `KEY_TYPES`, the first the one an unnamed type is read as.
pub static KEY_TYPES: [KeyType; 6] = [
    KeyType {
        id: "ec-p256",
        label: "ECDSA P-256",
        kind: "ec",
        sig_alg: "sha256-ecdsa",
        jwt_alg: Some("ES256"),
        what: "What SPIRE issues by default and what the X509-SVID \
               specification recommends. The default here for the same reason.",
    },
    KeyType {
        id: "ec-p384",
        label: "ECDSA P-384",
        kind: "ec",
        sig_alg: "sha384-ecdsa",
        jwt_alg: Some("ES384"),
        what: "A larger curve, for a client that pins one.",
    },
    KeyType {
        id: "ec-p521",
        label: "ECDSA P-521",
        kind: "ec",
        sig_alg: "sha512-ecdsa",
        jwt_alg: Some("ES512"),
        what: "Larger still. Worth knowing that roughly one P-521 signature \
               in 256 is a byte shorter than the other 255, which is a real \
               interoperability edge and is why x509.js has a function for it.",
    },
    KeyType {
        id: "rsa-2048",
        label: "RSA 2048",
        kind: "rsa",
        sig_alg: "sha256-rsa",
        jwt_alg: Some("RS256"),
        what: "The floor the X509-SVID specification permits for RSA. Slower \
               to generate — noticeable at startup — and produces much larger \
               SVIDs.",
    },
    KeyType {
        id: "rsa-4096",
        label: "RSA 4096",
        kind: "rsa",
        sig_alg: "sha256-rsa",
        jwt_alg: Some("RS256"),
        what: "Several seconds to generate at startup, which is worth knowing \
               before wondering why the bundle endpoint is not answering yet.",
    },
    KeyType {
        id: "ed25519",
        label: "Ed25519",
        kind: "okp",
        sig_alg: "ed25519",
        jwt_alg: None,
        what: "Permitted for X.509 by the specification. NOT available for \
               the JWT authority: jsonwebtoken, this service's JWS \
               implementation, does not sign EdDSA.",
    },
];

/// `keyTypeById(id)`.
#[tracing::instrument(level = "debug")]
pub fn key_type(id: &str) -> Option<&'static KeyType> {
    let wanted = js::trim(id);
    KEY_TYPES.iter().find(|t| t.id == wanted)
}

fn known_key_types() -> String {
    KEY_TYPES.map(|t| t.id).join(", ")
}

/// A self-signed X.509 authority a realm holds.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct X509Authority {
    pub id: String,
    pub key_type: String,
    pub sig_alg: String,
    pub certificate_pem: String,
    pub certificate_der: Vec<u8>,
    pub private_key_pem: String,
    pub public_key_pem: String,
    pub subject: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub created_at: i64,
}

/// A JWT authority a realm holds.
#[derive(Clone, Default, PartialEq)]
pub struct JwtAuthority {
    /// The `kid`.
    pub id: String,
    pub key_type: String,
    pub alg: String,
    pub private_key_pem: String,
    pub public_key_pem: String,
    pub jwk: Json,
    pub created_at: i64,
}

// Neither prints its private key.
impl std::fmt::Debug for X509Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "X509Authority({}, {})", self.id, self.key_type)
    }
}

impl std::fmt::Debug for JwtAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JwtAuthority({}, {})", self.id, self.key_type)
    }
}

fn field(row: &Json, name: &str) -> String {
    js::text_or_empty(&row[name])
}

impl X509Authority {
    /// Node's stored form (`packX509()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({
            "id": self.id,
            "keyType": self.key_type,
            "sigAlg": self.sig_alg,
            "certificatePem": self.certificate_pem,
            "certificateDer": STANDARD.encode(&self.certificate_der),
            "privateKeyPem": self.private_key_pem,
            "publicKeyPem": self.public_key_pem,
            "subject": self.subject,
            "serialHex": self.serial_hex,
            "notBefore": self.not_before,
            "notAfter": self.not_after,
            "createdAt": self.created_at,
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_json(row: &Json) -> X509Authority {
        X509Authority {
            id: field(row, "id"),
            key_type: field(row, "keyType"),
            sig_alg: field(row, "sigAlg"),
            certificate_pem: field(row, "certificatePem"),
            certificate_der: sts_pki::foreign::node_base64(&field(
                row,
                "certificateDer",
            )),
            private_key_pem: field(row, "privateKeyPem"),
            public_key_pem: field(row, "publicKeyPem"),
            subject: field(row, "subject"),
            serial_hex: field(row, "serialHex"),
            not_before: field(row, "notBefore"),
            not_after: field(row, "notAfter"),
            created_at: row["createdAt"].as_i64().unwrap_or(0),
        }
    }
}

impl JwtAuthority {
    /// Node's stored form.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({
            "id": self.id,
            "keyType": self.key_type,
            "alg": self.alg,
            "privateKeyPem": self.private_key_pem,
            "publicKeyPem": self.public_key_pem,
            "jwk": self.jwk,
            "createdAt": self.created_at,
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_json(row: &Json) -> JwtAuthority {
        JwtAuthority {
            id: field(row, "id"),
            key_type: field(row, "keyType"),
            alg: field(row, "alg"),
            private_key_pem: field(row, "privateKeyPem"),
            public_key_pem: field(row, "publicKeyPem"),
            jwk: row["jwk"].clone(),
            created_at: row["createdAt"].as_i64().unwrap_or(0),
        }
    }
}

/// What one realm holds (`spiffe.authorities`), the active authority of
/// each kind first and the retired ones after it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Authorities {
    /// The trust domain its certificates name, fixed when the first was
    /// made; '' before that.
    pub trust_domain: String,
    /// The bundle's sequence; 0 reads as 1.
    pub sequence: i64,
    pub x509: Vec<X509Authority>,
    pub jwt: Vec<JwtAuthority>,
}

impl Authorities {
    /// `sequenceNow()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sequence_now(&self) -> i64 {
        self.sequence.max(1)
    }

    /// `bumpSequence()`: the bundle a consumer holds is out of date.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bump(&mut self) {
        self.sequence = self.sequence_now() + 1;
    }
}

/// A change to what a realm holds. It may be run again over a newer row, so
/// it sets whatever it reports each time.
pub type Change<'a> = &'a mut (dyn FnMut(&mut Authorities) + Send);

/// Where the realms' authorities are kept. **They hold private keys**: a
/// store that writes them down seals them, as Node's keystore does.
#[async_trait]
pub trait AuthorityStore: Send + Sync {
    fn read(&self, realm: &str) -> Result<Authorities, String>;
    /// One atomic read, change and write IN the operation's unit of work,
    /// answering what it wrote. Two changes of one realm at once both
    /// happen, one after the other.
    fn change(
        &self,
        realm: &str,
        change: Change<'_>,
    ) -> Result<Authorities, String>;
    /// The same OUTSIDE it: durable, and seen by every node, before it
    /// answers, whatever becomes of the operation. Refused, nothing of the
    /// change is held here either.
    async fn establish(
        &self,
        realm: &str,
        change: Change<'_>,
    ) -> Result<Authorities, String>;
    /// Whether several nodes share this store.
    fn arbitrates(&self) -> bool;
    /// `read()`, once this node has caught up with the others.
    async fn latest(&self, realm: &str) -> Result<Authorities, String>;
    /// Waits, between two looks at what another node is doing.
    async fn pause(&self, ms: u64);
}

/// The trust realms, the default one named ''.
pub trait Realms: Send + Sync {
    /// Every realm but the default one.
    fn others(&self) -> Vec<String>;
    /// A setting as that realm reads it.
    fn value(&self, realm: &str, key: &str) -> Json;
    /// Why a realm being removed issues nothing more, where one is.
    fn retiring(&self, realm: &str) -> Option<String>;
}

/// What the certificate authority does that waits.
#[async_trait]
pub trait Branch: Send + Sync {
    /// Adopts the realm's branch if another node has built it
    /// (`keystore.refreshPki()`).
    async fn refresh(&self, realm: &str);
    /// A new SPIFFE Issuing CA under the same Root
    /// (`pki.reissueUseCase()`). CPU work: it makes a key.
    async fn reissue(&self, realm: &str) -> Result<(), String>;
}

/// Why there is no authority after an attempt to make one.
enum NotMade {
    /// None was made, or none was offered to the store.
    Nothing(String),
    /// The store did not say that it holds the one it was offered.
    NotStored(String),
}

impl From<NotMade> for String {
    fn from(why: NotMade) -> String {
        match why {
            NotMade::Nothing(why) | NotMade::NotStored(why) => why,
        }
    }
}

/// An authority that took another's place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub realm: String,
    pub trust_domain: String,
    /// `x509-authority` or `jwt-authority`.
    pub unit: &'static str,
    pub from: String,
    pub to: String,
    /// `scheduled` or `requested`.
    pub reason: &'static str,
    pub bundle_changed: bool,
}

/// Who hears of what changed. Told inside the operation, so an observer
/// that acts on the store, or tells anybody outside, does it once the
/// operation has ended well.
pub trait AuthorityObserver: Send + Sync {
    /// `service_signals.keyChanged('spiffe', …)`.
    fn rotated(&self, rotation: &Rotation);
    /// The realm's federated bundles are not what they were
    /// (`onFederationChange()`).
    fn federation_changed(&self, realm: &str);
}

/// The X.509 authority in force.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveAuthority {
    /// `pki` or `self-signed`.
    pub source: &'static str,
    pub id: String,
    pub key_type: String,
    pub subject: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub certificate_pem: String,
    /// The Issuing CA and the Intermediate; nothing for a self-signed one.
    pub chain_pem: Vec<String>,
    pub intermediate_subject: String,
    pub anchor_subject: String,
    pub anchor_not_after: String,
    pub anchor_pem: String,
    pub created_at: i64,
}

/// What the bundle publishes for X.509.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    pub source: &'static str,
    pub id: String,
    pub subject: String,
    pub not_before: String,
    pub not_after: String,
    pub certificate_pem: String,
}

/// What [`SpiffeAuthority::rotate_due`] rotated, by the new ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rotated {
    pub x509: Option<String>,
    pub jwt: Option<String>,
}

/// The issuing authority of every realm (`SpiffeCa`).
pub struct SpiffeAuthority {
    /// `spiffe.trustDomain` as the process started with it.
    pub process_trust_domain: String,
    pub pki: Arc<Authority>,
    pub branch: Arc<dyn Branch>,
    pub store: Arc<dyn AuthorityStore>,
    pub federated: Arc<dyn bundle::FederatedStore>,
    pub federation: Arc<dyn bundle::FederationTrust>,
    pub realms: Arc<dyn Realms>,
    pub claims: Arc<dyn OneTimeValues>,
    pub observer: Arc<dyn AuthorityObserver>,
    pub clock: Arc<dyn Clock>,
    pub random: Arc<dyn Random>,
    /// The served names a held bundle was already reported under.
    // realm: only which log lines were said.
    pub shadows_told: Mutex<HashSet<String>>,
}

/// A realm as a sentence names it.
fn named(realm: &str) -> &str {
    if realm.is_empty() {
        "default"
    } else {
        realm
    }
}

/// `authorityIdOf(pem)`; '' for one that does not read, which names no
/// authority.
fn authority_id(pem: &str) -> String {
    let whole = thumbprint_of(pem);
    whole.iter().flat_map(|all| all.chars()).take(16).collect()
}

/// A moment as `toISOString()` writes it.
fn iso(ms: i64) -> Result<String, String> {
    DateTime::from_timestamp_millis(ms)
        .map(|t| time::iso(&t))
        .ok_or_else(|| "Invalid time value".to_string())
}

/// `publicJwkOf(publicPem)`.
fn public_jwk(public_pem: &str) -> Result<Json, String> {
    JwsKey::from_pem(public_pem)
        .and_then(|key| key.public_jwk())
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "a shared secret has no public key".to_string())
}

/// `thumbprintOf(jwk)`: RFC 7638, the first sixteen characters.
fn thumbprint(jwk: &Json) -> Result<String, String> {
    let members: &[&str] = match jwk["kty"].as_str() {
        Some("RSA") => &["e", "kty", "n"],
        Some("EC") => &["crv", "kty", "x", "y"],
        other => {
            return Err(format!("no RFC 7638 member list for kty {other:?}."))
        }
    };
    let canonical = members
        .iter()
        .map(|m| format!("\"{m}\":{}", jwk[*m]))
        .collect::<Vec<_>>()
        .join(",");
    let key = crate::attest::join_token::token_key(&format!("{{{canonical}}}"));
    Ok(key.chars().take(16).collect())
}

/// `caSubjectFor(template, kind, trustDomain)`.
fn ca_subject(
    template: &str,
    kind: &str,
    trust_domain: &str,
) -> Result<String, String> {
    let rendered = js::trim(template)
        .replace("{kind}", kind)
        .replace("{trustDomain}", trust_domain);
    if rendered.is_empty() {
        return Err("spiffe.caSubject is empty, and a CA certificate needs a \
             subject. Set it to an X.501 name — the default is \
             `CN=iya-sts SPIFFE {kind} ({trustDomain}),O=iya-sts`."
            .into());
    }
    Ok(rendered)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Jwt,
    X509,
}

impl Kind {
    // A hot path, a table's one-line reader: no span.
    fn name(self) -> &'static str {
        match self {
            Kind::Jwt => "jwt",
            Kind::X509 => "x509",
        }
    }
}

impl SpiffeAuthority {
    // A hot path, every reader's one-line helper: no span.
    pub(crate) fn text(&self, realm: &str, key: &str) -> String {
        js::text_or_empty(&self.realms.value(realm, key))
    }

    // A hot path, every reader's one-line helper: no span.
    pub(crate) fn number(&self, realm: &str, key: &str) -> i64 {
        let n = js::number(Some(&self.realms.value(realm, key)));
        if n.is_finite() {
            n as i64
        } else {
            0
        }
    }

    /// `configuredTrustDomain(realmId)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn configured_trust_domain(&self, realm: &str) -> String {
        let own = self.text(realm, "spiffe.trustDomain");
        let name = if own.is_empty() {
            &self.process_trust_domain
        } else {
            &own
        };
        js::trim(name).to_lowercase()
    }

    /// `trustDomainOf(realmId)`: the one its certificates name, or what is
    /// configured before there are any.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trust_domain(&self, realm: &str) -> Result<String, String> {
        Ok(self.domain_of(realm, &self.store.read(realm)?))
    }

    // A hot path, every reader's one-line helper: no span.
    pub(crate) fn domain_of(&self, realm: &str, held: &Authorities) -> String {
        if held.trust_domain.is_empty() {
            self.configured_trust_domain(realm)
        } else {
            held.trust_domain.clone()
        }
    }

    /// `trustDomainDrift(realmId)`: the domain in force and the one now
    /// configured, where they differ.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trust_domain_drift(
        &self,
        realm: &str,
    ) -> Result<Option<(String, String)>, String> {
        let built = self.store.read(realm)?.trust_domain;
        let configured = self.configured_trust_domain(realm);
        let differs = !built.is_empty() && built != configured;
        Ok(differs.then_some((built, configured)))
    }

    /// `servedTrustDomains()`: every trust domain issued in here and its
    /// realm, the default realm's first and the first to use a name its
    /// owner. A realm that cannot be read is an error: a name that is
    /// served must never read as a foreign one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn served_trust_domains(
        &self,
    ) -> Result<Vec<(String, String)>, String> {
        let mut out: Vec<(String, String)> = Vec::new();
        for realm in std::iter::once(String::new()).chain(self.realms.others())
        {
            let name = self.trust_domain(&realm)?;
            if !out.iter().any(|(held, _)| *held == name) {
                out.push((name, realm));
            }
        }
        Ok(out)
    }

    // -----------------------------------------------------------------
    // What is in force.
    // -----------------------------------------------------------------

    // A hot path, every reader's one-line helper: no span.
    pub(crate) fn issuer(&self, realm: &str) -> Option<Json> {
        self.pki.describe_issuer(realm, USE_CASE)
    }

    /// `activeX509Authority(realmId)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn active_x509(
        &self,
        realm: &str,
    ) -> Result<Option<ActiveAuthority>, String> {
        Ok(self.active_of(realm, &self.store.read(realm)?))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn active_of(
        &self,
        realm: &str,
        held: &Authorities,
    ) -> Option<ActiveAuthority> {
        let Some(issuer) = self.issuer(realm) else {
            return held.x509.first().map(own_authority);
        };
        let pem = field(&issuer, "certificatePem");
        Some(ActiveAuthority {
            source: "pki",
            id: authority_id(&pem),
            key_type: field(&issuer, "keyAlg"),
            subject: field(&issuer, "subject"),
            serial_hex: field(&issuer, "serialHex"),
            not_before: field(&issuer, "notBefore"),
            not_after: field(&issuer, "notAfter"),
            certificate_pem: pem,
            chain_pem: issuer["chainPem"]
                .as_array()
                .map(|l| l.iter().map(js::text_or_empty).collect())
                .unwrap_or_default(),
            intermediate_subject: field(&issuer["intermediate"], "subject"),
            anchor_subject: field(&issuer["root"], "subject"),
            anchor_not_after: field(&issuer["root"], "notAfter"),
            anchor_pem: field(&issuer["root"], "certificatePem"),
            created_at: 0,
        })
    }

    /// `trustAnchorsIn(realmId)`: this service's Root, or every self-signed
    /// authority the realm still publishes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trust_anchors(
        &self,
        realm: &str,
    ) -> Result<Vec<TrustAnchor>, String> {
        Ok(self.anchors_of(realm, &self.store.read(realm)?))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn anchors_of(
        &self,
        realm: &str,
        held: &Authorities,
    ) -> Vec<TrustAnchor> {
        if let Some(issuer) = self.issuer(realm) {
            let root = &issuer["root"];
            let pem = field(root, "certificatePem");
            return vec![TrustAnchor {
                source: "pki",
                id: authority_id(&pem),
                subject: field(root, "subject"),
                not_before: field(root, "notBefore"),
                not_after: field(root, "notAfter"),
                certificate_pem: pem,
            }];
        }
        held.x509
            .iter()
            .map(|one| TrustAnchor {
                source: "self-signed",
                id: one.id.clone(),
                subject: one.subject.clone(),
                not_before: one.not_before.clone(),
                not_after: one.not_after.clone(),
                certificate_pem: one.certificate_pem.clone(),
            })
            .collect()
    }

    // -----------------------------------------------------------------
    // Making and establishing.
    // -----------------------------------------------------------------

    /// `makeX509Authority()`: a self-signed authority. CPU work.
    fn make_x509(
        &self,
        realm: &str,
        trust_domain: &str,
    ) -> Result<X509Authority, String> {
        let wanted = self.text(realm, "spiffe.x509KeyType");
        let kind = key_type(&wanted).ok_or_else(|| {
            format!(
                "Unknown SPIFFE X.509 key type: {wanted}. Known types are {}.",
                known_key_types()
            )
        })?;
        let ttl = match self.number(realm, "spiffe.caTtl") {
            0 => 86_400,
            some => some,
        };
        let now = self.clock.now_ms();
        let (private_pem, public_pem) = generate(kind)?;
        let (not_before, not_after) = (iso(now)?, iso(later(now, ttl))?);
        let template = self.text(realm, "spiffe.caSubject");
        let made = sts_pki::x509::issue::issue_certificate(&json!({
            "subject": ca_subject(&template, "CA", trust_domain)?,
            "subjectPublicKey": public_pem,
            "signatureAlg": kind.sig_alg,
            "issuerPrivateKey": private_pem,
            "notBefore": not_before,
            "notAfter": not_after,
            "extensions": ca_extensions(1, trust_domain, false),
        }))
        .map_err(|e| e.to_string())?;
        Ok(X509Authority {
            id: authority_id(&made.pem),
            key_type: kind.id.into(),
            sig_alg: kind.sig_alg.into(),
            certificate_pem: made.pem,
            certificate_der: made.der,
            private_key_pem: private_pem,
            public_key_pem: public_pem,
            subject: made.subject,
            serial_hex: made.serial_hex,
            not_before,
            not_after,
            created_at: now,
        })
    }

    /// `makeJwtAuthority()`. CPU work.
    fn make_jwt(&self, realm: &str) -> Result<JwtAuthority, String> {
        let wanted = self.text(realm, "spiffe.jwtKeyType");
        let kind = key_type(&wanted)
            .ok_or_else(|| format!("Unknown SPIFFE JWT key type: {wanted}."))?;
        let alg = kind.jwt_alg.ok_or_else(|| {
            format!(
                "The SPIFFE JWT authority cannot use {}: {}",
                kind.label, kind.what
            )
        })?;
        let (private_key_pem, public_key_pem) = generate(kind)?;
        let jwk = public_jwk(&public_key_pem)?;
        Ok(JwtAuthority {
            id: format!("spiffe-{}", thumbprint(&jwk)?),
            key_type: kind.id.into(),
            alg: alg.into(),
            private_key_pem,
            public_key_pem,
            jwk,
            created_at: self.clock.now_ms(),
        })
    }

    // Instrumented by its callers.
    fn present(&self, realm: &str, kind: Kind, held: &Authorities) -> bool {
        match kind {
            Kind::Jwt => !held.jwt.is_empty(),
            Kind::X509 => !held.x509.is_empty() || self.issuer(realm).is_some(),
        }
    }

    /// Makes an authority and writes it where there is none; whoever wrote
    /// one first keeps it, and it is what is answered.
    async fn make(
        &self,
        realm: &str,
        kind: Kind,
    ) -> Result<Authorities, NotMade> {
        let name = named(realm);
        let (made, held) = match kind {
            Kind::Jwt => {
                let made = self.make_jwt(realm).map_err(NotMade::Nothing)?;
                let mut set = |held: &mut Authorities| {
                    if held.jwt.is_empty() {
                        held.jwt = vec![made.clone()];
                    }
                };
                let held = self
                    .store
                    .establish(realm, &mut set)
                    .await
                    .map_err(NotMade::NotStored)?;
                (made.id, held)
            }
            Kind::X509 => {
                let domain =
                    self.trust_domain(realm).map_err(NotMade::Nothing)?;
                let made =
                    self.make_x509(realm, &domain).map_err(NotMade::Nothing)?;
                let mut set = |held: &mut Authorities| {
                    if held.x509.is_empty() {
                        held.x509 = vec![made.clone()];
                    }
                };
                let held = self
                    .store
                    .establish(realm, &mut set)
                    .await
                    .map_err(NotMade::NotStored)?;
                (made.id, held)
            }
        };
        let first = match kind {
            Kind::Jwt => held.jwt.first().map(|a| a.id.as_str()),
            Kind::X509 => held.x509.first().map(|a| a.id.as_str()),
        };
        let kind = kind.name();
        if first == Some(made.as_str()) {
            tracing::info!(
                "spiffe: the \"{name}\" realm's own {kind} authority is \
                 {made}."
            );
        } else {
            tracing::info!(
                "spiffe: the \"{name}\" realm's {kind} authority was \
                 established while this one was made; adopting it."
            );
        }
        Ok(held)
    }

    /// `establishOnce()`: at most one node makes the authority; the others
    /// wait for it. Nothing is made where that cannot be known.
    async fn establish_once(
        &self,
        realm: &str,
        kind: Kind,
    ) -> Result<Authorities, String> {
        if !self.store.arbitrates() {
            let held = self.store.read(realm)?;
            if self.present(realm, kind, &held) {
                return Ok(held);
            }
            return Ok(self.make(realm, kind).await?);
        }
        let began = self.clock.now_ms();
        let value = format!("{}:{realm}", kind.name());
        let why = loop {
            let held = self.store.latest(realm).await?;
            if self.present(realm, kind, &held) {
                return Ok(held);
            }
            let claim = self
                .claims
                .claim(ESTABLISH_SCOPE, &value, ESTABLISH_CLAIM_MS)
                .await;
            match claim {
                Claim::Taken(handle) => {
                    let done = match self.store.latest(realm).await {
                        Ok(held) if self.present(realm, kind, &held) => {
                            Ok(held)
                        }
                        Ok(_) => self.make(realm, kind).await,
                        Err(why) => Err(NotMade::Nothing(why)),
                    };
                    // What did not answer may have stored it all the same: the
                    // claim runs out by itself then, and nobody makes a
                    // second one meanwhile.
                    if !matches!(done, Err(NotMade::NotStored(_))) {
                        self.claims.release(&handle).await;
                    }
                    return Ok(done?);
                }
                Claim::Unavailable(why) => {
                    break format!("the store could not be asked: {why}")
                }
                Claim::Used
                    if self.clock.now_ms() - began > ESTABLISH_WAIT_MS =>
                {
                    break format!(
                        "another node held it for {}s",
                        ESTABLISH_WAIT_MS / 1000
                    )
                }
                Claim::Used => self.store.pause(POLL_MS).await,
            }
        };
        let (name, kind) = (named(realm), kind.name());
        tracing::error!(
            "{}spiffe: the \"{name}\" realm's {kind} authority could not be \
             established once for the cluster ({why}).",
            tag(codes::STS_SPIFFE_0076)
        );
        Err(format!(
            "the \"{name}\" realm's {kind} SPIFFE authority could not be \
             established once for this service's nodes, so none was made — \
             two would be two trust anchors for one trust domain."
        ))
    }

    /// `awaitSpiffeIssuer()`: whether the realm's SPIFFE Issuing CA arrives
    /// while its branch is being built, here or on another node.
    async fn await_issuer(&self, realm: &str) -> bool {
        let deadline = self.clock.now_ms() + BRANCH_WAIT_MS;
        loop {
            self.branch.refresh(realm).await;
            if self.issuer(realm).is_some() {
                return true;
            }
            if self.clock.now_ms() >= deadline {
                return false;
            }
            self.store.pause(POLL_MS).await;
        }
    }

    /// `ready(realmId)`: the realm's authorities, made if it has none, and
    /// its trust domain, fixed with the first. What it makes outlives the
    /// operation that asked. CPU work the first time.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn ready(&self, realm: &str) -> Result<Authorities, String> {
        let mut held = self.store.read(realm)?;
        let name = named(realm);
        let domain = self.domain_of(realm, &held);
        if let Err(why) = SpiffeId::parse(&trust_domain_id(&domain)) {
            return Err(format!(
                "the \"{name}\" realm's spiffe.trustDomain is not a valid \
                 trust domain name: {why}. Nothing in this realm can issue an \
                 SVID until it is corrected; every other realm is unaffected."
            ));
        }
        if held.trust_domain.is_empty() {
            let mut fix = |held: &mut Authorities| {
                if held.trust_domain.is_empty() {
                    held.trust_domain.clone_from(&domain);
                }
            };
            held = self.store.establish(realm, &mut fix).await?;
            tracing::info!(
                "spiffe: the \"{name}\" realm's trust domain is {}. It is \
                 fixed now, because what follows names it in certificates.",
                trust_domain_id(&held.trust_domain)
            );
        }
        if held.jwt.is_empty() {
            held = self.establish_once(realm, Kind::Jwt).await?;
        }
        if self.present(realm, Kind::X509, &held)
            || (self.pki.has_root() && self.await_issuer(realm).await)
        {
            return Ok(held);
        }
        held = self.establish_once(realm, Kind::X509).await?;
        if let (None, Some(own)) = (self.issuer(realm), held.x509.first()) {
            tracing::warn!(
                "spiffe: the \"{name}\" realm has no SPIFFE Issuing CA, so \
                 its X.509 authority is SELF-SIGNED ({}, {}, valid until {}) \
                 and IS the trust anchor. Build the realm's certificate \
                 authority on /admin/pki to put it under this service's Root \
                 instead.",
                own.id,
                own.key_type,
                own.not_after
            );
        }
        Ok(held)
    }

    // -----------------------------------------------------------------
    // Rotation.
    // -----------------------------------------------------------------

    /// `rotateX509Authority()`. Under the hierarchy the Issuing CA is
    /// re-issued and the bundle, which publishes the Root, is unchanged; a
    /// self-signed authority is joined by a new one and both are published.
    /// CPU work.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn rotate_x509(
        &self,
        realm: &str,
        scheduled: bool,
    ) -> Result<ActiveAuthority, String> {
        let held = self.ready(realm).await?;
        let mut rotation = Rotation {
            realm: realm.to_string(),
            trust_domain: self.domain_of(realm, &held),
            unit: "x509-authority",
            from: "none".into(),
            to: String::new(),
            reason: reason(scheduled),
            bundle_changed: false,
        };
        if self.issuer(realm).is_some() {
            if let Some(was) = self.active_of(realm, &held) {
                rotation.from = was.id;
            }
            self.branch.reissue(realm).await?;
            let fresh = self.active_of(realm, &held).ok_or_else(|| {
                "The SPIFFE Issuing CA could not be re-issued.".to_string()
            })?;
            rotation.to.clone_from(&fresh.id);
            self.observer.rotated(&rotation);
            tracing::info!(
                "spiffe: the \"{}\" realm's SPIFFE Issuing CA was re-issued \
                 ({}). The bundle is unchanged.",
                named(realm),
                fresh.id
            );
            return Ok(fresh);
        }
        let made = self.make_x509(realm, &rotation.trust_domain)?;
        let retained = self.retained(realm);
        let mut dropped = 0;
        let mut set = |held: &mut Authorities| {
            rotation.from =
                held.x509.first().map_or("none".into(), |a| a.id.clone());
            held.x509.insert(0, made.clone());
            dropped = held.x509.len().saturating_sub(retained);
            held.x509.truncate(retained);
            held.bump();
        };
        self.store.change(realm, &mut set)?;
        rotation.to.clone_from(&made.id);
        rotation.bundle_changed = true;
        self.tell_rotated(&rotation, dropped);
        Ok(own_authority(&made))
    }

    /// `rotateJwtAuthority()`. CPU work.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn rotate_jwt(
        &self,
        realm: &str,
        scheduled: bool,
    ) -> Result<JwtAuthority, String> {
        let held = self.ready(realm).await?;
        let made = self.make_jwt(realm)?;
        let retained = self.retained(realm);
        let (mut from, mut dropped) = (String::new(), 0);
        let mut set = |held: &mut Authorities| {
            from = held.jwt.first().map_or("none".into(), |a| a.id.clone());
            held.jwt.insert(0, made.clone());
            dropped = held.jwt.len().saturating_sub(retained);
            held.jwt.truncate(retained);
            held.bump();
        };
        self.store.change(realm, &mut set)?;
        let rotation = Rotation {
            realm: realm.to_string(),
            trust_domain: self.domain_of(realm, &held),
            unit: "jwt-authority",
            from,
            to: made.id.clone(),
            reason: reason(scheduled),
            bundle_changed: true,
        };
        self.tell_rotated(&rotation, dropped);
        Ok(made)
    }

    /// How many authorities of a kind a realm publishes; the active one
    /// always is.
    fn retained(&self, realm: &str) -> usize {
        usize::try_from(self.number(realm, "spiffe.retainedAuthorities"))
            .unwrap_or(0)
            .max(1)
    }

    fn tell_rotated(&self, rotation: &Rotation, dropped: usize) {
        self.observer.rotated(rotation);
        tracing::info!(
            "spiffe: a new {} ({}) is now active in \"{}\"; {dropped} was \
             dropped, and anything a dropped one signed no longer verifies.",
            rotation.unit,
            rotation.to,
            named(&rotation.realm)
        );
    }

    /// `rotateDue()`: each authority rotated once it is past half its life,
    /// by its own age and never by being asked. The runtime's
    /// `spiffe.authority-rotation` job. CPU work.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn rotate_due(&self, realm: &str) -> Result<Rotated, String> {
        let held = self.ready(realm).await?;
        let now = self.clock.now_ms();
        let mut out = Rotated::default();
        let active = self.active_of(realm, &held);
        let life = active
            .and_then(|a| Some((ms_of(&a.not_before)?, ms_of(&a.not_after)?)));
        if life.is_some_and(|(from, to)| 2 * (now - from) >= to - from) {
            out.x509 = Some(self.rotate_x509(realm, true).await?.id);
        }
        let life = self.number(realm, "spiffe.caTtl").saturating_mul(1000);
        let due = held.jwt.first().is_some_and(|a| {
            let age = now - a.created_at;
            life > 0 && a.created_at != 0 && age.saturating_mul(2) >= life
        });
        if due {
            out.jwt = Some(self.rotate_jwt(realm, true).await?.id);
        }
        Ok(out)
    }

    /// `state(realmId)`: what the console draws. No private key is in it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn state(&self, realm: &str) -> Result<Json, String> {
        let held = self.store.read(realm)?;
        let domain = self.domain_of(realm, &held);
        let active = self.active_of(realm, &held);
        let drift = self
            .trust_domain_drift(realm)?
            .map(|(built, now)| json!({ "built": built, "configured": now }));
        let mut x509: Vec<Json> = Vec::new();
        if let Some(a) = &active {
            x509.push(json!({
                "id": a.id, "active": true, "source": a.source,
                "keyType": a.key_type, "subject": a.subject,
                "serialHex": a.serial_hex, "notBefore": a.not_before,
                "notAfter": a.not_after, "certificatePem": a.certificate_pem,
                "createdAt": a.created_at,
            }));
            let retired = held.x509.iter().skip(1);
            x509.extend(retired.filter(|_| a.source != "pki").map(|a| {
                json!({
                    "id": a.id, "active": false, "source": "self-signed",
                    "keyType": a.key_type, "subject": a.subject,
                    "serialHex": a.serial_hex, "notBefore": a.not_before,
                    "notAfter": a.not_after,
                    "certificatePem": a.certificate_pem,
                    "createdAt": a.created_at,
                })
            }));
        }
        let anchors: Vec<Json> = self
            .anchors_of(realm, &held)
            .into_iter()
            .map(|a| {
                json!({ "id": a.id, "source": a.source, "subject": a.subject,
                        "notBefore": a.not_before, "notAfter": a.not_after,
                        "certificatePem": a.certificate_pem })
            })
            .collect();
        let jwt: Vec<Json> = held
            .jwt
            .iter()
            .enumerate()
            .map(|(i, a)| {
                json!({ "id": a.id, "active": i == 0, "keyType": a.key_type,
                        "alg": a.alg, "jwk": a.jwk,
                        "createdAt": a.created_at })
            })
            .collect();
        let federated: Vec<Json> = self
            .federated_bundles(realm)?
            .iter()
            .map(bundle::Federated::summary)
            .collect();
        let root = active.as_ref().filter(|a| a.source == "pki").map(|a| {
            json!({ "subject": a.anchor_subject,
                    "notAfter": a.anchor_not_after,
                    "certificatePem": a.anchor_pem })
        });
        let active = active.unwrap_or_default();
        Ok(json!({
            "enabled": js::truthy(&self.realms.value(realm, "spiffe.enabled")),
            "realm": realm,
            "trustDomain": domain,
            "trustDomainId": trust_domain_id(&domain),
            "trustDomainDrift": drift,
            "serverId": SpiffeId::server(&domain).map(|i| i.id)
                .unwrap_or_default(),
            "sequence": held.sequence_now(),
            "refreshHint": self.number(realm, "spiffe.refreshHint"),
            "authoritySource": active.source,
            "chainSubjects": active.chain_pem.iter().map(|p| subject_line(p))
                .collect::<Vec<_>>(),
            "chain": active.chain_pem,
            "root": root,
            "intermediate": active.intermediate_subject,
            "trustAnchors": anchors,
            "x509Authorities": x509,
            "jwtAuthorities": jwt,
            "federated": federated,
            "keyTypes": KEY_TYPES.iter().map(|t| json!({
                "id": t.id, "label": t.label, "kind": t.kind,
                "jwtAlg": t.jwt_alg, "what": t.what
            })).collect::<Vec<_>>(),
        }))
    }
}

fn subject_line(pem: &str) -> String {
    match sts_pki::x509::read::Certificate::from_pem(pem) {
        Ok(certificate) => certificate.subject(),
        Err(e) => {
            tracing::error!(
                "{}spiffe: a chain certificate would not parse: {e}",
                tag(codes::STS_SPIFFE_0045)
            );
            "(unreadable)".to_string()
        }
    }
}

fn own_authority(one: &X509Authority) -> ActiveAuthority {
    ActiveAuthority {
        source: "self-signed",
        id: one.id.clone(),
        key_type: one.key_type.clone(),
        subject: one.subject.clone(),
        serial_hex: one.serial_hex.clone(),
        not_before: one.not_before.clone(),
        not_after: one.not_after.clone(),
        certificate_pem: one.certificate_pem.clone(),
        chain_pem: Vec::new(),
        intermediate_subject: String::new(),
        anchor_subject: one.subject.clone(),
        anchor_not_after: one.not_after.clone(),
        anchor_pem: one.certificate_pem.clone(),
        created_at: one.created_at,
    }
}

fn reason(scheduled: bool) -> &'static str {
    if scheduled {
        "scheduled"
    } else {
        "requested"
    }
}

// A hot path, a one-line helper: no span.
pub(crate) fn later(now_ms: i64, seconds: i64) -> i64 {
    now_ms.saturating_add(seconds.saturating_mul(1000))
}

/// A key pair, `(private PKCS#8 PEM, public SPKI PEM)`. CPU work.
fn generate(kind: &KeyType) -> Result<(String, String), String> {
    catalog::key_alg(kind.id)
        .ok_or_else(|| format!("no key is made of type {}", kind.id))?
        .generate()
        .map_err(|e| e.to_string())
}

/// The extensions of a CA certificate that names a trust domain.
fn ca_extensions(path_len: u32, trust_domain: &str, signed: bool) -> Json {
    let mut out = Map::new();
    out.insert(
        "basicConstraints".into(),
        json!({ "present": true, "critical": true, "ca": true,
                "pathLen": path_len }),
    );
    out.insert(
        "keyUsage".into(),
        json!({ "present": true, "critical": true,
                "usages": ["keyCertSign", "cRLSign"] }),
    );
    out.insert(
        "subjectAltName".into(),
        json!({ "present": true, "critical": false,
                "names": [{ "kind": "uri",
                            "value": trust_domain_id(trust_domain) }] }),
    );
    out.insert("subjectKeyIdentifier".into(), json!({ "present": true }));
    if signed {
        out.insert("authorityKeyIdentifier".into(), json!({ "present": true }));
    }
    Json::Object(out)
}

fn der_of(pem: &str) -> Result<Vec<u8>, String> {
    keys::pem_to_der(pem).map_err(|e| e.to_string())
}
