// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The realms' signing key sets as `common/keystore.js` stores them: one
//! `sts_keys` row per realm (`default` for the default realm), the set's
//! JSON blob (`serialise()`) sealed under the realm's `signing-keys` data
//! key.
//!
//! * **Read at the start, held SEALED** (2026-09-06): the decrypt at load is
//!   a check — the wrong key-encryption key stops the service before it
//!   binds, rather than at the first signature hours later — and the
//!   plaintext is not kept; [`KeySets::open`] opens a set when it is used.
//! * **The blob is carried whole.** The RSA signing key, its certificate,
//!   its `kid` and the curve keys are read from it here; every other member
//!   (the post-quantum keys, the encryption keys, the generations, the XML
//!   and BBS keys, the signer groups) is kept exactly as Node wrote it, so a
//!   set this runtime writes back is a set Node can read.
//! * **A save never replaces a newer set** (`replaceKeySet()`'s
//!   `not-newer`): under the row's lock, the stored set wins unless the one
//!   offered is a later generation, so two processes racing to make the
//!   first set agree on the one written first.
//!
//! Not here yet: generating a key set, which is `helpers.js`'s
//! `makeStsKeys()` and a dozen members; `pki:` rows (the certificate
//! authorities) are passed over.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use openssl::sha::sha256;
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::bbs;
use sts_crypto::keys::JwsKey;
use sts_crypto::secrets::dek_id_of;

use crate::driver::{Driver, KeyMerge};
use crate::keystore::{dek_realm, DataKeys, DEK_ROW_PREFIX};

/// What a key set's blob is sealed under.
const LABEL: &str = "signing-keys";
/// What a merge says of a stored set sealed under a data key not held here.
const UNHELD: &str = "the stored key set names a data key not held here: ";
/// A certificate authority's row, not a key set.
pub const PKI_ROW_PREFIX: &str = "pki:";

/// `kidOf()`: `sts-` and the first twelve hex digits of the SHA-256 of the
/// certificate's base64.
pub fn kid_of(cert_b64: &str) -> String {
    let digest = sha256(cert_b64.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
    format!("sts-{}", &hex[..12])
}

/// One realm's key set, opened.
#[derive(Clone, Debug, PartialEq)]
pub struct KeySet {
    pub realm: String,
    pub blob: Json,
}

/// One curve key of a set (`extraKeys`).
#[derive(Clone, Debug, PartialEq)]
pub struct CurveKey {
    pub alg: String,
    pub private_key_pem: String,
    pub public_jwk: Json,
}

impl KeySet {
    /// `credentialSigners`: the dedicated credential signers and the mdoc
    /// authority's keys, as Node writes them.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn credential_signers(&self) -> &[Json] {
        signer_rows(&self.blob)
    }

    fn text(&self, key: &str) -> Option<&str> {
        self.blob
            .get(key)
            .and_then(Json::as_str)
            .filter(|s| !s.is_empty())
    }

    /// The RSA signing key, PKCS#8 PEM.
    pub fn private_key_pem(&self) -> Option<&str> {
        self.text("privateKeyPem")
    }

    /// The certificate the set was born with, base64 DER.
    pub fn cert_b64(&self) -> Option<&str> {
        self.text("certB64")
    }

    /// The signing key's `kid`, from the certificate the set was born with.
    pub fn kid(&self) -> Option<String> {
        self.cert_b64().map(kid_of)
    }

    pub fn created_at(&self) -> f64 {
        self.blob
            .get("createdAt")
            .and_then(Json::as_f64)
            .unwrap_or(0.0)
    }

    /// `generationOf()`.
    pub fn generation(&self) -> i64 {
        generation_of(&self.blob)
    }

    /// Whether the set holds its post-quantum half (`hasMember(blob,
    /// 'pqKeys')`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn has_pq_keys(&self) -> bool {
        has_member(&self.blob, "pqKeys")
    }

    /// `signingKeyFromList(alg, keys.pqKeys)`: the post-quantum signing key
    /// for `alg` — the stored `privateKey` (base64 of the raw bytes
    /// `pq_jose.js` signs with: an ML-DSA seed, an SLH-DSA secret key, a
    /// composite's seed and scalar) as the RFC 9964 `priv` of its AKP JWK —
    /// and its `kid`. Node's sentence where the realm made none.
    fn pq_signer_for(
        &self,
        alg: &str,
    ) -> Result<(sts_crypto::keys::JwsKey, String), String> {
        let found = self
            .blob
            .get("pqKeys")
            .and_then(Json::as_array)
            .and_then(|list| {
                list.iter().find(|one| {
                    one.get("alg").and_then(Json::as_str) == Some(alg)
                })
            })
            .ok_or_else(|| {
                format!("this realm has not made its {} key yet.", alg)
            })?;
        let raw = found
            .get("privateKey")
            .and_then(Json::as_str)
            .and_then(|b| STANDARD.decode(b).ok())
            .ok_or("a post-quantum key with no private half")?;
        let mut jwk = found.get("publicJwk").cloned().unwrap_or(Json::Null);
        let kid = jwk
            .get("kid")
            .and_then(Json::as_str)
            .ok_or("a post-quantum key with no kid")?
            .to_string();
        if let Some(map) = jwk.as_object_mut() {
            map.insert("priv".into(), Json::from(URL_SAFE_NO_PAD.encode(raw)));
        }
        let key = sts_crypto::keys::JwsKey::from_jwk(&jwk)
            .map_err(|e| e.to_string())?;
        Ok((key, kid))
    }

    /// The curve keys, by JOSE `alg`.
    pub fn curve_keys(&self) -> Vec<CurveKey> {
        self.blob
            .get("extraKeys")
            .and_then(Json::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|one| {
                        Some(CurveKey {
                            alg: one.get("alg")?.as_str()?.to_string(),
                            private_key_pem: one
                                .get("privateKeyPem")?
                                .as_str()?
                                .to_string(),
                            public_jwk: one
                                .get("publicJwk")
                                .cloned()
                                .unwrap_or(Json::Null),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// `pq_jose.js`'s `PQ_ALGS`, in Node's order: the three ML-DSA sets, the
/// two SLH-DSA sets, then the seven composites.
pub const PQ_ALGS: [&str; 12] = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHAKE-128s",
    "ML-DSA-44-ES256",
    "ML-DSA-65-ES256",
    "ML-DSA-65-ES384",
    "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519",
    "ML-DSA-65-Ed25519",
    "ML-DSA-87-Ed448",
];

/// `publishedCertificateFor()` over a hierarchy's row in hand.
#[tracing::instrument(level = "debug", skip(row))]
pub fn published_in(
    row: &Json,
    use_case: &str,
    slot: &str,
    kid: &str,
) -> Option<(String, Vec<String>)> {
    let certs = row.get("certs")?;
    let held = certs
        .get(format!("{}:{}@{}", use_case, slot, kid))
        .or_else(|| {
            certs.get(format!("{}:{}", use_case, slot)).filter(|plain| {
                plain.get("kid").and_then(Json::as_str) == Some(kid)
            })
        })?;
    let strip = |pem: &str| -> String {
        pem.lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>()
            .split_whitespace()
            .collect()
    };
    let cert = strip(held.get("certificatePem")?.as_str()?);
    let chain = held
        .get("chainPem")
        .and_then(Json::as_array)
        .map(|list| list.iter().filter_map(Json::as_str).map(strip).collect())
        .unwrap_or_default();
    Some((cert, chain))
}

/// `isPqJwsAlg()`.
// Hot path (every signature): no span.
pub fn is_pq_alg(alg: &str) -> bool {
    PQ_ALGS.contains(&alg)
}

/// `KEY_SET_MEMBERS`: the members a set may gain after it was made.
const KEY_SET_MEMBERS: [&str; 11] = [
    "pqKeys",
    "vciRequestEncKey",
    "refreshTokenEncKeys",
    "requestObjectEncKeys",
    "xmlKey",
    "bbsKey",
    "signerGroups",
    "browserDeviceKeys",
    "kemEncKeys",
    "vcApiKeys",
    "credentialSigners",
];

/// `hasMember(blob, member)`: an empty list is none.
fn has_member(blob: &Json, member: &str) -> bool {
    match blob.get(member) {
        None | Some(Json::Null) | Some(Json::Bool(false)) => false,
        Some(Json::Array(list)) => !list.is_empty(),
        Some(Json::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `decideKeys(stored, offered)`'s union for ONE GENERATION OF ONE SET (the
/// same `certB64`): every member the stored set lacks and the offer has is
/// taken. `None` where nothing is added, or where the offer is another set
/// or another generation — the stored one is then kept, as Node keeps it.
/// The rotation half of `decideKeys()` is [`KeySets::save`]'s.
#[tracing::instrument(level = "debug", skip_all)]
pub fn joined_members(stored: &Json, offered: &Json) -> Option<Json> {
    if generation_of(stored) != generation_of(offered)
        || stored.get("certB64") != offered.get("certB64")
    {
        return None;
    }
    let mut joined = stored.clone();
    let mut added = 0;
    for member in KEY_SET_MEMBERS {
        if !has_member(stored, member) && has_member(offered, member) {
            if let Some(map) = joined.as_object_mut() {
                map.insert(member.to_string(), offered[member].clone());
                added += 1;
            }
        }
    }
    // The credential signers grow one key family at a time, BY SLOT: a
    // credential signed with the stored key must go on verifying, so a race
    // never replaces it.
    if has_member(stored, CREDENTIAL_SIGNERS) {
        let fresh: Vec<Json> = signer_rows(offered)
            .iter()
            .filter(|one| {
                !signer_rows(stored).iter().any(|r| r["slot"] == one["slot"])
            })
            .cloned()
            .collect();
        if !fresh.is_empty() {
            if let Some(Json::Array(held)) = joined.get_mut(CREDENTIAL_SIGNERS)
            {
                held.extend(fresh);
                added += 1;
            }
        }
    }
    (added > 0).then_some(joined)
}

const CREDENTIAL_SIGNERS: &str = "credentialSigners";
const BBS_KEY: &str = "bbsKey";
const VC_API_KEYS: &str = "vcApiKeys";
/// `VC_API_KEY_SPECS`: the member, the curve and the algorithm.
const VC_API_KEY_SPECS: [(&str, &str, &str); 3] = [
    ("ed25519", "Ed25519", "EdDSA"),
    ("p256", "P-256", "ES256"),
    ("p384", "P-384", "ES384"),
];

fn signer_rows(blob: &Json) -> &[Json] {
    blob.get(CREDENTIAL_SIGNERS)
        .and_then(Json::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `pqKeyFrom(alg, generate(alg))` for every one of `PQ_ALGS`: `{ alg,
/// privateKey, publicJwk }` with the raw private bytes in base64 and the
/// public half as `akpPublicJwk()` writes it, its `kid` `sts-<alg>-` and
/// eight hex digits of SHA-256 over the base64 of the public key.
#[tracing::instrument(level = "debug")]
pub fn generate_pq_keys() -> Result<Vec<Json>, String> {
    let mut out = Vec::new();
    for alg in PQ_ALGS {
        let key =
            sts_crypto::jws::generate_key(alg).map_err(|e| e.to_string())?;
        let sts_crypto::keys::Material::Akp {
            public,
            private: Some(private),
            ..
        } = key.material
        else {
            return Err(format!("{} made no raw key pair", alg));
        };
        let material = STANDARD.encode(&public);
        let digest = sha256(material.as_bytes());
        let hex: String = digest
            .iter()
            .take(4)
            .map(|b| format!("{:02x}", b))
            .collect();
        out.push(serde_json::json!({
            "alg": alg,
            "privateKey": STANDARD.encode(&private),
            "publicJwk": {
                "kty": "AKP",
                "alg": alg,
                "use": "sig",
                "pub": URL_SAFE_NO_PAD.encode(&public),
                "kid": format!("sts-{}-{}", alg.to_lowercase(), hex),
            },
        }));
    }
    Ok(out)
}

fn generation_of(blob: &Json) -> i64 {
    blob.pointer("/generations/generation")
        .and_then(Json::as_f64)
        .map(|n| n as i64)
        .unwrap_or(0)
}

/// What a save did.
#[derive(Clone, Debug, PartialEq)]
pub enum Saved {
    /// The set offered is the stored one now.
    Written,
    /// The store held a set at least as new; it is the one held here now.
    Kept(Box<KeySet>),
}

/// Every realm's key set, held sealed.
pub struct KeySets {
    /// `None` where keys do not persist (development): the sets are then
    /// held in memory, made per start, as Node's are.
    driver: Option<Arc<dyn Driver>>,
    keys: Arc<DataKeys>,
    // realm: forgotten with it.
    sealed: Mutex<BTreeMap<String, String>>,
    /// The `pki:` rows, by scope, sealed.
    // realm: forgotten with it.
    pki: Mutex<BTreeMap<String, String>>,
    // realm: forgotten with it.
    plain: Mutex<BTreeMap<String, Json>>,
    /// One set made at a time, so a burst of first requests makes one.
    making: tokio::sync::Mutex<()>,
    /// What [`KeySets::holds_signing_key`] read out of each sealed row, by
    /// realm, with the row it read: a replaced row is read again.
    signing_spkis: Mutex<SigningSpkis>,
    /// `oid4vci.requestEncryptionKeyBits` of a realm.
    sizes: OnceLock<KeyBits>,
}

/// The modulus a realm asks for, by the realm's id.
pub type KeyBits = Arc<dyn Fn(&str) -> u32 + Send + Sync>;

/// The modulus where nobody says another.
const RSA_BITS: u32 = 2048;

type SigningSpkis = BTreeMap<String, (String, Vec<Vec<u8>>)>;

/// The public keys a set signs tokens and XML with, as the DER of each
/// certificate states them.
fn signing_spkis_of(blob: &Json) -> Vec<Vec<u8>> {
    [&blob["certPem"], &blob["xmlKey"]["certPem"]]
        .into_iter()
        .filter_map(Json::as_str)
        .filter_map(|pem| sts_crypto::jws::certificate_spki_der(pem).ok())
        .collect()
}

impl KeySets {
    pub fn new(driver: Arc<dyn Driver>, keys: Arc<DataKeys>) -> Arc<KeySets> {
        Arc::new(KeySets {
            driver: Some(driver),
            keys,
            sealed: Mutex::new(BTreeMap::new()),
            pki: Mutex::new(BTreeMap::new()),
            plain: Mutex::new(BTreeMap::new()),
            making: tokio::sync::Mutex::new(()),
            signing_spkis: Mutex::new(BTreeMap::new()),
            sizes: OnceLock::new(),
        })
    }

    /// Sets held in memory only: development, where a key regenerated per
    /// start is what makes two instances of this service impossible to
    /// confuse.
    pub fn ephemeral() -> Arc<KeySets> {
        Arc::new(KeySets {
            driver: None,
            keys: DataKeys::none(),
            sealed: Mutex::new(BTreeMap::new()),
            pki: Mutex::new(BTreeMap::new()),
            plain: Mutex::new(BTreeMap::new()),
            making: tokio::sync::Mutex::new(()),
            signing_spkis: Mutex::new(BTreeMap::new()),
            sizes: OnceLock::new(),
        })
    }

    /// Says how large the key is that a wallet encrypts its credential
    /// request to. It is asked when a realm's set is made, and a set that
    /// exists keeps its key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sized_by(&self, bits: KeyBits) {
        if self.sizes.set(bits).is_err() {
            tracing::debug!("the key sets are told their sizes already");
        }
    }

    /// Whether the sets are written to the store.
    pub fn durable(&self) -> bool {
        self.driver.is_some()
    }

    fn plain(&self) -> MutexGuard<'_, BTreeMap<String, Json>> {
        self.plain.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `stsKeysFor()`: the realm's set, made on first use where there is
    /// none — off the async threads, since an RSA key is a tenth of a second
    /// — and stored; a set another process stored first is the one used.
    pub async fn open_or_make(&self, realm: &str) -> Result<KeySet, String> {
        if let Some(set) = self.open(realm) {
            return Ok(set);
        }
        let _one = self.making.lock().await;
        if let Some(set) = self.open(realm) {
            return Ok(set);
        }
        let now = sts_core::time::now_ms_f64() as i64;
        let bits = self.sizes.get().map_or(RSA_BITS, |bits| bits(realm));
        let make = move || generate_key_set_of(now, bits);
        let made = tokio::task::spawn_blocking(make)
            .await
            .map_err(|e| e.to_string())??;
        match self.save(realm, &made).await? {
            Saved::Written => {
                tracing::info!(
                    "keystore: the \"{}\" realm had no key set; one was made{}.",
                    dek_realm(realm),
                    if self.durable() { " and stored" } else { " for this run" }
                );
                Ok(KeySet {
                    realm: dek_realm(realm),
                    blob: made,
                })
            }
            Saved::Kept(theirs) => Ok(*theirs),
        }
    }

    /// `pqKeysForAsync()`: the realm's set WITH its post-quantum half,
    /// made on first use — a key for each of `PQ_ALGS`, off the async
    /// threads — and joined to the stored set under Node's rule
    /// (`decideKeys()`: the same set at the same generation gains a member
    /// it lacked). A set another process gave its keys first is the one
    /// answered: every node signs with, and publishes, one set.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn with_pq_keys(&self, realm: &str) -> Result<KeySet, String> {
        let set = self.open_or_make(realm).await?;
        if set.has_pq_keys() {
            return Ok(set);
        }
        let _one = self.making.lock().await;
        // The store first: another process may have made them meanwhile.
        if self.durable() {
            self.adopt(&dek_realm(realm)).await?;
        }
        let set = match self.open(realm) {
            Some(set) => set,
            None => return Err("no key set is held for this realm".into()),
        };
        if set.has_pq_keys() {
            return Ok(set);
        }
        let started = sts_core::time::now_ms_f64();
        let made = tokio::task::spawn_blocking(generate_pq_keys)
            .await
            .map_err(|e| e.to_string())??;
        let count = made.len();
        let mut offered = set.blob.clone();
        if let Some(map) = offered.as_object_mut() {
            map.insert("pqKeys".into(), Json::Array(made));
        }
        let kept = self.join(realm, &offered).await?;
        tracing::info!(
            "The post-quantum signing keys were generated for the \"{}\" \
             realm: {} key(s) in {}ms.",
            dek_realm(realm),
            count,
            (sts_core::time::now_ms_f64() - started) as i64
        );
        Ok(kept)
    }

    /// `bbsKeyFor()`: the realm's set WITH its BBS key, made on first use
    /// and joined as [`KeySets::with_pq_keys`] joins those: a pair this
    /// process made and another's was stored before is dropped, because
    /// every node signs with, and publishes, one key.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn with_bbs_key(&self, realm: &str) -> Result<KeySet, String> {
        let set = self.open_or_make(realm).await?;
        if set.bbs_key().is_some() {
            return Ok(set);
        }
        let _one = self.making.lock().await;
        // The store first: another process may have made it meanwhile.
        if self.durable() {
            self.adopt(&dek_realm(realm)).await?;
        }
        let set = self
            .open(realm)
            .ok_or("no key set is held for this realm")?;
        if set.bbs_key().is_some() {
            return Ok(set);
        }
        let made = tokio::task::spawn_blocking(bbs::generate_key_pair)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let mut offered = set.blob;
        offered[BBS_KEY] = serde_json::json!({
            "secretKey": STANDARD.encode(&made.secret),
            "publicKey": STANDARD.encode(&made.public),
        });
        let kept = self.join(realm, &offered).await?;
        let held = kept.bbs_key().ok_or("the BBS key was not kept")?;
        tracing::info!(
            "The \"{}\" realm signs with the BBS key {}{}.",
            dek_realm(realm),
            bbs::kid_of(&held.public),
            if held.public == made.public {
                ", which was made here"
            } else {
                ": another process made it first"
            }
        );
        Ok(kept)
    }

    /// `vcApiKeysFor()`: the realm's set WITH the VC API's three keys, made
    /// on first use and joined as [`KeySets::with_bbs_key`] joins that one.
    /// They sign what the VC API issues and nothing else, are in no JWKS,
    /// and never rotate: a did:key IS its key.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn with_vc_api_keys(
        &self,
        realm: &str,
    ) -> Result<KeySet, String> {
        let set = self.open_or_make(realm).await?;
        if set.vc_api_key("P-384").is_some() {
            return Ok(set);
        }
        let _one = self.making.lock().await;
        // The store first: another process may have made them meanwhile.
        if self.durable() {
            self.adopt(&dek_realm(realm)).await?;
        }
        let set = self
            .open(realm)
            .ok_or("no key set is held for this realm")?;
        if set.vc_api_key("P-384").is_some() {
            return Ok(set);
        }
        let made = tokio::task::spawn_blocking(vc_api_keys)
            .await
            .map_err(|e| e.to_string())??;
        let mut offered = set.blob;
        offered[VC_API_KEYS] = made;
        let kept = self.join(realm, &offered).await?;
        tracing::info!(
            "VC-API keys were added to the \"{}\" realm's key set.",
            dek_realm(realm)
        );
        Ok(kept)
    }

    /// `joinCredentialSigners()`: the realm's dedicated credential signers
    /// gain `rows`. A slot another process filled first keeps that
    /// process's key, so the caller signs with what is answered and not
    /// with what it made.
    #[tracing::instrument(level = "debug", skip(self, rows))]
    pub async fn join_credential_signers(
        &self,
        realm: &str,
        rows: Vec<Json>,
    ) -> Result<KeySet, String> {
        let set = self.open_or_make(realm).await?;
        let _one = self.making.lock().await;
        let set = self.open(realm).unwrap_or(set);
        let mut offered = set.blob;
        let fresh: Vec<Json> = rows
            .into_iter()
            .filter(|one| {
                !signer_rows(&offered)
                    .iter()
                    .any(|r| r["slot"] == one["slot"])
            })
            .collect();
        if let Some(map) = offered.as_object_mut() {
            let held = map
                .entry(CREDENTIAL_SIGNERS)
                .or_insert_with(|| Json::Array(Vec::new()));
            match held {
                Json::Array(held) => held.extend(fresh),
                other => *other = Json::Array(fresh),
            }
        }
        self.join(realm, &offered).await
    }

    /// One set's new members written (`writeKeysNow()` with
    /// `decideKeys()`): under the row's lock where the driver merges, the
    /// stored set joined with the offer's members; an upsert where it does
    /// not, as Node's non-arbitrating store. Answers the set held after.
    async fn join(
        &self,
        realm: &str,
        offered: &Json,
    ) -> Result<KeySet, String> {
        let id = dek_realm(realm);
        let Some(driver) = self.driver.clone() else {
            let mut plain = self.plain();
            let next = match plain.get(&id) {
                Some(held) => joined_members(held, offered),
                None => Some(offered.clone()),
            };
            if let Some(next) = next {
                plain.insert(id.clone(), next);
            }
            let blob = plain.get(&id).cloned().unwrap_or(Json::Null);
            return Ok(KeySet { realm: id, blob });
        };
        let stored = if driver.merges_keys() {
            self.keys.load(false).await?;
            // The data key the joined row is sealed under lands first.
            if !self.keys.ensure_dek(LABEL, realm) {
                return Err("no key-encryption key is held".into());
            }
            self.keys.settle().await?;
            let keys = self.keys.clone();
            let mine = offered.clone();
            let realm_owned = realm.to_string();
            let merge: KeyMerge = Arc::new(move |current: Option<&str>| {
                let next = match current {
                    None => Some(mine.clone()),
                    Some(current) => {
                        let held: Json = keys
                            .open(current, LABEL)
                            .ok_or_else(|| format!("{}{}", UNHELD, realm_owned))
                            .and_then(|plain| {
                                serde_json::from_str(&plain)
                                    .map_err(|e| e.to_string())
                            })?;
                        joined_members(&held, &mine)
                    }
                };
                match next {
                    None => Ok(None),
                    Some(blob) => keys
                        .seal(&blob.to_string(), LABEL, &realm_owned)
                        .map(Some)
                        .ok_or_else(|| {
                            "the joined key set could not be sealed".into()
                        }),
                }
            });
            driver
                .merge_keys(&id, merge)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("the store answered no key set")?
        } else {
            let cipher = self
                .keys
                .seal(&offered.to_string(), LABEL, realm)
                .ok_or_else(|| "no key-encryption key is held".to_string())?;
            self.keys.settle().await?;
            driver
                .save_keys(&id, &cipher)
                .await
                .map_err(|e| e.to_string())?;
            cipher
        };
        let blob = self.open_row(&id, &stored)?;
        self.held().insert(id.clone(), stored);
        Ok(KeySet { realm: id, blob })
    }

    /// `helpers.holdsSigningKey()` (#2479): whether a certificate carries a
    /// key that some realm of this process signs with. It reads the sets
    /// already made and makes none. Asked only of a certificate whose key
    /// the floor for a partner's refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn holds_signing_key(&self, certificate: &str) -> bool {
        let Ok(asked) = sts_crypto::jws::certificate_spki_der(certificate)
        else {
            return false;
        };
        if self
            .plain()
            .values()
            .any(|blob| signing_spkis_of(blob).contains(&asked))
        {
            return true;
        }
        let rows = self.held().clone();
        let mut read = self
            .signing_spkis
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        read.retain(|realm, _| rows.contains_key(realm));
        for (realm, cipher) in rows {
            if read.get(&realm).is_none_or(|(of, _)| *of != cipher) {
                let keys = match self.open_row(&realm, &cipher) {
                    Ok(blob) => signing_spkis_of(&blob),
                    Err(why) => {
                        tracing::error!("keystore: {why}");
                        continue;
                    }
                };
                read.insert(realm, (cipher, keys));
            }
        }
        read.values().any(|(_, keys)| keys.contains(&asked))
    }

    fn held(&self) -> MutexGuard<'_, BTreeMap<String, String>> {
        self.sealed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a stored row, or says why it will not open — THE MOST
    /// IMPORTANT ERROR HERE: the likely cause is the wrong key-encryption
    /// key, and the wrong response is to make a new signing key.
    ///
    /// One row of the table the key sets and the certificate authorities
    /// share, by its key, which says which of the two it is: each is sealed
    /// under a data key of its own class, and read as the class it is.
    fn open_row(&self, realm: &str, cipher: &str) -> Result<Json, String> {
        if dek_id_of(cipher).is_none() {
            return Err(format!(
                "{}the stored key material for the \"{}\" realm was written before data encryption keys (#391), \
                 and this build does not read that format. Recreate the store: this service will not start rather \
                 than generate new signing keys over it.",
                tag(codes::STS_KEYS_0095),
                realm
            ));
        }
        let label = if realm.starts_with(PKI_ROW_PREFIX) {
            PKI_LABEL
        } else {
            LABEL
        };
        let plain = self.keys.open(cipher, label).ok_or_else(|| {
            format!(
                "{}the stored key material for the \"{}\" realm could not be decrypted. The key-encryption key is \
                 almost certainly not the one it was encrypted with (provider: file). This service will NOT start \
                 rather than generate a new signing key, because doing that would silently stop every token it has \
                 ever issued from verifying.",
                tag(codes::STS_KEYS_0029),
                realm
            )
        })?;
        serde_json::from_str(&plain).map_err(|e| {
            format!(
                "{}the stored key material for the \"{}\" realm decrypted to something that is not a key set: {}",
                tag(codes::STS_KEYS_0029),
                realm,
                e
            )
        })
    }

    /// Reads every stored key set, checks that each opens, and holds them
    /// sealed. Fatal when one will not open. Answers how many were read.
    pub async fn load(&self) -> Result<usize, String> {
        let Some(driver) = self.driver.clone() else {
            return Ok(0);
        };
        let rows = driver.load_keys().await.map_err(|e| {
            format!(
                "{}the stored key material could not be read: {}",
                tag(codes::STS_KEYS_0028),
                e
            )
        })?;
        self.keys.load_from(&rows, true).await?;
        let mut loaded = 0;
        for (realm, cipher) in rows {
            if realm.starts_with(DEK_ROW_PREFIX) {
                continue;
            }
            // A CERTIFICATE AUTHORITY'S ROW is checked the same way and held
            // apart: it shares the table on purpose, told apart by its key.
            if let Some(scope) = realm.strip_prefix(PKI_ROW_PREFIX) {
                self.open_row(&realm, &cipher)?;
                self.hierarchies().insert(scope.to_string(), cipher);
                continue;
            }
            self.open_row(&realm, &cipher)?;
            self.held().insert(realm, cipher);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// `applyStoredChange()`: another process wrote this row, so the row
    /// in the store now is the one every process uses. It reads the CURRENT
    /// row rather than replaying the change, so a late or repeated change is
    /// safe, and the store arbitrated the write (first writer wins), so
    /// adopting it strands only what this process signed in the window
    /// before the write it lost. A row that will not open here is said,
    /// with its code, and the set held stays; a row the store no longer
    /// holds is dropped. Answers whether anything held changed.
    pub async fn adopt(&self, row_key: &str) -> Result<bool, String> {
        let Some(driver) = self.driver.clone() else {
            return Ok(false);
        };
        if row_key.starts_with(DEK_ROW_PREFIX) {
            return Ok(false);
        }
        let rows = driver.load_keys().await.map_err(|e| {
            format!(
                "{}the stored key material could not be read: {}",
                tag(codes::STS_KEYS_0028),
                e
            )
        })?;
        let current =
            rows.into_iter().find(|(k, _)| k == row_key).map(|(_, c)| c);
        let pki = row_key.strip_prefix(PKI_ROW_PREFIX);
        let held = match pki {
            Some(scope) => self.hierarchies().get(scope).cloned(),
            None => self.held().get(row_key).cloned(),
        };
        if held == current {
            return Ok(false);
        }
        let Some(cipher) = current else {
            match pki {
                Some(scope) => self.hierarchies().remove(scope),
                None => self.held().remove(row_key),
            };
            return Ok(true);
        };
        // Sealed, perhaps, under a data key made a moment ago elsewhere.
        if self.open_row(row_key, &cipher).is_err() {
            self.keys.load(false).await?;
        }
        if let Err(e) = self.open_row(row_key, &cipher) {
            tracing::error!("keystore: {} The set held here is kept.", e);
            return Ok(false);
        }
        match pki {
            Some(scope) => {
                self.hierarchies().insert(scope.to_string(), cipher);
            }
            None => {
                tracing::info!(
                    "keystore: the \"{}\" realm's key set was replaced by another process; it is the one used here now.",
                    row_key
                );
                self.held().insert(row_key.to_string(), cipher);
            }
        }
        Ok(true)
    }

    fn hierarchies(&self) -> MutexGuard<'_, BTreeMap<String, String>> {
        self.pki.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `pki.js`'s publishedCertificateFor(): the certificate the scope's
    /// hierarchy issued over a key in a slot — `certs["<use>:<slot>@<kid>"]`,
    /// or the slot's plain record when it names that kid — as `(certificate
    /// base64, chain base64 leaf-side first)`. `None` while no hierarchy has
    /// certified it, when the key's self-signed certificate is what is
    /// published.
    pub fn published_certificate_for(
        &self,
        realm: &str,
        use_case: &str,
        slot: &str,
        kid: &str,
    ) -> Option<(String, Vec<String>)> {
        let scope = dek_realm(realm);
        let cipher = self.hierarchies().get(&scope).cloned()?;
        let row = match self
            .open_row(&format!("{}{}", PKI_ROW_PREFIX, scope), &cipher)
        {
            Ok(row) => row,
            Err(e) => {
                tracing::error!("keystore: {}", e);
                return None;
            }
        };
        published_in(&row, use_case, slot, kid)
    }

    /// `keystore.pkiFor(scope)`: a certificate authority's row — a realm's
    /// hierarchy, or the service's (`*service`) — opened, or `None`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pki_row(&self, scope: &str) -> Option<Json> {
        let scope = dek_realm(scope);
        let cipher = self.hierarchies().get(&scope).cloned()?;
        match self.open_row(&format!("{}{}", PKI_ROW_PREFIX, scope), &cipher) {
            Ok(row) => Some(row),
            Err(e) => {
                tracing::error!("keystore: {}", e);
                None
            }
        }
    }

    /// The realms holding a set (`default` for the default realm).
    pub fn realms(&self) -> Vec<String> {
        let mut all: Vec<String> = self.held().keys().cloned().collect();
        all.extend(self.plain().keys().cloned());
        all.sort();
        all.dedup();
        all
    }

    /// One realm's set, opened now and not kept; `None` where there is none
    /// or it will not open (said, with its code).
    pub fn open(&self, realm: &str) -> Option<KeySet> {
        let id = dek_realm(realm);
        if let Some(blob) = self.plain().get(&id).cloned() {
            return Some(KeySet { realm: id, blob });
        }
        let cipher = self.held().get(&id).cloned()?;
        match self.open_row(&id, &cipher) {
            Ok(blob) => Some(KeySet { realm: id, blob }),
            Err(e) => {
                tracing::error!("keystore: {}", e);
                None
            }
        }
    }

    /// Writes a realm's set, sealed — unless the store holds one at least as
    /// new, which is then the one held here.
    pub async fn save(
        &self,
        realm: &str,
        blob: &Json,
    ) -> Result<Saved, String> {
        let id = dek_realm(realm);
        let Some(driver) = self.driver.clone() else {
            // In memory: a newer set replaces, an older one is not taken.
            let mut plain = self.plain();
            if let Some(held) = plain.get(&id) {
                if generation_of(held) >= generation_of(blob) {
                    return Ok(Saved::Kept(Box::new(KeySet {
                        realm: id,
                        blob: held.clone(),
                    })));
                }
            }
            plain.insert(id, blob.clone());
            return Ok(Saved::Written);
        };
        let offered = generation_of(blob);
        let cipher = self
            .keys
            .seal(&blob.to_string(), LABEL, realm)
            .ok_or_else(|| "no key-encryption key is held".to_string())?;
        // The data key first: nothing is stored before the key it was
        // sealed under.
        self.keys.settle().await?;
        let stored = if driver.merges_keys() {
            // THE OTHER PROCESSES' DATA KEYS FIRST (`writeAfterDeks()`): the
            // stored set may be sealed under one made a moment ago, and a set
            // that will not open here is never taken for an older one. A
            // merge that still meets one reads the rows again and tries once
            // more; past that it refuses rather than overwrite.
            let mut outcome = Err(String::new());
            for _ in 0..2 {
                self.keys.load(false).await?;
                let mine = cipher.clone();
                let keys = self.keys.clone();
                let realm_id = id.clone();
                let merge: KeyMerge = Arc::new(move |current: Option<&str>| {
                    let Some(current) = current else {
                        return Ok(Some(mine.clone()));
                    };
                    let held = keys
                        .open(current, LABEL)
                        .ok_or_else(|| format!("{}{}", UNHELD, realm_id))
                        .and_then(|plain| {
                            serde_json::from_str::<Json>(&plain)
                                .map_err(|e| e.to_string())
                        })?;
                    if generation_of(&held) >= offered {
                        tracing::info!(
                            "keystore: the \"{}\" realm's key set in the store is not older than the one offered; \
                             it is kept.",
                            realm_id
                        );
                        Ok(None)
                    } else {
                        Ok(Some(mine.clone()))
                    }
                });
                outcome = driver
                    .merge_keys(&id, merge)
                    .await
                    .map_err(|e| e.to_string());
                match &outcome {
                    Err(e) if e.contains(UNHELD) => continue,
                    _ => break,
                }
            }
            outcome?.unwrap_or(cipher.clone())
        } else {
            driver
                .save_keys(&id, &cipher)
                .await
                .map_err(|e| e.to_string())?;
            cipher.clone()
        };
        self.held().insert(id.clone(), stored.clone());
        if stored == cipher {
            return Ok(Saved::Written);
        }
        let theirs = self.open_row(&id, &stored)?;
        Ok(Saved::Kept(Box::new(KeySet {
            realm: id,
            blob: theirs,
        })))
    }
}

// ---------------------------------------------------------------------------
// A CERTIFICATE AUTHORITY'S ROW WRITTEN (#444 phase 6, `keystore.js`'s
// `holdAndWritePki()` and `writePkiNow()`). The row is sealed under the
// scope's `pki-hierarchy` data key and, where the driver merges, written
// under the row's lock by a three-way merge the CALLER decides (`sts-pki`'s
// `pki_merge.js` port: this crate holds the keys, that one the rules) from
// the row this process last read or wrote (`pkiBase`), its own, and what the
// store holds now. Without a merging driver it is the upsert Node's is. No
// driver at all (development) holds nothing here: the hierarchy lives in the
// authority's own memory, as Node's does when nothing persists.
// ---------------------------------------------------------------------------

/// The data class a hierarchy is sealed under.
const PKI_LABEL: &str = "pki-hierarchy";

/// The three-way merge of a hierarchy: `(base, mine, theirs)` opened,
/// answering the row to write. Asked again when the transaction it is made
/// in is run again.
pub type PkiMerge =
    Arc<dyn Fn(Option<Json>, Json, Option<Json>) -> Json + Send + Sync>;

impl KeySets {
    /// `pkiAll()`: the scopes holding a hierarchy.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pki_scopes(&self) -> Vec<String> {
        self.hierarchies().keys().cloned().collect()
    }

    /// `pkiFor()` by the scope's own id (`*service`, `*process`, a realm,
    /// `default`), as the row key spells it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn pki_row_exact(&self, scope: &str) -> Option<Json> {
        let cipher = self.hierarchies().get(scope).cloned()?;
        match self.open_row(&format!("{}{}", PKI_ROW_PREFIX, scope), &cipher) {
            Ok(row) => Some(row),
            Err(e) => {
                tracing::error!("keystore: {}", e);
                None
            }
        }
    }

    /// `writePkiNow()`: seals the row and writes it; `None` stores an empty
    /// hierarchy, which Node reads back as none. Answers the row the store
    /// holds afterwards (theirs merged in, where another writer was there
    /// first), which is then the one held here.
    #[tracing::instrument(level = "debug", skip(self, row, merge))]
    pub async fn write_pki(
        &self,
        scope: &str,
        row: Option<Json>,
        merge: PkiMerge,
    ) -> Result<Option<Json>, String> {
        let Some(driver) = self.driver.clone() else {
            return Ok(row);
        };
        let key = format!("{}{}", PKI_ROW_PREFIX, scope);
        let mine = row.clone().unwrap_or_else(|| json!({}));
        let cipher = self
            .keys
            .seal(&mine.to_string(), PKI_LABEL, scope)
            .ok_or_else(|| {
                format!(
                    "{}keystore: the \"{}\" realm's certificate authority CANNOT BE WRITTEN — no \
                     key-encryption key was read.",
                    tag(codes::STS_KEYS_0041),
                    scope
                )
            })?;
        self.keys.settle().await?;
        let base_cipher = self.hierarchies().get(scope).cloned();
        let stored = if driver.merges_keys() && row.is_some() {
            self.keys.load(false).await?;
            let keys = self.keys.clone();
            let id = scope.to_string();
            let sealed = cipher.clone();
            let open = move |c: &str| -> Option<Json> {
                keys.open(c, PKI_LABEL)
                    .and_then(|p| serde_json::from_str(&p).ok())
            };
            let keys2 = self.keys.clone();
            let decide: KeyMerge = Arc::new(move |current: Option<&str>| {
                if current.map(str::to_string) == base_cipher {
                    return Ok(Some(sealed.clone()));
                }
                let base = base_cipher.as_deref().and_then(&open);
                let theirs = match current {
                    Some(c) => Some(
                        open(c).ok_or_else(|| format!("{}{}", UNHELD, id))?,
                    ),
                    None => None,
                };
                let merged = merge(base, mine.clone(), theirs);
                keys2
                    .seal(&merged.to_string(), PKI_LABEL, &id)
                    .map(Some)
                    .ok_or_else(|| "no key-encryption key is held".to_string())
            });
            driver
                .merge_keys(&key, decide)
                .await
                .map_err(|e| {
                    format!(
                        "{}keystore: the \"{}\" realm's certificate authority could not be \
                         written: {}",
                        tag(codes::STS_KEYS_0042),
                        scope,
                        e
                    )
                })?
                .unwrap_or(cipher)
        } else {
            driver.save_keys(&key, &cipher).await.map_err(|e| {
                format!(
                    "{}keystore: the \"{}\" realm's certificate authority could not be \
                     written: {}",
                    tag(codes::STS_KEYS_0042),
                    scope,
                    e
                )
            })?;
            cipher
        };
        let held = self.open_row(&key, &stored)?;
        self.hierarchies().insert(scope.to_string(), stored);
        tracing::info!(
            "keystore: the \"{}\" realm's certificate authority was written to the store, \
             encrypted.",
            scope
        );
        Ok(Some(held).filter(|r| r.as_object().is_some_and(|o| !o.is_empty())))
    }
}

// ---------------------------------------------------------------------------
// MAKING A KEY SET (`helpers.js`'s makeStsKeys()), in the blob's own shape:
// every member a fresh Node set carries, each `kid` by Node's recipe, so a
// set made here is a set Node reads and publishes the same names for. The
// post-quantum keys, the KEM keys, the BBS key, the signer groups and the
// generations are made lazily by Node, after the set exists, and are left
// empty here as Node leaves them.
// ---------------------------------------------------------------------------

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509Builder, X509NameBuilder};
use serde_json::json;

type Made<T> = Result<T, String>;

/// A curve key's `alg`, its curve where the `alg` does not say, and its maker.
type CurveSpec = (
    &'static str,
    Option<&'static str>,
    Box<dyn Fn() -> Made<PKey<Private>>>,
);

fn ossl<T>(r: Result<T, openssl::error::ErrorStack>) -> Made<T> {
    r.map_err(|e| e.to_string())
}

fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// RFC 9278's prefix (`stsCrypto.JWK_THUMBPRINT_URI_PREFIX`).
pub const THUMBPRINT_URI_PREFIX: &str =
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";

/// RFC 7638's thumbprint (`jwkThumbprint()`), base64url, truncated.
pub fn jwk_thumbprint(jwk: &Json, truncate: usize) -> String {
    let members: &[&str] = match jwk.get("kty").and_then(Json::as_str) {
        Some("RSA") => &["e", "kty", "n"],
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("OKP") => &["crv", "kty", "x"],
        _ => &["kty"],
    };
    let canonical = format!(
        "{{{}}}",
        members
            .iter()
            .map(|m| format!(
                "\"{}\":{}",
                m,
                jwk.get(*m).cloned().unwrap_or(Json::Null)
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let digest = b64u(&sha256(canonical.as_bytes()));
    digest[..truncate.min(digest.len())].to_string()
}

/// The public JWK node's `export({ format: 'jwk' })` gives, in its member
/// order: EC coordinates at the field's full width, an Edwards key raw.
fn public_jwk_of(key: &PKey<Private>) -> Made<Json> {
    if let Ok(rsa) = key.rsa() {
        return Ok(json!({ "kty": "RSA", "n": b64u(&rsa.n().to_vec()),
                          "e": b64u(&rsa.e().to_vec()) }));
    }
    if let Ok(ec) = key.ec_key() {
        let group = ec.group();
        let (crv, width) = match group.curve_name() {
            Some(Nid::X9_62_PRIME256V1) => ("P-256", 32),
            Some(Nid::SECP384R1) => ("P-384", 48),
            Some(Nid::SECP521R1) => ("P-521", 66),
            Some(Nid::SECP256K1) => ("secp256k1", 32),
            _ => return Err("an EC key on a curve JOSE does not name".into()),
        };
        let mut x = ossl(BigNum::new())?;
        let mut y = ossl(BigNum::new())?;
        let mut ctx = ossl(BigNumContext::new())?;
        ossl(
            ec.public_key()
                .affine_coordinates(group, &mut x, &mut y, &mut ctx),
        )?;
        let pad = |n: &BigNum| ossl(n.to_vec_padded(width));
        return Ok(
            json!({ "kty": "EC", "x": b64u(&pad(&x)?), "y": b64u(&pad(&y)?), "crv": crv }),
        );
    }
    let crv = match key.id() {
        openssl::pkey::Id::ED25519 => "Ed25519",
        openssl::pkey::Id::ED448 => "Ed448",
        _ => return Err("a key of a kind JOSE does not publish".into()),
    };
    Ok(
        json!({ "crv": crv, "x": b64u(&ossl(key.raw_public_key())?), "kty": "OKP" }),
    )
}

/// `Object.assign(publicJwk, extra)`: the extra members after the key's.
fn with(mut jwk: Json, extra: Json) -> Json {
    if let (Some(base), Some(more)) = (jwk.as_object_mut(), extra.as_object()) {
        for (k, v) in more {
            base.insert(k.clone(), v.clone());
        }
    }
    jwk
}

fn pkcs8(key: &PKey<Private>) -> Made<String> {
    String::from_utf8(ossl(key.private_key_to_pem_pkcs8())?)
        .map_err(|e| e.to_string())
}

fn ec_key(nid: Nid) -> Made<PKey<Private>> {
    let group = ossl(EcGroup::from_curve_name(nid))?;
    ossl(PKey::from_ec_key(ossl(EcKey::generate(&group))?))
}

fn rsa_key(bits: u32) -> Made<PKey<Private>> {
    ossl(PKey::from_rsa(ossl(Rsa::generate(bits))?))
}

/// forge's PEM: CRLF line endings, 64 columns.
fn crlf(pem: &[u8]) -> Made<String> {
    Ok(String::from_utf8(pem.to_vec())
        .map_err(|e| e.to_string())?
        .replace("\r\n", "\n")
        .replace('\n', "\r\n"))
}

/// `selfSignedRsaCertificate()`: an RSA-2048 key and a certificate over it,
/// subject and issuer `CN=<cn>`, a 16-byte serial led by `prefix` (top bit
/// clear), five years, SHA-256, no extensions. `(privateKeyPem PKCS#1,
/// certPem, certB64)`.
fn self_signed_rsa(
    cn: &str,
    prefix: u8,
    now_ms: i64,
) -> Made<(String, String, String)> {
    let rsa = ossl(Rsa::generate(2048))?;
    let key = ossl(PKey::from_rsa(rsa.clone()))?;
    let mut serial = [0u8; 16];
    ossl(openssl::rand::rand_bytes(&mut serial[1..]))?;
    serial[0] = (prefix & 0x7f).max(1);
    let mut name = ossl(X509NameBuilder::new())?;
    ossl(name.append_entry_by_nid(Nid::COMMONNAME, cn))?;
    let name = name.build();
    let mut b = ossl(X509Builder::new())?;
    ossl(b.set_version(2))?;
    let serial = ossl(ossl(BigNum::from_slice(&serial))?.to_asn1_integer())?;
    ossl(b.set_serial_number(&serial))?;
    ossl(b.set_subject_name(&name))?;
    ossl(b.set_issuer_name(&name))?;
    ossl(b.set_pubkey(&key))?;
    let start = chrono::DateTime::from_timestamp_millis(now_ms)
        .ok_or("a time out of range")?;
    let end = start
        .checked_add_months(chrono::Months::new(60))
        .ok_or("a time out of range")?;
    let not_before =
        ossl(openssl::asn1::Asn1Time::from_unix(start.timestamp()))?;
    let not_after = ossl(openssl::asn1::Asn1Time::from_unix(end.timestamp()))?;
    ossl(b.set_not_before(&not_before))?;
    ossl(b.set_not_after(&not_after))?;
    ossl(b.sign(&key, MessageDigest::sha256()))?;
    let cert = b.build();
    let der = ossl(cert.to_der())?;
    Ok((
        crlf(&ossl(rsa.private_key_to_pem())?)?,
        crlf(&ossl(cert.to_pem())?)?,
        STANDARD.encode(der),
    ))
}

/// The curve signing keys (`CURVE_KEY_SPECS`), each `kid` naming its curve
/// and the first eight hex digits of the SHA-256 of `[crv, x, y]`.
fn curve_keys() -> Made<Vec<Json>> {
    let specs: [CurveSpec; 6] = [
        ("ES256", None, Box::new(|| ec_key(Nid::X9_62_PRIME256V1))),
        ("ES384", None, Box::new(|| ec_key(Nid::SECP384R1))),
        ("ES512", None, Box::new(|| ec_key(Nid::SECP521R1))),
        ("ES256K", None, Box::new(|| ec_key(Nid::SECP256K1))),
        ("EdDSA", None, Box::new(|| ossl(PKey::generate_ed25519()))),
        (
            "EdDSA",
            Some("Ed448"),
            Box::new(|| ossl(PKey::generate_ed448())),
        ),
    ];
    let mut out = Vec::new();
    for (alg, curve, make) in specs.iter() {
        let key = make()?;
        let jwk = public_jwk_of(&key)?;
        let material = serde_json::to_string(&json!([
            jwk["crv"],
            jwk["x"],
            jwk.get("y").cloned().unwrap_or(json!(""))
        ]))
        .map_err(|e| e.to_string())?;
        let hex: String = sha256(material.as_bytes())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        let kid = format!(
            "sts-{}-{}",
            curve.unwrap_or(alg).to_lowercase(),
            &hex[..8]
        );
        out.push(json!({
            "alg": alg,
            "privateKeyPem": pkcs8(&key)?,
            "publicJwk": with(with(json!({ "use": "sig", "alg": alg }), jwk), json!({ "kid": kid })),
        }));
    }
    Ok(out)
}

/// An encryption pair whose `kid` is `<prefix>-<kind>-<thumbprint>`.
fn enc_pair(key: PKey<Private>, kid: String, extra: Json) -> Made<Json> {
    let jwk = public_jwk_of(&key)?;
    Ok(json!({ "privateKeyPem": pkcs8(&key)?,
               "publicJwk": with(with(jwk, json!({ "kid": kid })), extra) }))
}

fn thumb_of(key: &PKey<Private>) -> Made<String> {
    Ok(jwk_thumbprint(&public_jwk_of(key)?, 16))
}

/// `makeVcApiKeys()`, as `serialiseVcApiKeys()` stores them.
fn vc_api_keys() -> Made<Json> {
    let mut out = json!({});
    for (name, curve, alg) in VC_API_KEY_SPECS {
        let key = match curve {
            "Ed25519" => ossl(PKey::generate_ed25519())?,
            "P-256" => ec_key(Nid::X9_62_PRIME256V1)?,
            _ => ec_key(Nid::SECP384R1)?,
        };
        let kid = format!("sts-vcapi-{}-{}", name, thumb_of(&key)?);
        out[name] = enc_pair(key, kid, json!({ "use": "sig", "alg": alg }))?;
    }
    Ok(out)
}

/// A new key set's blob (`makeStsKeys()` then `serialise()`), made at
/// `now_ms`.
pub fn generate_key_set(now_ms: i64) -> Result<Json, String> {
    generate_key_set_of(now_ms, RSA_BITS)
}

/// [`generate_key_set`], the key of encrypted credential requests of
/// `request_bits`.
#[tracing::instrument(level = "debug")]
pub fn generate_key_set_of(
    now_ms: i64,
    request_bits: u32,
) -> Result<Json, String> {
    let (private_key_pem, cert_pem, cert_b64) =
        self_signed_rsa("ws-trust-sts", 0x02, now_ms)?;
    let (xml_pem, xml_cert_pem, xml_cert_b64) =
        self_signed_rsa("ws-trust-sts-xml", 0x04, now_ms)?;

    let vci = rsa_key(request_bits)?;
    let vci_kid = format!("sts-req-enc-{}", thumb_of(&vci)?);
    let vci = enc_pair(
        vci,
        vci_kid,
        json!({ "alg": "RSA-OAEP-256", "use": "enc", "key_ops": ["encrypt"] }),
    )?;

    let pair = |prefix: &str| -> Made<Json> {
        let rsa = rsa_key(2048)?;
        let ec = ec_key(Nid::X9_62_PRIME256V1)?;
        let rsa_kid = format!("{}-rsa-{}", prefix, thumb_of(&rsa)?);
        let ec_kid = format!("{}-ec-{}", prefix, thumb_of(&ec)?);
        Ok(
            json!({ "rsa": enc_pair(rsa, rsa_kid, json!({ "use": "enc" }))?,
                   "ec": enc_pair(ec, ec_kid, json!({ "use": "enc" }))? }),
        )
    };
    let mut refresh = pair("sts-rt")?;
    let mut secret = [0u8; 64];
    ossl(openssl::rand::rand_bytes(&mut secret))?;
    refresh["secret"] = json!(STANDARD.encode(secret));
    refresh["secretKid"] =
        json!(format!("sts-rt-secret-{}", &b64u(&sha256(&secret))[..16]));
    let request_object = pair("sts-ro")?;

    let device = |using: &str, alg: &str| -> Made<Json> {
        let key = ec_key(Nid::X9_62_PRIME256V1)?;
        let kid = format!("sts-bd-{}-{}", using, thumb_of(&key)?);
        enc_pair(key, kid, json!({ "use": using, "alg": alg }))
    };
    let browser = json!({ "sign": device("sig", "ES256")?, "enc": device("enc", "ECDH-ES+A256KW")? });

    Ok(json!({
        "version": 1,
        "createdAt": now_ms,
        "privateKeyPem": private_key_pem,
        "certPem": cert_pem,
        "certB64": cert_b64,
        "pqKeys": [],
        "extraKeys": curve_keys()?,
        "vciRequestEncKey": vci,
        "refreshTokenEncKeys": refresh,
        "requestObjectEncKeys": request_object,
        "browserDeviceKeys": browser,
        "kemEncKeys": [],
        "xmlKey": { "privateKeyPem": xml_pem, "certPem": xml_cert_pem, "certB64": xml_cert_b64 },
        "bbsKey": null,
        "vcApiKeys": vc_api_keys()?,
        "signerGroups": null,
        "generations": null,
    }))
}

/// `/oauth2/jwks` over one realm's set (`sendJwks()`), in Node's order:
///
/// * **the RSA key FIRST, and it must stay first** — everything signed by
///   default is RS256 with it, and readers take `keys[0]`; no `alg` member,
///   since the one key signs the whole RSA family, and `x5c` the chain from
///   its leaf (a self-signed leaf alone, while no hierarchy is built);
/// * then every curve key, and the post-quantum keys the set holds;
/// * the request object encryption keys LAST, `use: "enc"`.
///
/// Not here yet: the standby generations, the signer groups, the pinned
/// keys and the KEM keys, none of which a set made by this runtime holds;
/// and `keys.kidFormat: jwk-thumbprint-uri`'s second entries.
pub fn jwks_document(
    set: &KeySet,
    published: Option<(String, Vec<String>)>,
) -> Result<Json, String> {
    let born = set.cert_b64().ok_or("the key set holds no certificate")?;
    // THE KID IS THE SET'S, from the certificate it was born with; the
    // certificate PUBLISHED is the one the hierarchy issued over the same
    // key once there is one, with its chain (RFC 7517 section 4.7).
    let (cert_b64, chain) =
        published.unwrap_or_else(|| (born.to_string(), Vec::new()));
    let mut x5c = vec![cert_b64.clone()];
    x5c.extend(chain);
    let der = STANDARD.decode(&cert_b64).map_err(|e| e.to_string())?;
    let cert = ossl(openssl::x509::X509::from_der(&der))?;
    let public = ossl(cert.public_key())?;
    let rsa = ossl(public.rsa())?;
    let mut keys = vec![json!({
        "kty": "RSA", "use": "sig", "kid": kid_of(born),
        "n": b64u(&rsa.n().to_vec()), "e": b64u(&rsa.e().to_vec()),
        "x5c": x5c,
    })];
    for member in ["extraKeys", "pqKeys"] {
        for one in set
            .blob
            .get(member)
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(jwk) = one.get("publicJwk").filter(|j| j.is_object()) {
                keys.push(jwk.clone());
            }
        }
    }
    for kind in ["rsa", "ec"] {
        if let Some(jwk) = set
            .blob
            .pointer(&format!("/requestObjectEncKeys/{}/publicJwk", kind))
            .filter(|j| j.is_object())
        {
            keys.push(jwk.clone());
        }
    }
    Ok(json!({ "keys": keys }))
}

impl KeySet {
    /// `ownSignerFor()`: the key this realm signs its own tokens with under
    /// `alg`, and its `kid` — the RSA key for RS* and PS*, the curve key
    /// for the rest, the Edwards key on `eddsa_curve` (`oauth2.eddsaCurve`)
    /// for EdDSA. An HMAC or a post-quantum `alg` is refused: an HS*
    /// signature is made with a client's own secret, and this service signs
    /// its own tokens with a classical key.
    pub fn signer_for(
        &self,
        alg: &str,
        eddsa_curve: &str,
    ) -> Result<(sts_crypto::keys::JwsKey, String), String> {
        let refused = || {
            format!(
                "this service does not sign its own tokens with \"{}\"; it signs them with an RSA or elliptic-curve \
                 key of its own.",
                alg
            )
        };
        if alg.starts_with("HS") {
            return Err(refused());
        }
        if is_pq_alg(alg) {
            return self.pq_signer_for(alg);
        }
        if alg.starts_with("RS") || alg.starts_with("PS") {
            let pem = self
                .private_key_pem()
                .ok_or("the key set holds no RSA signing key")?;
            let kid = self.kid().ok_or("the key set holds no certificate")?;
            let key = sts_crypto::keys::JwsKey::from_pem(pem)
                .map_err(|e| e.to_string())?;
            return Ok((key, kid));
        }
        let wanted = if eddsa_curve.is_empty() {
            "Ed25519"
        } else {
            eddsa_curve
        };
        let found = self
            .curve_keys()
            .into_iter()
            .find(|one| {
                one.alg == alg
                    && (alg != "EdDSA"
                        || one
                            .public_jwk
                            .get("crv")
                            .and_then(Json::as_str)
                            .unwrap_or("Ed25519")
                            == wanted)
            })
            .ok_or_else(|| {
                format!("this realm holds no key for \"{}\".", alg)
            })?;
        let kid = found
            .public_jwk
            .get("kid")
            .and_then(Json::as_str)
            .ok_or("a curve key with no kid")?
            .to_string();
        let key = sts_crypto::keys::JwsKey::from_pem(&found.private_key_pem)
            .map_err(|e| e.to_string())?;
        Ok((key, kid))
    }

    /// `deserialiseBbsKey()`: the pair the realm signs `ldp_vc` with now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bbs_key(&self) -> Option<bbs::BbsKeyPair> {
        let half = |name: &str| {
            let text = self.blob.get(BBS_KEY)?.get(name)?.as_str()?;
            STANDARD.decode(text).ok().filter(|held| !held.is_empty())
        };
        Some(bbs::BbsKeyPair {
            secret: half("secretKey")?,
            public: half("publicKey")?,
        })
    }

    /// `vcApiKeyFor(curve)`: the algorithm, the key and its kid.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn vc_api_key(&self, curve: &str) -> Option<(String, JwsKey, String)> {
        let (name, _, alg) =
            VC_API_KEY_SPECS.iter().find(|(_, of, _)| *of == curve)?;
        let held = self.blob.get(VC_API_KEYS)?.get(*name)?;
        let key = JwsKey::from_pem(held["privateKeyPem"].as_str()?).ok()?;
        let kid = held["publicJwk"]["kid"].as_str()?.to_string();
        Some((alg.to_string(), key, kid))
    }

    /// The BBS keys that are not the current one and still verify, as
    /// `bbsGenerations()` lists them: kid, role and public half.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn standby_bbs_keys(
        &self,
        now_ms: f64,
    ) -> Vec<(String, String, Vec<u8>)> {
        let text = |one: &Json, name: &str| {
            one.get(name).and_then(Json::as_str).map(str::to_string)
        };
        self.live_standby_rows(now_ms, |one| one["unit"] == "bbs:BBS")
            .into_iter()
            .filter_map(|one| {
                let public = text(one, "publicKeyB64")?;
                Some((
                    text(one, "kid")?,
                    text(one, "role")?,
                    STANDARD.decode(public).ok()?,
                ))
            })
            .collect()
    }

    /// `standbyOf()` filtered by `standbyLive()`: a `next` key, and a
    /// retired one still within its grace, of one unit (`jose:RS256`,
    /// `jose:ES256:P-256`), `next` first and then the most recently retired.
    fn live_standby(&self, unit: &str, now_ms: f64) -> Vec<(String, String)> {
        self.live_standby_rows(now_ms, |one| one["unit"] == unit)
            .into_iter()
            .filter_map(|one| {
                Some((
                    one.get("kid")?.as_str()?.to_string(),
                    one.get("certPem")?.as_str()?.to_string(),
                ))
            })
            .collect()
    }

    /// The other live generations of the realm's XML key
    /// (`ownRsaCertificates('xml')`), by kid and the certificate each was
    /// made with: `next` is published before it signs, and a retired one
    /// for as long as something it signed may still be read.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn standby_xml_certificates(
        &self,
        now_ms: f64,
    ) -> Vec<(String, String)> {
        self.live_standby("xml:RS256", now_ms)
    }

    /// `ownRsaDecryptionKeys('xml')`: the private keys that may open what a
    /// partner encrypted to this realm, as PEM: the XML key, the signing
    /// key, then each live generation of either, so that something encrypted
    /// to a certificate fetched before a rotation still opens.
    ///
    /// Not here yet: the XML group's key and the pinned ones, which no set
    /// this runtime makes holds.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn xml_decryption_keys(&self, now_ms: f64) -> Vec<String> {
        let current = ["/xmlKey/privateKeyPem", "/privateKeyPem"]
            .into_iter()
            .filter_map(|at| self.blob.pointer(at));
        let standby = self
            .live_standby_rows(now_ms, |one| one["kind"] == "rsa")
            .into_iter()
            .filter_map(|one| one.get("privateKeyPem"));
        current
            .chain(standby)
            .filter_map(Json::as_str)
            .filter(|pem| !pem.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn live_standby_rows(
        &self,
        now_ms: f64,
        wanted: impl Fn(&Json) -> bool,
    ) -> Vec<&Json> {
        let mut out: Vec<&Json> = self
            .blob
            .pointer("/generations/standby")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter(|one| wanted(one))
            .filter(|one| {
                let until = one
                    .get("retiredUntil")
                    .and_then(Json::as_f64)
                    .unwrap_or(0.0);
                one.get("role").and_then(Json::as_str) != Some("retired")
                    || until <= 0.0
                    || until > now_ms
            })
            .collect();
        out.sort_by(|a, b| {
            let next = |one: &Json| {
                if one.get("role").and_then(Json::as_str) == Some("next") {
                    0
                } else {
                    1
                }
            };
            let retired = |one: &Json| {
                one.get("retiredAt").and_then(Json::as_f64).unwrap_or(0.0)
            };
            next(a).cmp(&next(b)).then(
                retired(b)
                    .partial_cmp(&retired(a))
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
        });
        out
    }

    /// `ownRsaCertificates('jose')`: the set's RSA key, then its live
    /// standby generations.
    fn own_rsa_candidates(&self, now_ms: f64) -> Vec<(String, JwsKey)> {
        let mut out = Vec::new();
        if let (Some(kid), Some(der)) = (self.kid(), self.cert_b64()) {
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                der
            );
            if let Ok(key) = JwsKey::from_pem(&pem) {
                out.push((kid, key));
            }
        }
        for (kid, pem) in self.live_standby("jose:RS256", now_ms) {
            if let Ok(key) = JwsKey::from_pem(&pem) {
                out.push((kid, key));
            }
        }
        out
    }

    /// `publicKeyForHeader(header)`: the key of this realm's a token's
    /// `kid` names — the current one or a standby still published — and
    /// with no `kid` the current one of its algorithm. `None` where it
    /// names neither.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn own_key_for(
        &self,
        kid: &str,
        alg: &str,
        eddsa_curve: &str,
        now_ms: f64,
    ) -> Option<JwsKey> {
        let named = |own: &str| kid.is_empty() || own == kid;
        let held = self.own_candidates_for(alg, eddsa_curve, now_ms);
        if let Some((_, key)) = held.into_iter().find(|(own, _)| named(own)) {
            return Some(key);
        }
        // A post-quantum key has no standby here: only the one it signs by.
        self.signer_for(alg, eddsa_curve)
            .ok()
            .filter(|(_, own)| named(own))
            .map(|(key, _)| key)
    }

    /// `ownCandidatesFor()`: the keys a token this realm signed under `alg`
    /// may verify against, current first. None for an HMAC or a
    /// post-quantum alg, whose tokens this realm does not sign with its own
    /// keys.
    ///
    /// Not here yet: the signer groups' keys (#68) and the pinned keys
    /// (#263), which no set this runtime makes holds; a Node set holding
    /// them verifies here only what its per-algorithm keys signed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn own_candidates_for(
        &self,
        alg: &str,
        eddsa_curve: &str,
        now_ms: f64,
    ) -> Vec<(String, JwsKey)> {
        use sts_crypto::jws_alg::{Family, JwsAlg};
        let Some(row) = JwsAlg::by_name(alg) else {
            return Vec::new();
        };
        if matches!(row.family, Family::Hmac(_)) {
            return Vec::new();
        }
        if row.is_post_quantum() {
            return self.own_pq_candidates(alg, now_ms);
        }
        if matches!(row.family, Family::Rsa(_) | Family::RsaPss(_)) {
            return self.own_rsa_candidates(now_ms);
        }
        let wanted = if eddsa_curve.is_empty() {
            "Ed25519"
        } else {
            eddsa_curve
        };
        let mut out = Vec::new();
        for one in self.curve_keys() {
            let crv = one.public_jwk.get("crv").and_then(Json::as_str);
            if one.alg != alg
                || (alg == "EdDSA" && crv.unwrap_or("Ed25519") != wanted)
            {
                continue;
            }
            let Some(kid) = one.public_jwk.get("kid").and_then(Json::as_str)
            else {
                continue;
            };
            if let Ok(key) = JwsKey::from_jwk(&one.public_jwk) {
                out.push((kid.to_string(), key));
            }
            // `certificateSlotOf()`: the alg, and the curve where it has one.
            let slot = match crv {
                Some(c)
                    if one.public_jwk.get("kty").and_then(Json::as_str)
                        != Some("AKP") =>
                {
                    format!("{}:{}", one.alg, c)
                }
                _ => one.alg.clone(),
            };
            for (kid, pem) in
                self.live_standby(&format!("jose:{}", slot), now_ms)
            {
                if let Ok(key) = JwsKey::from_pem(&pem) {
                    out.push((kid, key));
                }
            }
        }
        out
    }

    /// The post-quantum half (Node's #1368): the public JWK of the realm's
    /// key of `alg`, once it is made, and of its `next` and its retired ones
    /// still in their grace.
    fn own_pq_candidates(
        &self,
        alg: &str,
        now_ms: f64,
    ) -> Vec<(String, JwsKey)> {
        let made = self.blob["pqKeys"].as_array().into_iter().flatten();
        let unit = format!("jose:{alg}");
        let standby = self.live_standby_rows(now_ms, |one| one["unit"] == unit);
        made.filter(|one| one["alg"] == alg)
            .chain(standby)
            .filter_map(|one| {
                let jwk = &one["publicJwk"];
                let kid = jwk["kid"].as_str().or(one["kid"].as_str())?;
                let key = JwsKey::from_jwk(jwk).inspect_err(|why| {
                    tracing::debug!("keystore: {alg} {kid} skipped: {why}");
                });
                Some((kid.to_string(), key.ok()?))
            })
            .collect()
    }

    /// `verifyOwnJws()`: a JWT this realm signed, verified against each key
    /// it may have been signed with — so a token signed before a rotation
    /// still verifies — and its claims checked. A token naming one of the
    /// keys by `kid`, under either spelling (`jose_kid.js`'s `names()`: the
    /// internal kid, or its RFC 9278 thumbprint URI), is tried against that
    /// key alone, so an expired token's error is its own and not another
    /// key's "invalid signature". With no `algorithms`, the token's own alg
    /// where this realm holds a key for it (`ownVerifyOptions()`). When none
    /// verifies, the first candidate's error.
    pub fn verify_own_jws(
        &self,
        token: &str,
        algorithms: Option<&[&str]>,
        checks: &sts_crypto::jws::ClaimChecks,
        policy: sts_crypto::keys::KeyPolicy,
        eddsa_curve: &str,
        now_ms: f64,
    ) -> Result<Json, sts_crypto::jws::JwtError> {
        let header = token
            .split('.')
            .next()
            .and_then(|h| URL_SAFE_NO_PAD.decode(h.trim_end_matches('=')).ok())
            .and_then(|b| serde_json::from_slice::<Json>(&b).ok())
            .unwrap_or(Json::Null);
        let alg = header.get("alg").and_then(Json::as_str).unwrap_or("");
        let by_alg = self.own_candidates_for(alg, eddsa_curve, now_ms);
        let own_alg = !by_alg.is_empty();
        let mut candidates = if own_alg {
            by_alg
        } else {
            self.own_rsa_candidates(now_ms)
        };
        if let Some(named) = header.get("kid").and_then(Json::as_str) {
            let names = |kid: &str, key: &JwsKey| {
                kid == named
                    || named.strip_prefix(THUMBPRINT_URI_PREFIX).is_some_and(|t| {
                        matches!(key.public_jwk(), Ok(Some(jwk)) if jwk_thumbprint(&jwk, usize::MAX) == t)
                    })
            };
            if candidates.iter().any(|(kid, key)| names(kid, key)) {
                candidates.retain(|(kid, key)| names(kid, key));
            }
        }
        // `ownVerifyOptions()`: the list comes from the keys this realm
        // holds, never from the token — its alg where one of them is of it,
        // and RS256, for the realm's certificates, otherwise.
        let own = [if own_alg { alg } else { "RS256" }];
        let algorithms = algorithms.or(Some(&own[..]));
        let mut first = None;
        for (_, key) in candidates {
            // This realm's own key, so RFC 7518's floor and not a peer's.
            let key = &key.held_to_rfc_floor();
            match sts_crypto::jws::verify_jws(
                token, key, algorithms, checks, policy,
            ) {
                Ok(claims) => return Ok(claims),
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        Err(first.unwrap_or_else(|| {
            sts_crypto::jws::JwtError::Signature(
                sts_crypto::error::CryptoError::new(
                    "no key of this realm could verify the token",
                ),
            )
        }))
    }

    /// `signJwt()` over this set: the payload signed as a compact JWS under
    /// `alg`, its header naming the key's `kid`, `iat` added at `now`
    /// (seconds) unless the payload has one.
    pub fn sign_jwt(
        &self,
        payload: &serde_json::Map<String, Json>,
        alg: &str,
        eddsa_curve: &str,
        now: Option<i64>,
    ) -> Result<String, String> {
        let (key, kid) = self.signer_for(alg, eddsa_curve)?;
        sts_crypto::jws::sign_jws(
            payload,
            &key,
            &sts_crypto::jws::SignOptions {
                algorithm: Some(alg.to_string()),
                keyid: Some(kid),
                now,
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for KeySets {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        let realm = dek_realm(id);
        self.held().remove(&realm);
        self.plain().remove(&realm);
        self.hierarchies().remove(id);
    }
}
