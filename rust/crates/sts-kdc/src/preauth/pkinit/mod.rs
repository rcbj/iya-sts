// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PKINIT (RFC 4556): a certificate as the pre-authentication, with RFC
//! 5349's elliptic curves, RFC 8636's key derivations, RFC 8070's freshness
//! token, RFC 8062's anonymous clients, MS-PKCA's second checksum and pure
//! ML-KEM (draft-ietf-kitten-pkinit-pqc): `kerberos/krb5_pkinit.ts`.
//!
//! | Here | What it is |
//! |---|---|
//! | [`signed_data`] | the SignedData, read, verified and written |
//! | [`certificate`] | whose certificate it is |
//! | `agreement` | the key both sides make |
//! | [`credential`] | the KDC's own certificate |
//! | [`ports`] | what it asks of the service |
//!
//! There is no RSA key transport, which has no forward secrecy, and no key
//! of an agreement is used twice.

mod agreement;
mod ber;
pub mod certificate;
pub mod credential;
pub mod ports;
pub mod signed_data;

use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_crypto::content_hash::sha1;
use sts_crypto::jws_alg::Hash;
use sts_crypto::CryptoResult;
use sts_kerberos::asn1;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{EncryptionKey, PaData, PrincipalName};
use sts_kerberos::pkinit::{
    enc_other_info, enc_sequence_of_raw, error, pa, td, AuthPack, KdcDhKeyInfo,
    Krb5PrincipalName, OtherInfo, PaChecksum2, PaPkAsRep, PaPkAsReq,
    KEY_USAGE_PA_PKINIT_KX,
};
use sts_kerberos::primitives::{equal_constant_time, to_hex};
use sts_kerberos::{Krb5Error, Krb5Result};

use self::agreement::{Agreement, Kdf};
use self::certificate::{
    names, refuse_with, typed_data, Checker, ProvenCertificate,
};
use self::credential::KdcCertificates;
use self::ports::{
    ClientCertificates, KdcCertificateAsk, KdcCertificateAuthority,
    KeyAgreement,
};
use self::signed_data::SignedData;
use super::{at_realm, cf2, refuse, seal, Once, PreauthRealm, ANONYMOUS_REALM};
use crate::kdc::ports::{KdcFuture, Pkinit, PkinitAsk, PkinitProof, Refusal};
use crate::kdc::ticket::ms_of;

/// The indicator of every PKINIT ticket.
pub const PKINIT_INDICATOR: &str = "pkinit";
/// The indicator of a key known to be in hardware.
pub const HARDWARE_INDICATOR: &str = "pkinit-hardware";
/// The indicator of a key known to be on a smart card.
pub const SMARTCARD_INDICATOR: &str = "pkinit-smartcard";
/// The scope a signed AuthPack is claimed in.
pub const REPLAY_SCOPE: &str = "krb5.pkinit-authpack";
const FRESHNESS_MAGIC: &[u8; 4] = b"STSP";
const KEY_USAGE_FRESHNESS: u32 = 514;
const DEFAULT_KDC_KEY: &str = "ec-p256";
/// NT-SRV-INST.
const NT_SRV_INST: i64 = 2;

/// PKINIT for one trust realm.
#[derive(Clone, Copy)]
pub struct Certificates<'a> {
    pub realm: PreauthRealm<'a>,
    pub trust: &'a dyn ClientCertificates,
    pub keys: &'a dyn KeyAgreement,
    pub authority: &'a dyn KdcCertificateAuthority,
    /// This process's KDC certificates, shared by every request.
    pub held: &'a KdcCertificates,
    /// What keeps two processes from superseding each other's certificate.
    pub slot: &'a str,
}

/// What a freshness token came to.
enum Freshness {
    Fresh,
    Stale,
    NotOurs,
}

/// How a reply key was made.
struct Reply {
    key: EncryptionKey,
    pk_as_rep: Vec<u8>,
    /// The group or KEM, and the KDF, for the log.
    method: String,
}

/// What of an unforeseen failure a client is told.
fn failed<T>(e: impl std::fmt::Display) -> Result<T, Refusal> {
    tracing::error!(
        code = codes::STS_KRB_0197.as_str(),
        "krb5-pkinit: the reply could not be made: {e}"
    );
    refuse(
        error::CLIENT_NOT_TRUSTED,
        codes::STS_KRB_0197,
        "this KDC could not make its PKINIT reply",
    )
}

/// The digest an MS-PKCA paChecksum2 is, and what it is called.
fn second_checksum(
    given: &PaChecksum2,
    body: &[u8],
    legacy: bool,
) -> Result<(&'static str, Vec<u8>), String> {
    let hash = match given.algorithm.as_str() {
        "1.3.14.3.2.26" if legacy => return Ok(("SHA-1", sha1(body).to_vec())),
        "1.3.14.3.2.26" => return Err("SHA-1".to_string()),
        "2.16.840.1.101.3.4.2.1" => ("SHA-256", Hash::Sha256),
        "2.16.840.1.101.3.4.2.2" => ("SHA-384", Hash::Sha384),
        "2.16.840.1.101.3.4.2.3" => ("SHA-512", Hash::Sha512),
        other => return Err(other.to_string()),
    };
    Ok((hash.0, hash.1.digest(body)))
}

/// The PA-PK-AS-REQ, decoded as far as its AuthPack.
fn decode(
    value: &[u8],
) -> Result<(PaPkAsReq, SignedData, AuthPack), Krb5Error> {
    let request = PaPkAsReq::read(value)?;
    let signed = SignedData::read(&request.signed_auth_pack)?;
    if signed.content_type != signed_data::AUTH_DATA {
        return Err(Krb5Error::new(format!(
            "the SignedData holds {}, not id-pkinit-authData",
            signed.content_type
        )));
    }
    let pack = AuthPack::read(&signed.content)?;
    Ok((request, signed, pack))
}

impl Certificates<'_> {
    fn freshness_required(&self) -> bool {
        self.realm.settings.flag("krb5.pkinitRequireFreshness")
    }

    fn post_quantum(&self) -> bool {
        self.realm.settings.flag("keys.postQuantumSigning")
    }

    /// `freshnessToken()`: this KDC's time, sealed under its krbtgt key.
    fn freshness_token(&self, realm: &str) -> Krb5Result<Option<PaData>> {
        let body = serde_json::json!({
            "v": 1, "r": realm, "t": self.realm.now(),
        });
        let token = self.realm.seal_token(
            realm,
            FRESHNESS_MAGIC,
            KEY_USAGE_FRESHNESS,
            body.to_string().as_bytes(),
        )?;
        Ok(token.map(|value| PaData::new(pa::AS_FRESHNESS, value)))
    }

    /// `tokenState()`.
    fn freshness_of(&self, token: &[u8], realm: &str) -> Freshness {
        let opened = self.realm.open_token(
            realm,
            FRESHNESS_MAGIC,
            KEY_USAGE_FRESHNESS,
            token,
        );
        let body = match opened {
            Ok(Some(body)) => body,
            Ok(None) => return Freshness::Stale,
            Err(e) => {
                tracing::debug!("Caught in freshness_of(): {e}");
                return Freshness::NotOurs;
            }
        };
        let body: Json = serde_json::from_slice(&body).unwrap_or_default();
        if body["v"] != 1 || body["r"] != realm {
            return Freshness::NotOurs;
        }
        match body["t"].as_i64() {
            Some(at) if !self.realm.skewed(at) => Freshness::Fresh,
            _ => Freshness::Stale,
        }
    }

    /// A refusal that hands the client a new token.
    fn not_fresh(
        &self,
        realm: &str,
        code: i64,
        why: &str,
    ) -> Result<(), Refusal> {
        let token = self.freshness_token(realm).unwrap_or_else(|e| {
            tracing::debug!("Caught in not_fresh(): {e}");
            None
        });
        refuse_with(
            refuse(code, codes::STS_KRB_0190, why),
            token.map(|token| asn1::enc_sequence(&[token.encode()])),
        )
    }

    fn check_freshness(
        &self,
        pack: &AuthPack,
        realm: &str,
    ) -> Result<(), Refusal> {
        let why =
            match &pack.freshness_token {
                None if self.freshness_required() => return self.not_fresh(
                    realm,
                    24,
                    "this realm requires an RFC 8070 freshness token in the \
                     PKAuthenticator",
                ),
                None => return Ok(()),
                Some(token) => match self.freshness_of(token, realm) {
                    Freshness::Fresh => return Ok(()),
                    Freshness::Stale => {
                        "the freshness token has expired; use the new one"
                    }
                    Freshness::NotOurs => {
                        "the freshness token was not issued by this realm"
                    }
                },
            };
        self.not_fresh(realm, error::PREAUTH_EXPIRED, why)
    }

    /// The PKAuthenticator's checksums are over this request's body.
    fn check_binding(
        &self,
        pack: &AuthPack,
        body: &[u8],
    ) -> Result<(), Refusal> {
        let needed = error::PA_CHECKSUM_MUST_BE_INCLUDED;
        let Some(given) = &pack.pa_checksum else {
            return refuse(
                needed,
                codes::STS_KRB_0180,
                "the PKAuthenticator carries no paChecksum",
            );
        };
        if !equal_constant_time(given, &sha1(body)) {
            return refuse(
                41,
                codes::STS_KRB_0180,
                "the paChecksum is not the SHA-1 of this request's \
                 KDC-REQ-BODY",
            );
        }
        let Some(given) = &pack.pa_checksum2 else {
            if self.realm.settings.flag("krb5.pkinitRequirePaChecksum2") {
                return refuse(
                    needed,
                    codes::STS_KRB_0262,
                    "this realm requires an MS-PKCA paChecksum2 in the \
                     PKAuthenticator",
                );
            }
            return Ok(());
        };
        let legacy = self.realm.mode.allows_legacy_hashes();
        match second_checksum(given, body, legacy) {
            Err(named) => refuse(
                needed,
                codes::STS_KRB_0260,
                format!(
                    "the paChecksum2 is over {named}, which this KDC does \
                     not accept; send SHA-256, SHA-384 or SHA-512"
                ),
            ),
            Ok((label, sum)) if !equal_constant_time(&given.checksum, &sum) => {
                refuse(
                    41,
                    codes::STS_KRB_0261,
                    format!(
                        "the paChecksum2 is not the {label} of this \
                         request's KDC-REQ-BODY"
                    ),
                )
            }
            Ok(_) => Ok(()),
        }
    }

    /// Whose certificate signed this, and that it did.
    async fn proven(
        &self,
        signed: &SignedData,
        ask: &PkinitAsk<'_>,
    ) -> Result<ProvenCertificate, Refusal> {
        let checker = Checker {
            realm: self.realm,
            trust: self.trust,
            cname: names(ask.request.req_body.cname.as_ref()),
            named: ask.realm,
        };
        let validated = checker.validate(signed.presented()).await?;
        // CPU WORK (D22): one signature verified.
        signed.prove(validated, self.post_quantum()).or_else(|why| {
            if !why.digest {
                return refuse(error::INVALID_SIG, why.error_code, why.why);
            }
            let accepted = signed_data::digest_algorithms().ok().map(|all| {
                typed_data(td::CMS_DIGEST_ALGORITHMS, enc_sequence_of_raw(&all))
            });
            refuse_with(
                refuse(
                    error::DIGEST_IN_SIGNED_DATA_NOT_ACCEPTED,
                    why.error_code,
                    why.why,
                ),
                accepted,
            )
        })
    }

    /// `kdcCredential()` and `pkinitSignedData()`: content signed as this
    /// realm's KDC. **CPU WORK** (D22), awaited.
    async fn sign(
        &self,
        realm: &str,
        content_type: &str,
        content: Krb5Result<Vec<u8>>,
    ) -> Result<Vec<u8>, Refusal> {
        let named = self.realm.settings.text("krb5.pkinitKdcKeyAlgorithm");
        let ask = KdcCertificateAsk {
            realm_id: self.realm.realm.id.clone(),
            slot: self.slot.to_string(),
            principal_name: Krb5PrincipalName {
                realm: realm.to_string(),
                name: PrincipalName::new(NT_SRV_INST, &["krbtgt", realm]),
            }
            .encode(),
            common_name: format!("krbtgt/{realm}"),
            key_algorithm: if named.is_empty() {
                DEFAULT_KDC_KEY.to_string()
            } else {
                named
            },
        };
        let now = self.realm.clock.now_ms();
        let held = self.held.current(self.authority, &ask, now).await;
        let credential = match held {
            Ok(credential) => credential,
            Err(why) => {
                tracing::error!(
                    code = codes::STS_KRB_0197.as_str(),
                    "krb5-pkinit: no KDC certificate for {realm}: {why}"
                );
                return refuse(
                    error::CLIENT_NOT_TRUSTED,
                    codes::STS_KRB_0197,
                    "this KDC holds no PKINIT certificate just now",
                );
            }
        };
        let signed: CryptoResult<Vec<u8>> = match content {
            Ok(content) => {
                signed_data::sign(
                    content_type,
                    &content,
                    &credential,
                    self.post_quantum(),
                )
                .await
            }
            Err(e) => return failed(e),
        };
        signed.or_else(|e| {
            tracing::error!(
                code = codes::STS_KRB_0197.as_str(),
                "krb5-pkinit: signing the reply failed: {e}"
            );
            refuse(
                error::CLIENT_NOT_TRUSTED,
                codes::STS_KRB_0197,
                "this KDC could not sign its PKINIT reply",
            )
        })
    }

    /// The KDF of a Diffie-Hellman reply; `None` for RFC 4556's own.
    fn choose_kdf(&self, pack: &AuthPack) -> Result<Option<Kdf>, Refusal> {
        let legacy = self.realm.mode.allows_legacy_hashes();
        let why = match &pack.supported_kdfs {
            Some(offered) => match Kdf::choose(offered, legacy) {
                Some(kdf) => return Ok(Some(kdf)),
                None => {
                    "none of the client's KDFs is one of RFC 8636's (SHA-1, \
                     SHA-256, SHA-384, SHA-512)"
                }
            },
            None if legacy
                && self.realm.settings.flag("krb5.pkinitLegacyKdf") =>
            {
                return Ok(None)
            }
            None => {
                "the AuthPack offers no RFC 8636 KDF, and RFC 4556's own \
                 derivation binds neither the request nor the reply into \
                 the key; this realm refuses it (krb5.pkinitLegacyKdf)"
            }
        };
        refuse(error::NO_ACCEPTABLE_KDF, codes::STS_KRB_0196, why)
    }

    async fn diffie_hellman(
        &self,
        ask: &PkinitAsk<'_>,
        pack: &AuthPack,
        label: String,
        public: Vec<u8>,
        secret: crate::ports::Secret<Vec<u8>>,
    ) -> Result<Reply, Refusal> {
        let kdf = self.choose_kdf(pack)?;
        let info = KdcDhKeyInfo {
            subject_public_key: public,
            nonce: pack.nonce,
        };
        let signed = self
            .sign(ask.realm, signed_data::DH_KEY_DATA, Ok(info.encode()))
            .await?;
        let derive = || -> Krb5Result<Reply> {
            let pk_as_rep = PaPkAsRep {
                dh_signed_data: signed,
                kdf: kdf.map(|kdf| kdf.oid.to_string()),
            }
            .encode()?;
            let Some(kdf) = kdf else {
                return Ok(Reply {
                    key: agreement::octet_string_to_key(&secret, ask.etype)?,
                    pk_as_rep,
                    method: format!("{label}, RFC 4556 octetstring2key"),
                });
            };
            let body = &ask.request.req_body;
            let party = |realm: &str, name: &Option<PrincipalName>| {
                name.clone()
                    .map(|name| {
                        let realm = realm.to_string();
                        Krb5PrincipalName { realm, name }.encode()
                    })
                    .ok_or_else(|| Krb5Error::new("a party has no name"))
            };
            // MIT names an anonymous client in the anonymous realm.
            let client = if ask.anonymous {
                ANONYMOUS_REALM
            } else {
                &body.realm
            };
            let info = enc_other_info(&OtherInfo {
                kdf: kdf.oid,
                client: &party(client, &body.cname)?,
                server: &party(&body.realm, &body.sname)?,
                etype: ask.etype,
                as_req: ask.bytes,
                pk_as_rep: &pk_as_rep,
            })?;
            Ok(Reply {
                key: kdf.derive(&secret, &info, ask.etype)?,
                pk_as_rep,
                method: format!("{label}, {}", kdf.label),
            })
        };
        derive().or_else(failed)
    }

    async fn kem(
        &self,
        ask: &PkinitAsk<'_>,
        pack: &AuthPack,
        (name, oid): (&str, &str),
        ciphertext: &[u8],
        secret: crate::ports::Secret<Vec<u8>>,
    ) -> Result<Reply, Refusal> {
        if pack.client_dh_nonce.is_some() {
            return refuse(
                24,
                codes::STS_KRB_0264,
                "a pure ML-KEM PKINIT request carried a clientDHNonce, and \
                 the KEM reply has no field for it \
                 (draft-ietf-kitten-pkinit-pqc)",
            );
        }
        let offered = pack.supported_kdfs.as_ref();
        if offered.is_some_and(|all| {
            !all.iter().any(|one| one == agreement::HKDF_SHA512)
        }) {
            return refuse(
                error::NO_ACCEPTABLE_KDF,
                codes::STS_KRB_0196,
                "none of the client's KDFs is HKDF-SHA-512, the one KDF \
                 this KDC uses for ML-KEM (draft-ietf-kitten-pkinit-pqc)",
            );
        }
        let info = agreement::kdc_kem_info(oid, ciphertext, pack.nonce);
        let signed = self
            .sign(ask.realm, signed_data::KEM_KEY_DATA, info)
            .await?;
        let info = agreement::kem_supp_pub_info(ask.etype, ask.bytes, &signed);
        match agreement::kem_reply_key(&secret, &info, ask.etype) {
            Ok(key) => Ok(Reply {
                key,
                pk_as_rep: agreement::pa_pk_as_rep(&signed),
                method: format!("{name}, HKDF-SHA-512"),
            }),
            Err(e) => failed(e),
        }
    }

    /// The reply key, agreed with the client's public value.
    async fn reply(
        &self,
        ask: &PkinitAsk<'_>,
        pack: &AuthPack,
    ) -> Result<Reply, Refusal> {
        let Some(client) = &pack.client_public_value else {
            return refuse(
                error::PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED,
                codes::STS_KRB_0194,
                "this KDC delivers the reply key by Diffie-Hellman only; \
                 RSA key transport (RFC 4556 section 3.2.3.2) has no \
                 forward secrecy and is not implemented",
            );
        };
        match agreement::agree(&self.realm, self.keys, client).await {
            Ok(Agreement::DiffieHellman {
                label,
                public,
                secret,
            }) => self.diffie_hellman(ask, pack, label, public, secret).await,
            Ok(Agreement::Kem {
                name,
                oid,
                ciphertext,
                secret,
            }) => self.kem(ask, pack, (name, oid), &ciphertext, secret).await,
            Err(why) => {
                let accepted =
                    agreement::accepted_parameters(&self.realm, self.keys);
                refuse_with(
                    refuse(
                        error::DH_KEY_PARAMETERS_NOT_ACCEPTED,
                        codes::STS_KRB_0195,
                        why,
                    ),
                    accepted.ok().map(|all| {
                        typed_data(td::DH_PARAMETERS, enc_sequence_of_raw(&all))
                    }),
                )
            }
        }
    }

    /// `checkRequest()`.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn check_request(
        &self,
        ask: PkinitAsk<'_>,
    ) -> Result<PkinitProof, Refusal> {
        let body = &ask.request.req_body;
        let (request, signed, pack) = match decode(&ask.sent.value) {
            Ok(decoded) => decoded,
            Err(e) => {
                return refuse(
                    24,
                    codes::STS_KRB_0178,
                    format!("the PA-PK-AS-REQ does not decode: {e}"),
                )
            }
        };
        if ask.anonymous != signed.unsigned() {
            return refuse(
                error::CLIENT_NOT_TRUSTED,
                codes::STS_KRB_0179,
                if ask.anonymous {
                    "anonymous PKINIT carries no signature and no \
                     certificate (RFC 8062 section 4.1.1)"
                } else {
                    "the AuthPack is unsigned, which only the anonymous \
                     principal may send"
                },
            );
        }
        // The bytes that arrived, never the body written again.
        let Some(raw) = &body.raw else {
            return refuse(
                41,
                codes::STS_KRB_0180,
                "the paChecksum is not the SHA-1 of this request's \
                 KDC-REQ-BODY",
            );
        };
        self.check_binding(&pack, raw)?;
        if self.realm.skewed(ms_of(pack.ctime)) {
            return refuse(
                37,
                codes::STS_KRB_0189,
                "the PKAuthenticator's time is outside the clock tolerance",
            );
        }
        self.check_freshness(&pack, ask.realm)?;
        let certificate = if ask.anonymous {
            None
        } else {
            Some(self.proven(&signed, &ask).await?)
        };
        // Used by one atomic claim, before anything is made for it.
        let digest = Hash::Sha256.digest(&request.signed_auth_pack);
        match self.realm.once(REPLAY_SCOPE, &to_hex(&digest)).await {
            Once::Fresh => {}
            Once::Used => {
                return refuse(
                    34,
                    codes::STS_KRB_0193,
                    "this signed AuthPack has been presented before",
                )
            }
            Once::Unproved => {
                return refuse(
                    60,
                    codes::STS_KRB_0193,
                    "the AuthPack could not be proved unused just now; try \
                     again",
                )
            }
        }
        let reply = self.reply(&ask, &pack).await?;
        let who = if ask.anonymous {
            "anonymous PKINIT"
        } else {
            "PKINIT"
        };
        let mut indicators = Vec::new();
        if let Some(proven) = &certificate {
            tracing::info!(
                "krb5-pkinit: {}, certificate {}; {}",
                at_realm(names(body.cname.as_ref()), ask.realm),
                proven.how(),
                reply.method
            );
            indicators.push(PKINIT_INDICATOR.to_string());
            if proven.hardware() {
                indicators.push(HARDWARE_INDICATOR.to_string());
            }
            if proven.smart_card() {
                indicators.push(SMARTCARD_INDICATOR.to_string());
            }
        } else {
            tracing::info!("krb5-pkinit: {who}; {}", reply.method);
        }
        let proven = certificate.as_ref();
        Ok(PkinitProof {
            method: format!("{who} ({})", reply.method),
            indicators,
            reply_key: reply.key,
            kdc_padata: vec![PaData::new(pa::PK_AS_REP, reply.pk_as_rep)],
            hardware: proven.is_some_and(ProvenCertificate::hardware),
            not_after: proven.map(ProvenCertificate::not_after_ms),
            verified_cas: proven.map(ProvenCertificate::verified_cas),
        })
    }
}

impl Pkinit for Certificates<'_> {
    // A hot path: one setting; no span.
    fn enabled(&self) -> bool {
        self.realm.settings.flag("krb5.pkinit")
    }

    // A hot path: two settings; no span.
    fn anonymous_enabled(&self) -> bool {
        self.enabled() && self.realm.settings.flag("krb5.anonymousPkinit")
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn offers<'a>(
        &'a self,
        request: &'a sts_kerberos::messages::KdcReq,
        realm: &'a str,
    ) -> KdcFuture<'a, Krb5Result<Vec<PaData>>> {
        Box::pin(async move {
            let mut out = Vec::new();
            if !self.enabled() {
                return Ok(out);
            }
            let hint = |kind| PaData::new(kind, Vec::new());
            out.push(hint(pa::PK_AS_REQ));
            if self.anonymous_enabled() {
                out.push(hint(pa::PKINIT_KX));
            }
            let asked =
                request.padata.iter().any(|p| p.r#type == pa::AS_FRESHNESS);
            if asked || self.freshness_required() {
                out.extend(self.freshness_token(realm)?);
            }
            Ok(out)
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn check<'a>(
        &'a self,
        ask: PkinitAsk<'a>,
    ) -> KdcFuture<'a, Result<PkinitProof, Refusal>> {
        Box::pin(self.check_request(ask))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn anonymous_session<'a>(
        &'a self,
        proof: &'a PkinitProof,
        etype: i64,
    ) -> KdcFuture<'a, Krb5Result<(Vec<u8>, PaData)>> {
        Box::pin(async move {
            let size = Enctype::by_id(etype)?.key_bytes;
            let contribution =
                EncryptionKey::new(etype, self.realm.random.bytes(size)?);
            let session =
                cf2(&contribution, &proof.reply_key, "PKINIT", "KEYEXCHANGE")?;
            let sealed = seal(
                &proof.reply_key,
                None,
                KEY_USAGE_PA_PKINIT_KX,
                &contribution.encode(),
            )?;
            Ok((session.key, PaData::new(pa::PKINIT_KX, sealed.encode())))
        })
    }
}
