// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The key both sides make: Diffie-Hellman in RFC 3526's groups, ECDH (RFC
//! 5349) and ML-KEM (draft-ietf-kitten-pkinit-pqc), and the derivations of
//! the reply key (RFC 8636, RFC 4556's own, HKDF-SHA-512).

use sts_crypto::content_hash::sha1;
use sts_crypto::der_lite::{integer_bytes, oid, sequence};
use sts_crypto::hpke;
use sts_crypto::jws_alg::Hash;
use sts_crypto::CryptoResult;
use sts_kerberos::asn1;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::fast::implicit;
use sts_kerberos::messages::EncryptionKey;
use sts_kerberos::pkinit::enc_oid;
use sts_kerberos::{Krb5Error, Krb5Result};

use super::ber::{Ber, BIT_STRING, INTEGER};
use super::ports::{Group, KeyAgreement};
use crate::ports::Secret;
use crate::preauth::PreauthRealm;

const DH_PUBLIC_NUMBER: &str = "1.2.840.10046.2.1";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// `id-alg-hkdf-with-sha512`.
pub(super) const HKDF_SHA512: &str = "1.2.840.113549.1.9.16.3.30";
/// The least modulus, whatever `keys.peerRsaMinBits` says.
const RFC_FLOOR_BITS: f64 = 2048.0;
/// The generator of every RFC 3526 group.
const GENERATOR: u8 = 2;

const CURVES: [(Group, &str, &str, usize); 3] = [
    (Group::P256, "P-256", "1.2.840.10045.3.1.7", 32),
    (Group::P384, "P-384", "1.3.132.0.34", 48),
    (Group::P521, "P-521", "1.3.132.0.35", 66),
];
/// RFC 3526's groups, by number and by bits.
const MODP: [(u32, usize); 5] =
    [(14, 2048), (15, 3072), (16, 4096), (17, 6144), (18, 8192)];

/// A pure ML-KEM parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kem {
    name: &'static str,
    oid: &'static str,
    key_bytes: usize,
    ciphertext_bytes: usize,
}

const KEM_SECRET_BYTES: usize = 32;
/// In the order they are offered.
const KEMS: [Kem; 3] = [
    Kem {
        name: "ML-KEM-768",
        oid: "2.16.840.1.101.3.4.4.2",
        key_bytes: 1184,
        ciphertext_bytes: 1088,
    },
    Kem {
        name: "ML-KEM-1024",
        oid: "2.16.840.1.101.3.4.4.3",
        key_bytes: 1568,
        ciphertext_bytes: 1568,
    },
    Kem {
        name: "ML-KEM-512",
        oid: "2.16.840.1.101.3.4.4.1",
        key_bytes: 800,
        ciphertext_bytes: 768,
    },
];
const COMPOSITE_KEMS: [(&str, &str); 3] = [
    ("1.3.6.1.5.5.7.6.58", "id-MLKEM768-X25519-SHA3-256"),
    ("1.3.6.1.5.5.7.6.59", "id-MLKEM768-ECDH-P256-SHA3-256"),
    ("1.3.6.1.5.5.7.6.63", "id-MLKEM1024-ECDH-P384-SHA3-256"),
];

/// What was agreed, and what the client is told of it.
#[derive(Debug, Clone)]
pub(super) enum Agreement {
    DiffieHellman {
        label: String,
        /// The KDC's value, as KDCDHKeyInfo's BIT STRING carries it.
        public: Vec<u8>,
        secret: Secret<Vec<u8>>,
    },
    Kem {
        name: &'static str,
        oid: &'static str,
        ciphertext: Vec<u8>,
        secret: Secret<Vec<u8>>,
    },
}

/// The octets of an unsigned integer without the zeros before them.
fn magnitude(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    &bytes[zeros..]
}

/// Is `1 < y < p - 1`, `y` without leading zeros and `p` odd?
fn in_range(y: &[u8], p: &[u8]) -> bool {
    let mut last = p.to_vec();
    if let Some(low) = last.last_mut() {
        *low &= 0xfe;
    }
    let more_than_one = y.len() > 1 || y.first().is_some_and(|b| *b > 1);
    more_than_one && (y.len(), y) < (last.len(), last.as_slice())
}

/// A big-endian value as wide as the field. `None` where it is wider.
fn padded(value: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut out = vec![0; width.checked_sub(value.len())?];
    out.extend_from_slice(value);
    Some(out)
}

/// The accepted groups of RFC 3526, by `keys.peerRsaMinBits`.
fn modp(realm: &PreauthRealm<'_>) -> impl Iterator<Item = (u32, usize)> {
    let asked = realm.settings.number("keys.peerRsaMinBits").floor();
    let floor = if asked > RFC_FLOOR_BITS {
        asked
    } else {
        RFC_FLOOR_BITS
    };
    MODP.into_iter()
        .filter(move |(_, bits)| *bits as f64 >= floor)
}

/// `pkinitEphemeralParameters()`: what this KDC agrees on, as
/// AlgorithmIdentifiers.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn accepted_parameters(
    realm: &PreauthRealm<'_>,
    keys: &dyn KeyAgreement,
) -> CryptoResult<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for (_, _, curve, _) in CURVES {
        out.push(sequence(&[oid(EC_PUBLIC_KEY)?, oid(curve)?]));
    }
    for (_, bits) in modp(realm) {
        let p = keys.prime(bits);
        // q is (p - 1) / 2, and p is odd: one shift to the right.
        let mut carry = 0;
        let q: Vec<u8> = p
            .iter()
            .map(|b| {
                let half = carry << 7 | b >> 1;
                carry = b & 1;
                half
            })
            .collect();
        out.push(sequence(&[
            oid(DH_PUBLIC_NUMBER)?,
            sequence(&[
                integer_bytes(&p),
                integer_bytes(&[GENERATOR]),
                integer_bytes(magnitude(&q)),
            ]),
        ]));
    }
    for kem in KEMS {
        out.push(sequence(&[oid(kem.oid)?]));
    }
    Ok(out)
}

/// `pkinitKeyAgreement()`: agrees with a clientPublicValue. `Err` says why
/// it is not accepted. **CPU WORK** (D22), in the key agreement port.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) async fn agree(
    realm: &PreauthRealm<'_>,
    keys: &dyn KeyAgreement,
    client: &[u8],
) -> Result<Agreement, String> {
    let spki = Ber::one(client).ok_or(
        "the clientPublicValue is not a SubjectPublicKeyInfo".to_string(),
    )?;
    let algorithm = spki.kids.first().map_or(&[][..], |a| a.kids.as_slice());
    let public = spki
        .kids
        .get(1)
        .filter(|bits| bits.is(BIT_STRING) && !bits.constructed)
        .and_then(|bits| bits.content.split_first())
        .map(|(_, public)| public)
        .ok_or("the clientPublicValue carries no public key".to_string())?;
    let named = algorithm.first().and_then(Ber::oid).unwrap_or_default();
    let parameters = algorithm.get(1);
    if named == EC_PUBLIC_KEY {
        let curve = parameters.and_then(Ber::oid).unwrap_or_default();
        return agree_on_curve(keys, &curve, public).await;
    }
    if let Some(kem) = KEMS.into_iter().find(|kem| kem.oid == named) {
        return encapsulate(realm, keys, kem, public).await;
    }
    if let Some((_, name)) = COMPOSITE_KEMS.iter().find(|(o, _)| *o == named) {
        return Err(format!(
            "the clientPublicValue is a composite KEM ({name}); this KDC \
             accepts pure ML-KEM-512, ML-KEM-768 and ML-KEM-1024 only \
             (draft-ietf-kitten-pkinit-pqc, editor's copy)"
        ));
    }
    if named != DH_PUBLIC_NUMBER {
        return Err(format!(
            "the clientPublicValue is a {} key, not Diffie-Hellman \
             (dhpublicnumber) or ECDH (id-ecPublicKey)",
            if named.is_empty() { "unnamed" } else { &named }
        ));
    }
    agree_in_modp(realm, keys, parameters, public).await
}

/// What a failed agreement is told as: nothing of the failure.
fn failed(e: impl std::fmt::Display) -> String {
    tracing::debug!("Caught in agree(): {e}");
    "the key agreement could not be made".to_string()
}

async fn agree_on_curve(
    keys: &dyn KeyAgreement,
    curve: &str,
    public: &[u8],
) -> Result<Agreement, String> {
    let Some((group, name, _, width)) =
        CURVES.into_iter().find(|(_, _, o, _)| *o == curve)
    else {
        return Err(format!(
            "ECDH on the curve {} is not accepted; this KDC agrees on \
             P-256, P-384 and P-521",
            if curve.is_empty() {
                "(not named)"
            } else {
                curve
            }
        ));
    };
    let agreed = keys.agree(group, public).await.map_err(failed)?;
    let agreed = agreed.ok_or_else(|| {
        format!("the client's ECDH public value is not a point on {name}")
    })?;
    Ok(Agreement::DiffieHellman {
        label: format!("ECDH on {name} (RFC 5349)"),
        public: agreed.public,
        secret: Secret(
            padded(&agreed.secret.0, width)
                .ok_or_else(|| failed("a secret wider than its field"))?,
        ),
    })
}

async fn agree_in_modp(
    realm: &PreauthRealm<'_>,
    keys: &dyn KeyAgreement,
    parameters: Option<&Ber<'_>>,
    public: &[u8],
) -> Result<Agreement, String> {
    let integer = |n: usize| {
        parameters
            .and_then(|domain| domain.kids.get(n))
            .filter(|one| one.is(INTEGER))
            .map_or(&[][..], |one| magnitude(one.content))
    };
    let (p, g) = (integer(0), integer(1));
    let found = modp(realm)
        .find(|(_, bits)| magnitude(&keys.prime(*bits)) == p)
        .filter(|_| g == [GENERATOR]);
    let Some((number, bits)) = found else {
        let accepted: Vec<String> =
            modp(realm).map(|(n, _)| n.to_string()).collect();
        return Err(format!(
            "the Diffie-Hellman group ({}-bit modulus) is not one of RFC \
             3526's groups {} (keys.peerRsaMinBits); group 2 and any group \
             of the client's own are refused",
            p.len() * 8,
            accepted.join(", ")
        ));
    };
    let outside = || {
        "the client's Diffie-Hellman public value is outside 1 < y < p - 1"
            .to_string()
    };
    let value = Ber::one(public)
        .filter(|one| one.is(INTEGER))
        .ok_or_else(outside)?;
    let y = magnitude(value.content);
    if !in_range(y, p) {
        return Err(outside());
    }
    let agreed = keys
        .agree(Group::Modp(bits), y)
        .await
        .map_err(failed)?
        .ok_or_else(outside)?;
    Ok(Agreement::DiffieHellman {
        label: format!("RFC 3526 group {number} ({bits}-bit MODP)"),
        public: integer_bytes(&agreed.public),
        secret: Secret(
            padded(&agreed.secret.0, bits / 8)
                .ok_or_else(|| failed("a secret wider than its modulus"))?,
        ),
    })
}

async fn encapsulate(
    realm: &PreauthRealm<'_>,
    keys: &dyn KeyAgreement,
    kem: Kem,
    public: &[u8],
) -> Result<Agreement, String> {
    let name = kem.name;
    // One zero octet more is an integer's, and is not of the key.
    let key = match public {
        [0, key @ ..] if key.len() == kem.key_bytes => key,
        _ => public,
    };
    if key.len() != kem.key_bytes {
        return Err(format!(
            "{name}'s encapsulation key is {} bytes; this clientPublicValue \
             carries {}",
            kem.key_bytes,
            key.len()
        ));
    }
    let made =
        keys.encapsulate(realm.threads, name, key)
            .await
            .map_err(|e| {
                tracing::debug!("Caught in encapsulate(): {e}");
                format!("the {name} encapsulation key was refused")
            })?;
    if made.ciphertext.len() != kem.ciphertext_bytes
        || made.secret.0.len() != KEM_SECRET_BYTES
    {
        return Err(format!(
            "{name} did not encapsulate to its ciphertext and shared-secret \
             lengths"
        ));
    }
    Ok(Agreement::Kem {
        name,
        oid: kem.oid,
        ciphertext: made.ciphertext,
        secret: made.secret,
    })
}

// ---- The reply key --------------------------------------------------------

/// One of RFC 8636's KDFs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Kdf {
    pub oid: &'static str,
    pub label: &'static str,
    /// SHA-1's is `None`.
    hash: Option<Hash>,
}

/// In this KDC's order of preference.
const KDFS: [Kdf; 4] = [
    Kdf {
        oid: "1.3.6.1.5.2.3.6.3",
        label: "id-pkinit-kdf-ah-sha512",
        hash: Some(Hash::Sha512),
    },
    Kdf {
        oid: "1.3.6.1.5.2.3.6.4",
        label: "id-pkinit-kdf-ah-sha384",
        hash: Some(Hash::Sha384),
    },
    Kdf {
        oid: "1.3.6.1.5.2.3.6.2",
        label: "id-pkinit-kdf-ah-sha256",
        hash: Some(Hash::Sha256),
    },
    Kdf {
        oid: "1.3.6.1.5.2.3.6.1",
        label: "id-pkinit-kdf-ah-sha1",
        hash: None,
    },
];

impl Kdf {
    /// The first this KDC prefers of those a client offers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn choose(offered: &[String], legacy: bool) -> Option<Kdf> {
        KDFS.into_iter().find(|kdf| {
            (legacy || kdf.hash.is_some())
                && offered.iter().any(|one| one == kdf.oid)
        })
    }

    /// `pkinitKdf()`: RFC 8636 section 6's derivation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn derive(
        self,
        secret: &Secret<Vec<u8>>,
        other_info: &[u8],
        etype: i64,
    ) -> Krb5Result<EncryptionKey> {
        blocks(etype, 1, |counter| {
            let input =
                [&counter.to_be_bytes(), secret.0.as_slice(), other_info]
                    .concat();
            match self.hash {
                Some(hash) => hash.digest(&input),
                None => sha1(&input).to_vec(),
            }
        })
    }
}

/// `pkinitOctetString2Key()`: RFC 4556 section 3.2.3.1's own derivation.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn octet_string_to_key(
    secret: &Secret<Vec<u8>>,
    etype: i64,
) -> Krb5Result<EncryptionKey> {
    blocks(etype, 0, |counter| {
        sha1(&[&[counter as u8], secret.0.as_slice()].concat()).to_vec()
    })
}

/// A key of the enctype from as many numbered blocks as it takes.
fn blocks(
    etype: i64,
    first: u32,
    block: impl Fn(u32) -> Vec<u8>,
) -> Krb5Result<EncryptionKey> {
    let size = Enctype::by_id(etype)?.key_bytes;
    let mut key = Vec::with_capacity(size);
    let mut counter = first;
    while key.len() < size {
        key.extend(block(counter));
        counter += 1;
    }
    key.truncate(size);
    Ok(EncryptionKey::new(etype, key))
}

/// `pkinitKemHkdf()`: HKDF-SHA-512 with no salt.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn kem_reply_key(
    secret: &Secret<Vec<u8>>,
    info: &[u8],
    etype: i64,
) -> Krb5Result<EncryptionKey> {
    let size = Enctype::by_id(etype)?.key_bytes;
    let kdf = hpke::kdf(0x0003).map_err(Krb5Error::from)?;
    let prk = kdf.extract(&[], &secret.0).map_err(Krb5Error::from)?;
    let key = kdf.expand(&prk, info, size).map_err(Krb5Error::from)?;
    Ok(EncryptionKey::new(etype, key))
}

// ---- The ML-KEM reply's encodings -----------------------------------------

/// KDCKEMInfo.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn kdc_kem_info(
    algorithm: &str,
    ciphertext: &[u8],
    nonce: i64,
) -> Krb5Result<Vec<u8>> {
    Ok(asn1::enc_tagged_sequence(&[
        (0, Some(asn1::enc_sequence(&[enc_oid(algorithm)?]))),
        (1, Some(asn1::enc_octet_string(ciphertext))),
        (2, Some(asn1::enc_sequence(&[enc_oid(HKDF_SHA512)?]))),
        (3, Some(asn1::enc_integer(nonce))),
    ]))
}

/// PA-PK-AS-REP's kemInfo.
// A hot path: one encoding a request; no span.
pub(super) fn pa_pk_as_rep(kem_signed_data: &[u8]) -> Vec<u8> {
    asn1::enc_context(
        2,
        &asn1::enc_sequence(&[implicit(
            0,
            asn1::enc_octet_string(kem_signed_data),
        )]),
    )
}

/// PkinitKEMSuppPubInfo.
// A hot path: one encoding a request; no span.
pub(super) fn kem_supp_pub_info(
    etype: i64,
    as_req: &[u8],
    kem_signed_data: &[u8],
) -> Vec<u8> {
    asn1::enc_sequence(&[
        implicit(0, asn1::enc_integer(etype)),
        implicit(1, asn1::enc_octet_string(as_req)),
        implicit(2, asn1::enc_octet_string(kem_signed_data)),
    ])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test

    use super::*;
    use sts_kerberos::messages::PrincipalName;
    use sts_kerberos::pkinit::{enc_other_info, Krb5PrincipalName, OtherInfo};
    use sts_kerberos::primitives::to_hex;

    /// RFC 8636 section 8.
    #[test]
    fn the_rfcs_own_vectors() {
        let name = |parts: &[&str]| {
            Krb5PrincipalName {
                realm: "SU.SE".to_string(),
                name: PrincipalName::new(1, parts),
            }
            .encode()
        };
        for (kdf, wanted) in [
            (
                KDFS[3],
                concat!(
                    "e6ab38c9413e035bb079201ed0b6b73d",
                    "8d49a814a737c04ee6649614206f73ad"
                ),
            ),
            (
                KDFS[2],
                concat!(
                    "77ef4e48c420ae3fec75109d7981697e",
                    "ed5d295c90c62564f7bfd101fa9bc1d5"
                ),
            ),
        ] {
            let info = enc_other_info(&OtherInfo {
                kdf: kdf.oid,
                client: &name(&["lha"]),
                server: &name(&["krbtgt", "SU.SE"]),
                etype: 18,
                as_req: &[0xaa; 10],
                pk_as_rep: &[0xbb; 9],
            })
            .unwrap();
            let key = kdf.derive(&Secret(vec![0; 256]), &info, 18).unwrap();
            assert_eq!(to_hex(&key.key), wanted);
        }
    }

    #[test]
    fn a_public_value_is_neither_end_of_its_group() {
        let p = [0xff, 0x03];
        for (y, good) in [
            (&[][..], false),
            (&[1], false),
            (&[2], true),
            (&[0xff, 0x01], true),
            (&[0xff, 0x02], false),
            (&[0xff, 0x03], false),
            (&[1, 0, 0], false),
        ] {
            assert_eq!(in_range(y, &p), good, "{y:?}");
        }
    }
}
