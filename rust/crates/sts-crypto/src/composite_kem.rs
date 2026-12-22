// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! COMPOSITE ML-KEM AS A CERTIFICATE'S KEY (#2696): the three combinations
//! of draft-ietf-lamps-pq-composite-kem-24 that `pqc_x509.js`'s
//! `COMPOSITE_KEM_ALGS` holds, which XML Encryption encapsulates to.
//!
//! * public key: the ML-KEM encapsulation key, then X25519's 32 octets or
//!   an uncompressed point;
//! * private key: the 64-octet ML-KEM SEED, then X25519's 32 octets or an
//!   ECPrivateKey (RFC 5915) naming its curve and WITHOUT its public key;
//! * ciphertext: the ML-KEM ciphertext, then the sender's ephemeral public
//!   key in the public key's own encoding;
//! * secret: SHA3-256 over both secrets, the traditional ciphertext, the
//!   recipient's traditional public key and the label.
//!
//! **NOT [`crate::hpke`]'s HYBRIDS**, whose private key is one 32-octet seed
//! expanded into both halves, nor the JWE composites, which are the draft's
//! revision -08: a key from one does not decapsulate under another. Only the
//! groups and the ML-KEM primitive underneath are shared.
//!
//! A wrong key is not an error here. ML-KEM rejects implicitly, so it yields
//! a different secret, and the AEAD keyed with it is what refuses.

use openssl::hash::{hash, MessageDigest};

use crate::der_lite as der;
use crate::error::{CryptoError, CryptoResult};
use crate::hpke::{MlKemSet, Montgomery, Nist, ML_KEM_1024, ML_KEM_768};
use crate::pq_x509::ec_private_key_der;
use crate::random::random_bytes;

/// The ML-KEM half's private key: the seed `d || z`.
const SEED_LEN: usize = 64;

fn err(m: impl Into<String>) -> CryptoError {
    CryptoError::new(m)
}

/// The traditional half's group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    X25519,
    Ec(Nist),
}

impl Group {
    fn name(self) -> &'static str {
        match self {
            Group::X25519 => "X25519",
            Group::Ec(Nist::P256) => "P-256",
            Group::Ec(Nist::P384) => "P-384",
            Group::Ec(Nist::P521) => "P-521",
        }
    }

    fn scalar_len(self) -> usize {
        match self {
            Group::X25519 => 32,
            Group::Ec(curve) => curve.scalar_len(),
        }
    }

    /// The public key's octets, and an ephemeral one's in a ciphertext.
    fn public_len(self) -> usize {
        match self {
            Group::X25519 => 32,
            Group::Ec(curve) => curve.point_len(),
        }
    }

    fn public(self, scalar: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            Group::X25519 => Montgomery::X25519.public(scalar),
            Group::Ec(curve) => curve.public(scalar),
        }
    }

    fn dh(self, scalar: &[u8], public: &[u8]) -> CryptoResult<Vec<u8>> {
        if public.len() != self.public_len() {
            return Err(err(format!(
                "A {} public key here is {} octets; this one is {}.",
                self.name(),
                self.public_len(),
                public.len()
            )));
        }
        match self {
            Group::X25519 => Montgomery::X25519.dh(scalar, public),
            Group::Ec(curve) => curve.dh(scalar, public),
        }
    }

    fn generate(self) -> CryptoResult<Vec<u8>> {
        match self {
            Group::X25519 => random_bytes(32),
            Group::Ec(curve) => curve.generate_scalar(),
        }
    }

    /// `compositeKemTradPrivateBytes()`.
    fn private_bytes(self, scalar: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            Group::X25519 => Ok(scalar.to_vec()),
            Group::Ec(_) => ec_private_key_der(self.name(), scalar),
        }
    }

    /// `compositeKemTradScalar()`: the raw scalar out of the draft's
    /// serialization of the traditional private key.
    fn scalar(self, encoded: &[u8]) -> CryptoResult<Vec<u8>> {
        if self == Group::X25519 {
            return if encoded.len() == 32 {
                Ok(encoded.to_vec())
            } else {
                Err(err(format!(
                    "An X25519 private key here is 32 octets; this one is {}.",
                    encoded.len()
                )))
            };
        }
        let not_one = || {
            err(format!(
                "The {} half of this composite ML-KEM private key is not an \
                 ECPrivateKey.",
                self.name()
            ))
        };
        let outer = der::read(encoded)
            .filter(|e| e.rest.is_empty())
            .ok_or_else(not_one)?;
        let parts = der::children(outer.content).ok_or_else(not_one)?;
        let key = parts
            .get(1)
            .filter(|p| p.tag == der::OCTET_STRING)
            .ok_or_else(not_one)?;
        // A key that names its curve names this one: the parameters are the
        // `[0]` of the encoding this module itself writes.
        let ours = self.private_bytes(&[])?;
        let named = der::read(&ours)
            .and_then(|e| der::children(e.content))
            .and_then(|own| own.last().map(|p| p.content.to_vec()));
        if parts
            .iter()
            .any(|p| p.is_context(0) && Some(p.content) != named.as_deref())
        {
            return Err(err(format!(
                "The ECPrivateKey of this composite ML-KEM key names a curve \
                 that is not {}.",
                self.name()
            )));
        }
        let want = self.scalar_len();
        let raw = key.content;
        let extra = raw.len().saturating_sub(want);
        if raw[..extra].iter().any(|&b| b != 0) {
            return Err(not_one());
        }
        let mut out = vec![0u8; want.saturating_sub(raw.len())];
        out.extend_from_slice(&raw[extra..]);
        Ok(out)
    }
}

/// One composite ML-KEM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompositeKem {
    /// This registry's id (`ML-KEM-768-X25519`); lower-cased, the key id a
    /// recipient's key type is.
    pub id: &'static str,
    /// The draft's name without its hash (`MLKEM768-ECDH-P256`).
    pub pqc: &'static str,
    pub name: &'static str,
    pub oid: &'static str,
    pub mlkem: MlKemSet,
    pub group: Group,
    label: &'static [u8],
}

/// `COMPOSITE_KEM_ALGS`, in its order.
pub const COMPOSITE_KEMS: [CompositeKem; 3] = [
    CompositeKem {
        id: "ML-KEM-768-X25519",
        pqc: "MLKEM768-X25519",
        name: "id-MLKEM768-X25519-SHA3-256",
        oid: "1.3.6.1.5.5.7.6.58",
        mlkem: ML_KEM_768,
        group: Group::X25519,
        // X-Wing's label, which revision -24 adopts.
        label: &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c],
    },
    CompositeKem {
        id: "ML-KEM-768-P256",
        pqc: "MLKEM768-ECDH-P256",
        name: "id-MLKEM768-ECDH-P256-SHA3-256",
        oid: "1.3.6.1.5.5.7.6.59",
        mlkem: ML_KEM_768,
        group: Group::Ec(Nist::P256),
        label: b"MLKEM768-P256",
    },
    CompositeKem {
        id: "ML-KEM-1024-P384",
        pqc: "MLKEM1024-ECDH-P384",
        name: "id-MLKEM1024-ECDH-P384-SHA3-256",
        oid: "1.3.6.1.5.5.7.6.63",
        mlkem: ML_KEM_1024,
        group: Group::Ec(Nist::P384),
        label: b"MLKEM1024-P384",
    },
];

/// What an encapsulation makes.
#[derive(Clone)]
pub struct Encapsulated {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

impl CompositeKem {
    /// By either spelling of its id.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn by_id(id: &str) -> Option<&'static CompositeKem> {
        COMPOSITE_KEMS
            .iter()
            .find(|k| k.id.eq_ignore_ascii_case(id))
    }

    // No span: a sum of two constants, as is the next.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn public_len(&self) -> usize {
        self.mlkem.public_len + self.group.public_len()
    }

    // No span: see above.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ciphertext_len(&self) -> usize {
        self.mlkem.ciphertext_len + self.group.public_len()
    }

    /// `(public, private)` in the draft's serializations.
    #[tracing::instrument(level = "debug", skip_all, fields(id = self.id))]
    pub fn generate(&self) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        let mut private = random_bytes(SEED_LEN)?;
        private.extend(self.group.private_bytes(&self.group.generate()?)?);
        Ok((self.public_of(&private)?, private))
    }

    /// `splitCompositeKemPrivate()`: the seed and the raw scalar.
    fn split(&self, private: &[u8]) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        if private.len() <= SEED_LEN {
            return Err(err(format!(
                "A {} private key here is the 64-octet ML-KEM seed and the \
                 traditional key; this one is {} octets.",
                self.pqc,
                private.len()
            )));
        }
        let (seed, traditional) = private.split_at(SEED_LEN);
        Ok((seed.to_vec(), self.group.scalar(traditional)?))
    }

    /// The public key of a private one.
    #[tracing::instrument(level = "debug", skip_all, fields(id = self.id))]
    pub fn public_of(&self, private: &[u8]) -> CryptoResult<Vec<u8>> {
        let (seed, scalar) = self.split(private)?;
        let (mut public, _) = self.mlkem.from_seed(&seed)?;
        public.extend(self.group.public(&scalar)?);
        Ok(public)
    }

    /// Section 4's combiner.
    fn combine(
        &self,
        ml_secret: &[u8],
        dh: &[u8],
        ephemeral: &[u8],
        public: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let input = [ml_secret, dh, ephemeral, public, self.label].concat();
        Ok(hash(MessageDigest::sha3_256(), &input)?.to_vec())
    }

    /// `compositeKemEncapsulate()`.
    #[tracing::instrument(level = "debug", skip_all, fields(id = self.id))]
    pub fn encapsulate(&self, public: &[u8]) -> CryptoResult<Encapsulated> {
        if public.len() != self.public_len() {
            return Err(err(format!(
                "A {} public key is {} octets; this one is {}.",
                self.pqc,
                self.public_len(),
                public.len()
            )));
        }
        let (ml_public, recipient) = public.split_at(self.mlkem.public_len);
        let (ml_secret, mut ciphertext) = self.mlkem.encaps(ml_public)?;
        let scalar = self.group.generate()?;
        let ephemeral = self.group.public(&scalar)?;
        let dh = self.group.dh(&scalar, recipient)?;
        let shared_secret =
            self.combine(&ml_secret, &dh, &ephemeral, recipient)?;
        ciphertext.extend(ephemeral);
        Ok(Encapsulated {
            ciphertext,
            shared_secret,
        })
    }

    /// `compositeKemDecapsulate()`: the shared secret.
    #[tracing::instrument(level = "debug", skip_all, fields(id = self.id))]
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
        private: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if ciphertext.len() != self.ciphertext_len() {
            return Err(err(format!(
                "A {} ciphertext is {} octets; this one is {}.",
                self.pqc,
                self.ciphertext_len(),
                ciphertext.len()
            )));
        }
        let (seed, scalar) = self.split(private)?;
        let (ml_ciphertext, ephemeral) =
            ciphertext.split_at(self.mlkem.ciphertext_len);
        let ml_secret = self.mlkem.decaps(&seed, ml_ciphertext)?;
        let dh = self.group.dh(&scalar, ephemeral)?;
        let own = self.group.public(&scalar)?;
        self.combine(&ml_secret, &dh, ephemeral, &own)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_composite_round_trips_and_a_wrong_key_differs() {
        for kem in &COMPOSITE_KEMS {
            let (public, private) = kem.generate().unwrap();
            assert_eq!(public.len(), kem.public_len());
            let made = kem.encapsulate(&public).unwrap();
            assert_eq!(made.ciphertext.len(), kem.ciphertext_len());
            assert_eq!(
                kem.decapsulate(&made.ciphertext, &private).unwrap(),
                made.shared_secret
            );
            let (_, other) = kem.generate().unwrap();
            assert_ne!(
                kem.decapsulate(&made.ciphertext, &other).unwrap(),
                made.shared_secret,
                "{}",
                kem.id
            );
            assert!(kem.decapsulate(&made.ciphertext[1..], &private).is_err());
            assert!(kem.encapsulate(&public[1..]).is_err());
        }
    }

    #[test]
    fn a_private_key_naming_another_curve_is_refused() {
        let kem = CompositeKem::by_id("ml-kem-768-p256").unwrap();
        let mut private = vec![7u8; SEED_LEN];
        private.extend(ec_private_key_der("P-384", &[1u8; 32]).unwrap());
        let why = kem.public_of(&private).unwrap_err().to_string();
        assert!(why.contains("a curve that is not P-256"), "{}", why);
        private.push(0);
        let why = kem.public_of(&private).unwrap_err().to_string();
        assert!(why.contains("not an ECPrivateKey"), "{}", why);
    }
}
