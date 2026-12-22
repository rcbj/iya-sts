// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE RELYING PARTY'S HALF OF OCSP (RFC 6960): the request
//! (`buildOcspRequest()`) and a response taken apart (`readOcsp()`'s
//! parsing, `certIdMatches()`, `ocspNonceOf()`, `ocspFreshness()`,
//! `ocspStatusOf()`). `crate::authority::ocsp` is the responder's half.
//!
//! Who may have signed an answer is asked of the network too — a delegated
//! responder's own status — so [`BasicResponse`] says who it names and
//! whether a key verifies it, and the caller decides.
//!
//! Every function here is a hot path, asked of every certificate of every
//! chain, and carries no span; the walk above them has its own.

use std::sync::Arc;

use sts_crypto::jws_alg::Hash;

use super::crl::extensions_of;
use super::held::Held;
use super::names::Name;
use super::{oid, reason_name, serial_key};
use crate::der::{self, Element};
use crate::error::PkiResult;
use crate::foreign::iso_ms;
use crate::x509::read::{verify_signed, Extension, Signed};
use crate::x509::time::read_time;

/// RFC 9654 section 3: a nonce of 32 octets.
pub const NONCE_LEN: usize = 32;

fn sha1(bytes: &[u8]) -> Vec<u8> {
    openssl::hash::hash(openssl::hash::MessageDigest::sha1(), bytes)
        .map(|d| d.to_vec())
        .unwrap_or_default()
}

/// `digestOf()`: the four CertID hashes this reader recomputes.
fn cert_id_hash(algorithm: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    Some(match algorithm {
        oid::SHA1 => sha1(bytes),
        "2.16.840.1.101.3.4.2.1" => Hash::Sha256.digest(bytes),
        "2.16.840.1.101.3.4.2.2" => Hash::Sha384.digest(bytes),
        "2.16.840.1.101.3.4.2.3" => Hash::Sha512.digest(bytes),
        _ => return None,
    })
}

/// The certificate a question is about: its issuer's name as the
/// certificate spells it, its issuer's key, its serial.
#[derive(Clone, Debug)]
pub struct Subject {
    issuer_name_der: Vec<u8>,
    issuer_key_bits: Vec<u8>,
    serial: Vec<u8>,
}

impl Subject {
    /// `None` when the certificate cannot be read closely enough.
    #[must_use]
    pub fn of(cert: &Held, issuer: &Held) -> Option<Subject> {
        let parts = cert.parts.as_ref()?;
        issuer.parts.as_ref()?;
        Some(Subject {
            issuer_name_der: parts.issuer_der.clone(),
            issuer_key_bits: issuer.key_bits(),
            serial: parts.serial.clone(),
        })
    }
}

/// `buildOcspRequest()`: one CertID, SHA-1 as RFC 5019 section 2.1.1 fixes
/// it and every responder answers, and the nonce.
pub fn build_request(
    subject: &Subject,
    nonce: &[u8; NONCE_LEN],
) -> PkiResult<Vec<u8>> {
    let cert_id = der::sequence(&[
        der::sequence(&[der::oid(oid::SHA1)?, der::null()]),
        der::octet_string(&sha1(&subject.issuer_name_der)),
        der::octet_string(&sha1(&subject.issuer_key_bits)),
        der::integer_raw(&subject.serial),
    ]);
    let extensions = der::sequence(&[der::sequence(&[
        der::oid(oid::OCSP_NONCE)?,
        der::octet_string(&der::octet_string(nonce)),
    ])]);
    Ok(der::sequence(&[der::sequence(&[
        der::sequence(&[der::sequence(&[cert_id])]),
        der::context(2, true, &extensions),
    ])]))
}

/// Why a response is not one that answers: `transport` where the responder
/// itself declined, which is a failure to be asked rather than a document
/// that cannot be believed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unusable {
    pub transport: bool,
    pub why: String,
}

impl Unusable {
    fn document(why: impl Into<String>) -> Unusable {
        Unusable {
            transport: false,
            why: why.into(),
        }
    }
}

/// Who a response says signed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponderId {
    ByName(Name),
    ByKey(Vec<u8>),
}

impl ResponderId {
    /// Whether a certificate is the one named.
    #[must_use]
    pub fn names(&self, cert: &Held) -> bool {
        match self {
            ResponderId::ByName(name) => cert
                .subject_name()
                .is_some_and(|subject| subject.key() == name.key()),
            ResponderId::ByKey(hash) => *hash == sha1(&cert.key_bits()),
        }
    }
}

/// CertStatus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertStatus {
    Good,
    Revoked {
        at: String,
        reason: String,
        reason_code: i64,
    },
    Unknown,
}

/// One SingleResponse.
#[derive(Clone, Debug)]
pub struct Single {
    hash_algorithm: String,
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
    pub status: CertStatus,
    pub this_update_ms: i64,
    pub next_update_ms: Option<i64>,
}

impl Single {
    fn matches(&self, subject: &Subject) -> bool {
        serial_key(&self.serial) == serial_key(&subject.serial)
            && cert_id_hash(&self.hash_algorithm, &subject.issuer_name_der)
                .is_some_and(|h| h == self.name_hash)
            && cert_id_hash(&self.hash_algorithm, &subject.issuer_key_bits)
                .is_some_and(|h| h == self.key_hash)
    }

    /// `ocspFreshness()`: why the answer is not fresh, or `None`.
    #[must_use]
    pub fn freshness_problem(
        &self,
        now_ms: i64,
        skew_ms: i64,
        max_age_ms: i64,
    ) -> Option<String> {
        if self.this_update_ms - skew_ms > now_ms {
            return Some(format!(
                "its thisUpdate is {}, in the future by more than pki.revocationClockSkewS",
                iso_ms(self.this_update_ms)
            ));
        }
        match self.next_update_ms {
            Some(next) if next + skew_ms < now_ms => Some(format!(
                "it is STALE — its nextUpdate was {}",
                iso_ms(next)
            )),
            None if self.this_update_ms + max_age_ms + skew_ms < now_ms => {
                Some(format!(
                    "it is STALE — it carries no nextUpdate, and its thisUpdate, {}, is older than pki.revocationOcspMaxAgeS",
                    iso_ms(self.this_update_ms)
                ))
            }
            _ => None,
        }
    }
}

/// What a response's nonce shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nonce {
    Matched,
    Absent,
}

impl Nonce {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Nonce::Matched => "matched",
            Nonce::Absent => "absent",
        }
    }
}

/// A BasicOCSPResponse taken apart, nothing of it believed yet.
pub struct BasicResponse {
    tbs: Vec<u8>,
    pub responder: ResponderId,
    singles: Vec<Single>,
    extensions: Vec<Extension>,
    signature_oid: String,
    signature_params: Vec<u8>,
    signature: Vec<u8>,
    /// The certificates it carries, unreadable ones left out.
    pub certificates: Vec<Arc<Held>>,
}

fn revoked_info(e: &Element<'_>) -> Option<CertStatus> {
    let parts = der::children(e.content)?;
    let at = read_time(parts.first()?)?;
    let holder = parts.iter().find(|p| p.is_context(0));
    let reason_code = holder
        .and_then(|h| der::read(h.content))
        .and_then(|v| der::integer_value(v.content))
        .unwrap_or(0);
    Some(CertStatus::Revoked {
        at: iso_ms(at.timestamp_millis()),
        reason: if holder.is_some() {
            reason_name(reason_code)
        } else {
            "unspecified".to_string()
        },
        reason_code,
    })
}

fn read_single(e: &Element<'_>) -> Option<Single> {
    let parts = der::children(e.content)?;
    let id = der::children(parts.first()?.content)?;
    let [algorithm, name_hash, key_hash, serial] = id.as_slice() else {
        return None;
    };
    let status = parts.get(1).filter(|s| s.class == 2)?;
    let time = |e: &Element<'_>| {
        (e.tag == der::GENERALIZED_TIME)
            .then(|| read_time(e))
            .flatten()
            .map(|t| t.timestamp_millis())
    };
    let next_update_ms = match parts.iter().skip(3).find(|p| p.is_context(0)) {
        Some(holder) => Some(time(&der::read(holder.content)?)?),
        None => None,
    };
    Some(Single {
        hash_algorithm: der::oid_string(
            der::children(algorithm.content)?.first()?.content,
        )?,
        name_hash: name_hash.content.to_vec(),
        key_hash: key_hash.content.to_vec(),
        serial: serial.content.to_vec(),
        status: match status.number {
            0 => CertStatus::Good,
            1 => revoked_info(status)?,
            _ => CertStatus::Unknown,
        },
        this_update_ms: time(parts.get(2)?)?,
        next_update_ms,
    })
}

/// OCSPResponseStatus by name, for a sentence.
fn response_status(code: i64) -> String {
    match code {
        1 => "malformedRequest".to_string(),
        2 => "internalError".to_string(),
        3 => "tryLater".to_string(),
        5 => "sigRequired".to_string(),
        6 => "unauthorized".to_string(),
        n => format!("status {}", n),
    }
}

impl BasicResponse {
    /// An OCSPResponse whose status is `successful` and whose type is
    /// id-pkix-ocsp-basic, opened.
    pub fn parse(document: &[u8]) -> Result<BasicResponse, Unusable> {
        let not_a_response = || {
            Unusable::document(
                "what it answered is not an OCSP response: it does not parse \
                 as one",
            )
        };
        let outer = der::read(document)
            .filter(|e| e.tag == der::SEQUENCE)
            .ok_or_else(not_a_response)?;
        let parts = der::children(outer.content).ok_or_else(not_a_response)?;
        let status = parts
            .first()
            .filter(|e| e.tag == 0x0a)
            .and_then(|e| der::integer_value(e.content))
            .ok_or_else(not_a_response)?;
        if status != 0 {
            return Err(Unusable {
                transport: true,
                why: format!(
                    "the responder answered {} rather than a response",
                    response_status(status)
                ),
            });
        }
        let bytes = parts
            .get(1)
            .filter(|e| e.is_context(0))
            .and_then(|e| der::read(e.content))
            .and_then(|e| der::children(e.content))
            .filter(|b| {
                b.len() == 2
                    && der::oid_string(b[0].content).as_deref()
                        == Some(oid::OCSP_BASIC)
            });
        let Some(bytes) = bytes else {
            return Err(Unusable::document(
                "it is not a basic OCSP response, the one type RFC 6960 \
                 section 4.2.1 requires a responder to support",
            ));
        };
        BasicResponse::read(bytes[1].content).ok_or_else(|| {
            Unusable::document(
                "its basic response did not parse: it is not a \
                 BasicOCSPResponse",
            )
        })
    }

    fn read(bytes: &[u8]) -> Option<BasicResponse> {
        let outer = der::read(bytes).filter(|e| e.tag == der::SEQUENCE)?;
        let top = der::children(outer.content)?;
        let (tbs, algorithm, signature) =
            (top.first()?, top.get(1)?, top.get(2)?);
        let mut fields = der::children(tbs.content)?.into_iter().peekable();
        // The version, [0] EXPLICIT, which a v1 response leaves out.
        fields.next_if(|e| e.is_context(0));
        let id = fields.next()?;
        let responder = if id.is_context(1) {
            ResponderId::ByName(Name::from_der(id.content)?)
        } else if id.is_context(2) {
            ResponderId::ByKey(der::read(id.content)?.content.to_vec())
        } else {
            return None;
        };
        let _produced_at =
            fields.next().filter(|e| e.tag == der::GENERALIZED_TIME)?;
        let singles = der::children(fields.next()?.content)?
            .iter()
            .map(read_single)
            .collect::<Option<Vec<Single>>>()?;
        let extensions = match fields.next_if(|e| e.is_context(1)) {
            Some(holder) => extensions_of(&der::read(holder.content)?)?,
            None => Vec::new(),
        };
        let certificates = match top.get(3).filter(|e| e.is_context(0)) {
            Some(holder) => der::children(der::read(holder.content)?.content)?
                .iter()
                .filter_map(|c| Held::from_der(c.raw))
                .collect(),
            None => Vec::new(),
        };
        let parts = der::children(algorithm.content)?;
        Some(BasicResponse {
            tbs: tbs.raw.to_vec(),
            responder,
            singles,
            extensions,
            signature_oid: der::oid_string(parts.first()?.content)?,
            signature_params: parts
                .get(1)
                .map(|p| p.raw.to_vec())
                .unwrap_or_default(),
            signature: signature
                .content
                .get(1..)
                .filter(|_| signature.tag == der::BIT_STRING)?
                .to_vec(),
            certificates,
        })
    }

    #[must_use]
    pub fn signature_oid(&self) -> &str {
        &self.signature_oid
    }

    /// The answer about one certificate, if it holds one.
    #[must_use]
    pub fn about(&self, subject: &Subject) -> Option<&Single> {
        self.singles.iter().find(|one| one.matches(subject))
    }

    /// `ocspSignatureVerifies()`.
    #[must_use]
    pub fn verifies_under(&self, cert: &Held) -> bool {
        cert.parts.as_ref().is_some_and(|parts| {
            verify_signed(
                &Signed {
                    tbs: &self.tbs,
                    signature_oid: &self.signature_oid,
                    signature_params: &self.signature_params,
                    signature: &self.signature,
                },
                &parts.spki,
            )
            .unwrap_or(false)
        })
    }

    /// `ocspNonceOf()`: a nonce that is not the one sent answers somebody
    /// else's question. `sent` is `None` for a stapled response, which
    /// answers no question of ours.
    pub fn nonce(
        &self,
        sent: Option<&[u8; NONCE_LEN]>,
        required: bool,
    ) -> Result<Nonce, &'static str> {
        let echoed = self.extensions.iter().find(|e| e.oid == oid::OCSP_NONCE);
        let Some(echoed) = echoed else {
            return if required {
                Err("it echoes no nonce, and pki.revocationOcspRequireNonce \
                     requires one")
            } else {
                Ok(Nonce::Absent)
            };
        };
        match sent {
            Some(sent) if echoed.value == der::octet_string(sent) => {
                Ok(Nonce::Matched)
            }
            _ => Err("it echoes a nonce that is not the one this request \
                      sent, so it answers somebody else's question — a \
                      replay"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_responder_that_declines_is_a_transport_failure() {
        // SEQUENCE { ENUMERATED tryLater }
        let declined = BasicResponse::parse(&[0x30, 3, 0x0a, 1, 3]).err();
        assert_eq!(
            declined,
            Some(Unusable {
                transport: true,
                why: "the responder answered tryLater rather than a response"
                    .to_string()
            })
        );
        assert!(BasicResponse::parse(b"nonsense")
            .err()
            .is_some_and(|u| !u.transport));
    }
}
