// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The client's certificate, from what it sent to whom it proved.
//!
//! Three types, each made from the one before and in no other way:
//! [`PresentedCertificate`] is bytes a client sent;
//! [`ValidatedCertificate`] has a path to an anchor, is of one of this
//! realm's identity Issuing CAs, is not revoked, may be used for this, and
//! is the client's; [`ProvenCertificate`] is one whose key signed the
//! request.

use sts_core::errors::codes;
use sts_kerberos::messages::{AuthorizationEntry, PrincipalName};
use sts_kerberos::pkinit::{
    enc_sequence_of_raw, enc_typed_data, error, initial_verified_cas, td,
    ExternalPrincipalIdentifier, Krb5PrincipalName, TypedData,
};
use sts_pki::der::{context, tlv, INTEGER};
use sts_pki::path::Entry;
use sts_pki::x509::read::Certificate;

use super::ber::{Ber, BIT_STRING, BOOLEAN, OCTET_STRING, OID, SEQUENCE};
use super::ports::ClientCertificates;
use super::signed_data::digest_algorithms;
use crate::kdc::ports::Refusal;
use crate::preauth::{at_realm, refuse, PreauthRealm};

const CLIENT_AUTH: &str = "1.3.6.1.5.2.3.4";
const SMARTCARD_LOGON: &str = "1.3.6.1.4.1.311.20.2.2";
/// `id-pkinit-san`.
const PKINIT_SAN: &str = "1.3.6.1.5.2.2";
const KEY_USAGE: &str = "2.5.29.15";
const SUBJECT_ALT_NAME: &str = "2.5.29.17";
const EXTENDED_KEY_USAGE: &str = "2.5.29.37";
const NOT_DECODED: &str = "(an id-pkinit-san that does not decode)";

/// A certificate a client sent. It says nothing yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedCertificate(Vec<u8>);

impl PresentedCertificate {
    // A hot path: a constructor; no span.
    pub(super) fn new(der: &[u8]) -> Self {
        PresentedCertificate(der.to_vec())
    }

    // A hot path: an accessor; no span.
    pub(super) fn der(&self) -> &[u8] {
        &self.0
    }
}

/// A certificate that is the client's. That the client holds its key is
/// not known yet.
#[derive(Debug, Clone)]
pub struct ValidatedCertificate {
    /// To the anchor, itself first.
    path: Vec<Vec<u8>>,
    /// How it was bound to the client, for the log.
    how: String,
    hardware: bool,
    smart_card: bool,
    not_after_ms: i64,
}

impl ValidatedCertificate {
    // A hot path: an accessor; no span.
    pub(super) fn der(&self) -> &[u8] {
        self.path.first().map_or(&[], Vec::as_slice)
    }
}

/// A certificate whose key signed this request: who the client is.
#[derive(Debug, Clone)]
pub struct ProvenCertificate(ValidatedCertificate);

// Hot paths, all of them: a constructor and accessors; no span.
impl ProvenCertificate {
    // A hot path: see above.
    pub(super) fn of(validated: ValidatedCertificate) -> Self {
        ProvenCertificate(validated)
    }
    // A hot path: see above.
    pub(super) fn how(&self) -> &str {
        &self.0.how
    }
    // A hot path: see above.
    pub(super) fn hardware(&self) -> bool {
        self.0.hardware
    }
    // A hot path: see above.
    pub(super) fn smart_card(&self) -> bool {
        self.0.smart_card
    }
    // A hot path: see above.
    pub(super) fn not_after_ms(&self) -> i64 {
        self.0.not_after_ms
    }

    /// AD-INITIAL-VERIFIED-CAS: the authorities on its path.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verified_cas(&self) -> AuthorizationEntry {
        let cas: Vec<_> = self
            .0
            .path
            .iter()
            .skip(1)
            .map(|ca| identifier(ca))
            .collect();
        initial_verified_cas(&cas)
    }
}

/// `epiOf()`: a certificate by its subject, its issuer and its serial.
fn identifier(der: &[u8]) -> ExternalPrincipalIdentifier {
    match Certificate::from_der(der) {
        Ok(c) => ExternalPrincipalIdentifier {
            issuer_and_serial_number: Some(enc_sequence_of_raw(&[
                c.issuer_der,
                tlv(INTEGER, &c.serial),
            ])),
            subject_name: Some(c.subject_der),
            subject_key_identifier: None,
        },
        Err(e) => {
            tracing::debug!("Caught in identifier(): {e}");
            ExternalPrincipalIdentifier::default()
        }
    }
}

// A hot path: one encoding, on a refusal; no span.
pub(super) fn typed_data(kind: i64, value: Vec<u8>) -> Vec<u8> {
    enc_typed_data(&[TypedData {
        r#type: kind,
        value: Some(value),
    }])
}

fn identifiers<'a>(
    kind: i64,
    certificates: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<u8> {
    let all: Vec<_> = certificates
        .into_iter()
        .map(|one| identifier(one).encode())
        .collect();
    typed_data(kind, enc_sequence_of_raw(&all))
}

/// A refusal that carries error data.
// A hot path: `refuse()` has the span.
pub(super) fn refuse_with<T>(
    refused: Result<T, Refusal>,
    e_data: Option<Vec<u8>>,
) -> Result<T, Refusal> {
    refused.map_err(|why| Refusal { e_data, ..why })
}

/// `CERT_SIGNATURE_DIGESTS`: the digest a certificate is signed over. An
/// ML-DSA or SLH-DSA signature names none of its own.
fn signature_digest(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.4" => "MD5",
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => "SHA1",
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => "SHA256",
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => "SHA384",
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => "SHA512",
        _ => {
            let own = oid
                .strip_prefix("2.16.840.1.101.3.4.3.")
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| (17..=31).contains(&n));
            if own {
                "none"
            } else {
                ""
            }
        }
    }
}

/// What PKINIT asks of a certificate (`pki.pkinitCertificateFacts()`).
struct Facts {
    signature_oid: String,
    not_after_ms: i64,
    purposes: Vec<String>,
    digital_signature: bool,
    /// The names of its id-pkinit-sans; `None` for one that does not
    /// decode.
    names: Vec<Option<Krb5PrincipalName>>,
}

impl Facts {
    /// `None` for what is not a certificate to OpenSSL and to this reader
    /// both, and for one that carries an extension twice (RFC 5280 section
    /// 4.2).
    fn of(der: &[u8]) -> Option<Facts> {
        if Entry::from_der(der).is_none_or(|read| read.der != der) {
            return None;
        }
        let certificate = Certificate::from_der(der)
            .map_err(|e| tracing::debug!("Caught in Facts::of(): {e}"))
            .ok()?;
        if !extensions_are_whole(der) {
            return None;
        }
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Facts {
            signature_oid: certificate.signature_oid.clone(),
            not_after_ms: certificate.not_after.timestamp_millis(),
            purposes: Vec::new(),
            digital_signature: true,
            names: Vec::new(),
        };
        for extension in &certificate.extensions {
            let oid = extension.oid.as_str();
            if seen.contains(&oid) {
                return None;
            }
            seen.push(oid);
            if ![KEY_USAGE, SUBJECT_ALT_NAME, EXTENDED_KEY_USAGE].contains(&oid)
            {
                continue;
            }
            let value = Ber::one(&extension.value)?;
            match oid {
                // An absent KeyUsage allows it; its first bit says so.
                KEY_USAGE => {
                    out.digital_signature = value.is(BIT_STRING)
                        && value.content.get(1).is_some_and(|b| b & 0x80 != 0);
                }
                EXTENDED_KEY_USAGE => {
                    out.purposes =
                        value.kids.iter().filter_map(Ber::oid).collect();
                }
                _ => {
                    out.names = value.kids.iter().filter_map(san).collect();
                }
            }
        }
        Some(out)
    }
}

/// Every extension is an OID, perhaps a BOOLEAN, and an OCTET STRING.
fn extensions_are_whole(der: &[u8]) -> bool {
    let Some(certificate) = Ber::one(der) else {
        return false;
    };
    let fields = certificate.kids.first().map_or(&[][..], |tbs| &tbs.kids);
    let Some(held) = fields.iter().find(|one| one.is_context(3)) else {
        return true;
    };
    let [all] = held.kids.as_slice() else {
        return false;
    };
    all.is(SEQUENCE)
        && all.kids.iter().all(|one| {
            one.is(SEQUENCE)
                && match one.kids.as_slice() {
                    [oid, value] => oid.is(OID) && value.is(OCTET_STRING),
                    [oid, critical, value] => {
                        oid.is(OID)
                            && critical.is(BOOLEAN)
                            && value.is(OCTET_STRING)
                    }
                    _ => false,
                }
        })
}

/// The name of an id-pkinit-san; the outer `None` for any other name.
fn san(name: &Ber<'_>) -> Option<Option<Krb5PrincipalName>> {
    if !name.is_context(0) || name.algorithm().as_deref() != Some(PKINIT_SAN) {
        return None;
    }
    let inner = match name.kids.as_slice() {
        [_, value] => value.kids.first(),
        _ => None,
    };
    Some(inner.and_then(|one| {
        Krb5PrincipalName::read(one.raw)
            .map_err(|e| tracing::debug!("Caught in san(): {e}"))
            .ok()
    }))
}

/// The whole of `checkCertificate()`, for one request.
pub(super) struct Checker<'a> {
    pub realm: PreauthRealm<'a>,
    pub trust: &'a dyn ClientCertificates,
    pub cname: &'a [String],
    /// The realm the request names.
    pub named: &'a str,
}

impl Checker<'_> {
    /// The certificate as the client's, or why it is not. **CPU WORK**
    /// (D22): the path's signatures, in the trust port.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn validate(
        &self,
        presented: Option<(&PresentedCertificate, Vec<&PresentedCertificate>)>,
    ) -> Result<ValidatedCertificate, Refusal> {
        let anchors = || {
            Some(identifiers(
                td::TRUSTED_CERTIFIERS,
                self.trust.anchors().iter().map(Vec::as_slice),
            ))
        };
        let Some((leaf, others)) = presented else {
            return refuse_with(
                refuse(
                    error::CANT_VERIFY_CERTIFICATE,
                    codes::STS_KRB_0181,
                    "the signedAuthPack does not carry the signer's \
                     certificate",
                ),
                anchors(),
            );
        };
        let leaf = leaf.der();
        let Some(facts) = Facts::of(leaf) else {
            return refuse(
                error::INVALID_CERTIFICATE,
                codes::STS_KRB_0181,
                "the signer's certificate cannot be read",
            );
        };
        self.digest_accepted(&facts)?;
        let others: Vec<Vec<u8>> =
            others.iter().map(|one| one.der().to_vec()).collect();
        let found = self
            .trust
            .path(leaf, &others, self.realm.now(), self.realm.skew_ms())
            .await;
        let invalid = || Some(identifiers(td::INVALID_CERTIFICATES, [leaf]));
        let path = match found {
            // A path is the path of THIS certificate.
            Ok(path) if path.first().is_some_and(|c| c == leaf) => path,
            Ok(_) => {
                return refuse_with(
                    self.no_path("the path is another certificate's"),
                    anchors(),
                )
            }
            Err(why) if why.bad_signature => {
                return refuse_with(
                    refuse(
                        error::INVALID_CERTIFICATE,
                        codes::STS_KRB_0183,
                        format!(
                            "a certificate in the request has a signature \
                             that does not verify: {}",
                            why.reason
                        ),
                    ),
                    invalid(),
                )
            }
            Err(why) => {
                return refuse_with(self.no_path(&why.reason), anchors())
            }
        };
        let chain = &path[1..];
        self.identity_authority(leaf, chain)?;
        if let Err(why) = self.trust.revocation(leaf, chain).await {
            let (code, error_code) = if why.revoked {
                (error::REVOKED_CERTIFICATE, codes::STS_KRB_0185)
            } else {
                (error::REVOCATION_STATUS_UNKNOWN, codes::STS_KRB_0186)
            };
            return refuse_with(
                refuse(
                    code,
                    error_code,
                    format!(
                        "the client certificate was refused on revocation \
                         (pki.revocationCheck): {}",
                        why.why
                    ),
                ),
                invalid(),
            );
        }
        purpose_accepted(&facts)?;
        let (how, key_source) = self.bind(leaf, chain, &facts)?;
        let username = match self.cname {
            [one] => one.as_str(),
            _ => "",
        };
        let evidence = self.trust.evidence(leaf, username);
        if !evidence.card_auth.is_empty() {
            return refuse(
                error::CLIENT_NOT_TRUSTED,
                codes::STS_PIV_0013,
                evidence.card_auth,
            );
        }
        let inferred = facts.purposes.iter().any(|p| p == SMARTCARD_LOGON)
            && key_source != "server"
            && evidence.inference_allowed;
        Ok(ValidatedCertificate {
            how,
            hardware: inferred || evidence.hardware,
            smart_card: evidence.hardware && evidence.smart_card,
            not_after_ms: facts.not_after_ms,
            path,
        })
    }

    fn no_path<T>(&self, reason: &str) -> Result<T, Refusal> {
        refuse(
            error::CANT_VERIFY_CERTIFICATE,
            codes::STS_KRB_0183,
            format!(
                "the client certificate does not validate to this service's \
                 Root: {reason}"
            ),
        )
    }

    fn digest_accepted(&self, facts: &Facts) -> Result<(), Refusal> {
        let digest = signature_digest(&facts.signature_oid);
        if !matches!(digest, "" | "MD5" | "SHA1") {
            return Ok(());
        }
        let with = if digest.is_empty() {
            format!("an unknown algorithm ({})", facts.signature_oid)
        } else {
            digest.to_string()
        };
        let accepted = digest_algorithms().ok().map(|all| {
            typed_data(
                td::CERT_DIGEST_ALGORITHMS,
                enc_sequence_of_raw(&[context(
                    0,
                    true,
                    &enc_sequence_of_raw(&all),
                )]),
            )
        });
        refuse_with(
            refuse(
                error::DIGEST_IN_CERT_NOT_ACCEPTED,
                codes::STS_KRB_0182,
                format!(
                    "the client certificate is signed with {with}; this KDC \
                     accepts SHA-256, SHA-384 and SHA-512, and an ML-DSA or \
                     SLH-DSA signature, which names no separate digest"
                ),
            ),
            accepted,
        )
    }

    /// It was signed by one of THIS realm's identity Issuing CAs.
    fn identity_authority(
        &self,
        leaf: &[u8],
        chain: &[Vec<u8>],
    ) -> Result<(), Refusal> {
        let cas = self.trust.identity_cas();
        let issuer = self.trust.issuer(leaf, chain);
        let ours = issuer.as_ref().is_some_and(|by| {
            by.realm_id == self.realm.realm.id && cas.contains(&by.ca)
        });
        if ours {
            return Ok(());
        }
        let signed = issuer.map_or(String::new(), |by| {
            format!(
                "; it was signed by the \"{}\" authority of \"{}\"",
                by.ca,
                if by.realm_id.is_empty() {
                    "default"
                } else {
                    &by.realm_id
                }
            )
        });
        refuse(
            error::CLIENT_NOT_TRUSTED,
            codes::STS_KRB_0184,
            format!(
                "the client certificate was not issued by one of this \
                 realm's identity Issuing CAs ({}){signed}",
                cas.join(", ")
            ),
        )
    }

    /// `binding()`: how it is the client's, and who made its key.
    fn bind(
        &self,
        leaf: &[u8],
        chain: &[Vec<u8>],
        facts: &Facts,
    ) -> Result<(String, String), Refusal> {
        let asked = at_realm(self.cname, self.named);
        let mismatch = |why: String| {
            refuse(error::CLIENT_NAME_MISMATCH, codes::STS_KRB_0188, why)
        };
        // Compared by its parts: a name is not its spelling.
        let is_asked = |one: &Krb5PrincipalName| {
            one.realm == self.named && one.name.name == self.cname
        };
        let foreign: Vec<String> = facts
            .names
            .iter()
            .filter(|one| !one.as_ref().is_some_and(is_asked))
            .map(|one| match one {
                Some(one) => at_realm(&one.name.name, &one.realm),
                None => NOT_DECODED.to_string(),
            })
            .collect();
        if !foreign.is_empty() {
            return mismatch(format!(
                "the client certificate's id-pkinit-san names {}, not \
                 {asked}",
                foreign.join(", ")
            ));
        }
        let [name] = self.cname else {
            return mismatch(format!(
                "PKINIT binds a certificate to a person, whose principal \
                 has one component; {asked} has {}",
                self.cname.len()
            ));
        };
        match self.trust.person(leaf, chain) {
            Ok(Some(person)) if person.username != *name => {
                return mismatch(format!(
                    "the client certificate was issued to {}, not {asked}",
                    person.username
                ))
            }
            Ok(Some(person))
                if person.held && person.realm_id == self.realm.realm.id =>
            {
                return Ok((
                    format!("recorded on {name}'s entry"),
                    person.key_source,
                ))
            }
            Ok(_) => {}
            Err(why) => {
                tracing::debug!("Caught in bind(): {why}");
                return mismatch(
                    "whose certificate this is cannot be read just now"
                        .to_string(),
                );
            }
        }
        if !facts.names.is_empty() {
            return Ok((
                format!("its id-pkinit-san names {asked}"),
                String::new(),
            ));
        }
        mismatch(format!(
            "the client certificate is not recorded on {name}'s entry and \
             carries no id-pkinit-san naming {asked}"
        ))
    }
}

fn purpose_accepted(facts: &Facts) -> Result<(), Refusal> {
    let purposed = facts
        .purposes
        .iter()
        .any(|p| p == CLIENT_AUTH || p == SMARTCARD_LOGON);
    if purposed && facts.digital_signature {
        return Ok(());
    }
    refuse(
        error::INCONSISTENT_KEY_PURPOSE,
        codes::STS_KRB_0187,
        if purposed {
            "the client certificate's keyUsage does not allow \
             digitalSignature"
        } else {
            "the client certificate carries neither id-pkinit-KPClientAuth \
             nor smart-card logon in its extended key usage"
        },
    )
}

/// `isAnonymous()`.
// A hot path: two comparisons; no span.
pub(super) fn names(cname: Option<&PrincipalName>) -> &[String] {
    cname.map_or(&[], |one| one.name.as_slice())
}
