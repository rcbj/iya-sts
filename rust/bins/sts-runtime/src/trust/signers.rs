// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHOSE CERTIFICATE A MESSAGE WAS SIGNED WITH (`signingIdentityOf()` and
//! `signingCertificateFor()` of `common/tls_client_certificates.js`): a
//! WS-Security signature names one, and no handshake has checked it.
//!
//! A leaf of this realm's message-signing authority is verified by finding
//! that authority by name and by signature. Any other certificate is an
//! identity only as the one entry that stores it, byte for byte: stored on
//! two it names nobody.
//!
//! A realm's certificate sign-in profiles and its outside card issuers may
//! name another holder, or none, for the same certificate, and neither is
//! ported. A realm that has set either up is therefore answered that nobody
//! is known, rather than by the entry alone.

use serde_json::Value as Json;
use sts_crypto::jws_alg::Hash;
use sts_directory::entries::Field;
use sts_directory::{Directory, EntryExt};
use sts_enroll::core::normal_serial;
use sts_ldap::service_dn::{is_under, normalize_dn};
use sts_pki::authority::catalog::{PROCESS_SCOPE, SERVICE_SCOPE};
use sts_pki::path::entry::{name_lines, Entry};
use sts_pki::x509::read::Certificate;
use sts_trust::material::Cert;
use sts_trust::revocation::Presented;

use super::clients::{common_name, holders_of, Identity, MESSAGE_SIGNING};
use super::Trust;

/// Who signed.
pub(crate) enum SignedBy {
    /// The holder of a certificate this realm issued for signing.
    Issued(Identity),
    /// The entry that stores an outside authority's certificate.
    Stored(StoredOn),
    /// An outside authority's that names nobody.
    Unknown(Unknown),
    /// Nobody, and why.
    Nobody(String),
}

/// The one entry an outside certificate is stored on.
pub(crate) struct StoredOn {
    pub kind: &'static str,
    pub name: String,
    pub dn: String,
    pub serial: String,
}

/// Why an outside certificate names nobody.
pub(crate) enum Unknown {
    Nowhere(String),
    Twice(String),
}

/// What a WS-Security reference that carries no certificate names one by,
/// each in lowercase hex.
pub(crate) enum NamedBy<'a> {
    Sha1(&'a str),
    KeyIdentifier(&'a str),
    IssuerSerial(&'a str, &'a str),
}

/// A certificate that verified by no handshake, which is what was signed
/// with.
// A hot path, a constructor: no span.
pub(crate) fn alone(leaf: Vec<u8>) -> Presented {
    Presented {
        leaf,
        chain: Vec::new(),
        verified: true,
    }
}

/// A digest in lowercase hex.
// A hot path, one digest: no span.
pub(crate) fn hex_of(hash: Hash, bytes: &[u8]) -> String {
    hash.digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// An instant as OpenSSL prints one, `Dec 22 21:00:00 2026 GMT`.
fn printed(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|at| at.format("%b %e %H:%M:%S %Y GMT").to_string())
        .unwrap_or_default()
}

/// `issuerKeyOf()`: a name's RDNs, whatever order they are written in.
fn issuer_key(name: &str) -> Vec<String> {
    let mut parts: Vec<String> = name
        .split([',', '\n'])
        .map(|one| one.trim().to_lowercase())
        .filter(|one| !one.is_empty())
        .collect();
    parts.sort();
    parts
}

fn signs(leaf: &Entry) -> bool {
    let usage = leaf.facts().key_usage.as_ref();
    usage.is_some_and(|all| all.contains(&"digitalSignature"))
}

impl Trust {
    /// `signingIdentityOf()`, before the holder's present name is asked for
    /// ([`Trust::current_holder`]) and before revocation, which is the
    /// caller's. `skew_ms` is `oauth2.clockSkewS`.
    #[tracing::instrument(level = "debug", skip(self, certificate))]
    pub(crate) fn signed_by(
        &self,
        certificate: &str,
        now_ms: i64,
        skew_ms: i64,
    ) -> SignedBy {
        let Some(leaf) = Cert::from(certificate).entry() else {
            return SignedBy::Nobody(
                "the certificate could not be read".to_string(),
            );
        };
        let facts = leaf.facts();
        if facts.not_before_ms.saturating_sub(skew_ms) > now_ms {
            return SignedBy::Nobody(format!(
                "the certificate is not valid until {}",
                printed(facts.not_before_ms)
            ));
        }
        if facts.not_after_ms.saturating_add(skew_ms) <= now_ms {
            return SignedBy::Nobody(format!(
                "the certificate expired at {}",
                printed(facts.not_after_ms)
            ));
        }
        let links = self.door.revocation().issuers_of(&alone(leaf.der.clone()));
        if !links.iter().any(|link| link.source == "register") {
            return match self.stored_on(&leaf.der) {
                Ok(held) if signs(&leaf) => SignedBy::Stored(held),
                Ok(held) => SignedBy::Nobody(format!(
                    "the certificate is stored on {}, and its keyUsage does \
                     not include digitalSignature",
                    held.dn
                )),
                Err(why) => SignedBy::Unknown(why),
            };
        }
        let mut out = Identity::default();
        if let Some(first) = links.first() {
            out.serial.clone_from(&first.serial_hex);
            let by = first.authority.as_ref();
            if let Some(by) = by.filter(|_| first.source == "register") {
                out.scope.clone_from(&by.scope);
                out.authority.clone_from(&by.ca);
            }
        }
        match self.signing_holder(&leaf, &out) {
            Ok((kind, name)) => {
                out.kind = kind;
                out.name = name;
                SignedBy::Issued(out)
            }
            Err(why) => SignedBy::Nobody(why),
        }
    }

    /// `storedIdentityOf()`: the one person or application of this realm
    /// whose entry stores an outside certificate.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn stored_on(&self, der: &[u8]) -> Result<StoredOn, Unknown> {
        let here = sts_core::realm::current_id();
        let outside = "the certificate is from an outside certificate \
                       authority";
        for key in ["certSignIn.profiles", "piv.externalIssuers"] {
            let set = self.directory.settings.value_of(key);
            if !set.as_str().trim().is_empty() {
                return Err(Unknown::Nowhere(format!(
                    "{outside} and the \"{here}\" realm maps such \
                     certificates by {key}, which is not available here yet"
                )));
            }
        }
        let digest = hex_of(Hash::Sha256, der);
        let index = &self.directory.index;
        let held = index.holding(&here, Field::CertificateDigest, &digest);
        let mut all = held.into_iter().map(|(_, entry)| entry);
        let Some(entry) = all.next() else {
            return Err(Unknown::Nowhere(format!(
                "{outside} and is not stored in userCertificate on any entry \
                 of the \"{here}\" realm (SHA-256 {digest}); an outside \
                 certificate names the one entry it is stored on, and \
                 nothing else — store it on the person's or the \
                 application's entry first (a renewed certificate is stored \
                 again)"
            )));
        };
        let others: Vec<String> = all.map(|one| one.dn).collect();
        if !others.is_empty() {
            return Err(Unknown::Twice(format!(
                "{outside} and is stored in userCertificate on more than one \
                 entry of the \"{here}\" realm ({}, {}), so it names \
                 nobody; store it on exactly one",
                entry.dn,
                others.join(", ")
            )));
        }
        let base = self.directory.base(&here).unwrap_or_default();
        let beneath = |container: &str| {
            let container = format!("{container},{base}");
            is_under(Some(&entry.dn), Some(&container))
                && normalize_dn(Some(&entry.dn))
                    != normalize_dn(Some(&container))
        };
        let identifier = entry.first("appidentifier").unwrap_or("");
        let (kind, name) = if beneath("ou=users") {
            ("person", Directory::person_name_of(&entry))
        } else if !identifier.is_empty() && beneath("ou=applications") {
            ("application", identifier.to_string())
        } else {
            return Err(Unknown::Nowhere(format!(
                "{outside} and is stored on {}, which is neither a person \
                 nor an application",
                entry.dn
            )));
        };
        let read = Certificate::from_der(der).ok();
        Ok(StoredOn {
            kind,
            name,
            serial: read
                .map(|c| sts_pki::der::hex(&c.serial))
                .unwrap_or_default(),
            dn: entry.dn,
        })
    }

    // The one entry a leaf of this service's own names for signing here.
    fn signing_holder(
        &self,
        leaf: &Entry,
        by: &Identity,
    ) -> Result<(&'static str, String), String> {
        let of_a_realm =
            ![SERVICE_SCOPE, PROCESS_SCOPE, ""].contains(&by.scope.as_str());
        if !of_a_realm || by.authority != MESSAGE_SIGNING {
            let whose = match by.authority.as_str() {
                "" => String::new(),
                ca => format!(" (it was signed by the \"{ca}\" authority)"),
            };
            return Err(format!(
                "the certificate chains to this service's own Root, but it \
                 was not issued by a realm's message-signing Issuing \
                 CA{whose}; only a certificate from that authority signs a \
                 request as its holder"
            ));
        }
        if !signs(leaf) {
            return Err("the certificate's keyUsage does not include \
                        digitalSignature"
                .to_string());
        }
        let read = Certificate::from_der(&leaf.der).ok();
        let mut holders = read.as_ref().map(holders_of).unwrap_or_default();
        let (kind, name) = match (holders.pop(), holders.is_empty()) {
            (Some(one), true) => one,
            _ => {
                return Err("the certificate does not name exactly one person \
                            or application in a urn:sts:person:, urn:sts:sa: \
                            or urn:sts:application: subjectAltName, so there \
                            is no one entry it could be the identity of"
                    .to_string())
            }
        };
        if name != common_name(leaf) {
            return Err(format!(
                "the certificate's common name and its subjectAltName do not \
                 name the same {kind}"
            ));
        }
        if self.registry.get(&by.scope).is_none() {
            return Err(format!(
                "the certificate was issued in the \"{}\" realm, which no \
                 longer exists",
                by.scope
            ));
        }
        let here = sts_core::realm::current_id();
        if by.scope != here {
            return Err(format!(
                "the certificate was issued by the \"{}\" realm's \
                 message-signing authority and this request is in \"{here}\"",
                by.scope
            ));
        }
        Ok((kind, name))
    }

    /// `currentHolderOf()`: the name the holder of a certificate issued here
    /// goes by now, by the subject its record was made for. A person made
    /// since at the name of one who is gone is somebody else, and is
    /// refused. `name_of` answers a subject's present name.
    #[tracing::instrument(level = "debug", skip(self, name_of))]
    pub(crate) fn current_holder(
        &self,
        who: &Identity,
        name_of: impl Fn(&str) -> Option<String>,
    ) -> Result<String, String> {
        if who.kind != "person" {
            return Ok(who.name.clone());
        }
        let Some(own) = self.authority.0.get() else {
            return Err("this service holds no certificate authority".into());
        };
        let text = |row: &Json, name: &str| {
            row.get(name)
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string()
        };
        // The certificates in their slots, and those whose holder was
        // deleted, which are only in the register of what was issued.
        let serial = normal_serial(&who.serial);
        let mut rows = own.certificates_for(&who.scope, &who.authority);
        rows.extend(own.issued_key_pairs_for(&who.scope, &who.authority));
        let row = rows
            .into_iter()
            .find(|row| normal_serial(&text(row, "serialHex")) == serial);
        let Some(row) = row else {
            return Ok(who.name.clone());
        };
        let subject = text(&row, "holderSubject");
        if subject.is_empty() {
            if text(&row, "subjectKind").starts_with("deleted-") {
                return Err(format!(
                    "the certificate was issued to the person \"{}\", who was \
                     deleted; a person created since under that name is \
                     somebody else",
                    who.name
                ));
            }
            return Ok(who.name.clone());
        }
        name_of(&subject).ok_or_else(|| {
            format!(
                "the certificate was issued to the person \"{}\", whose \
                 directory entry is gone; a person created since under that \
                 name is somebody else",
                who.name
            )
        })
    }

    /// `signingCertificateFor()`: a certificate this realm issued for
    /// signing, by a reference that does not carry it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn signing_certificate(
        &self,
        named: &NamedBy<'_>,
    ) -> Option<String> {
        let own = self.authority.0.get()?;
        let here = sts_core::realm::current_id();
        let rows = own.certificates_for(&here, MESSAGE_SIGNING);
        rows.into_iter().find_map(|row| {
            let pem = row.get("certificatePem")?.as_str()?;
            let held = Cert::from(pem).entry()?;
            let is_it = match named {
                NamedBy::Sha1(sha1) => sts_pki::der::hex(
                    &sts_crypto::content_hash::sha1(&held.der),
                )
                .eq_ignore_ascii_case(sha1),
                NamedBy::KeyIdentifier(ski) => {
                    let own = &held.facts().key_identifier;
                    !ski.is_empty() && own.eq_ignore_ascii_case(ski)
                }
                NamedBy::IssuerSerial(issuer, serial) => {
                    let own = row.get("serialHex")?.as_str()?;
                    let read = Certificate::from_der(&held.der).ok()?;
                    let lines = name_lines(&read.issuer_der);
                    normal_serial(own) == normal_serial(serial)
                        && issuer_key(&lines.join("\n")) == issuer_key(issuer)
                }
            };
            is_it.then(|| pem.to_string())
        })
    }

    /// The name written in a certificate and whether it is an application's:
    /// its `urn:sts:` name, else its common name.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn stated_name(certificate: &str) -> Option<(String, bool)> {
        let leaf = Cert::from(certificate).entry()?;
        let read = Certificate::from_der(&leaf.der).ok()?;
        if let Some((kind, name)) = holders_of(&read).into_iter().next() {
            return Some((name, kind == "application"));
        }
        Some((common_name(&leaf), false)).filter(|(name, _)| !name.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::{issuer_key, printed};

    #[test]
    fn an_issuer_is_the_same_in_any_order() {
        assert_eq!(
            issuer_key("CN=Signing CA, O=Example"),
            issuer_key("o=example\ncn=signing ca")
        );
        assert_ne!(issuer_key("CN=a"), issuer_key("CN=a, O=b"));
    }

    #[test]
    fn an_instant_is_printed_as_openssl_does() {
        assert_eq!(printed(1_766_000_000_000), "Dec 17 19:33:20 2025 GMT");
        assert_eq!(printed(0), "Jan  1 00:00:00 1970 GMT");
    }
}
