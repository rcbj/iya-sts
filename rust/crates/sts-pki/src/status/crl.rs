// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CERTIFICATE REVOCATION LIST SOMEBODY ELSE SIGNED (RFC 5280 section 5):
//! `readCrl()`'s reading, `entriesOf()`, `readIssuingDistributionPoint()`,
//! `scopeProblem()`, `deltaProblem()` and `mergedEntries()`.
//!
//! Who may have signed it is the caller's question, because it is asked of
//! a path, of held authorities and of a network: [`CrlDocument`] answers who
//! it says issued it and whether a key verifies it, and
//! [`CrlDocument::facts`] everything section 6.3.3 asks once a signer is
//! settled.
//!
//! Every function here is a hot path, asked of every certificate of every
//! chain, and carries no span; the walk above them has its own.

use std::collections::HashMap;

use openssl::bn::BigNum;

use super::names::{directory_name, whole_name, GeneralName, Name};
use super::points::{
    point_name, points_of_extension, reason_mask, Dial, Point, PointName,
};
use super::{
    oid, reason_name, serial_key, ALL_REASONS, REASON_REMOVE_FROM_CRL,
};
use crate::der::{self, Element};
use crate::foreign::iso_ms;
use crate::x509::read::{verify_signed, Extension, Signed};
use crate::x509::time::read_time;

/// Section 5.2's extensions this reader acts on or may ignore safely.
const UNDERSTOOD: [&str; 7] = [
    "2.5.29.20",
    "2.5.29.35",
    "2.5.29.18",
    "2.5.29.27",
    "2.5.29.28",
    "2.5.29.46",
    "1.3.6.1.5.5.7.1.1",
];
const UNDERSTOOD_ENTRY: [&str; 3] = ["2.5.29.21", "2.5.29.24", "2.5.29.29"];

/// A CRL number: an unsigned integer of any length (section 5.2.3 allows
/// twenty octets), compared and printed as one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlNumber(Vec<u8>);

impl CrlNumber {
    fn from_content(content: &[u8]) -> CrlNumber {
        let start = content
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(content.len());
        CrlNumber(content[start..].to_vec())
    }
}

impl Ord for CrlNumber {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.0.len(), &self.0).cmp(&(other.0.len(), &other.0))
    }
}

impl PartialOrd for CrlNumber {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for CrlNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = BigNum::from_slice(&self.0)
            .and_then(|n| n.to_dec_str().map(|s| s.to_string()))
            .unwrap_or_else(|_| der::hex(&self.0));
        f.write_str(&text)
    }
}

/// One revoked certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub revoked_at: String,
    pub reason: String,
    pub reason_code: i64,
}

/// Entries by `<issuer name key>|<serial key>`.
pub type Entries = HashMap<String, Entry>;

/// An IssuingDistributionPoint (section 5.2.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idp {
    pub present: bool,
    pub keys: Vec<String>,
    pub only_user: bool,
    pub only_ca: bool,
    pub only_attribute: bool,
    pub reasons: u16,
    pub indirect: bool,
    /// The extension's value, which a delta must repeat byte for byte.
    pub der: Vec<u8>,
}

impl Default for Idp {
    fn default() -> Idp {
        Idp {
            present: false,
            keys: Vec::new(),
            only_user: false,
            only_ca: false,
            only_attribute: false,
            reasons: ALL_REASONS,
            indirect: false,
            der: Vec::new(),
        }
    }
}

/// A list that may be believed: what a cache holds.
#[derive(Clone, Debug)]
pub struct CrlFacts {
    pub crl_number: CrlNumber,
    pub base_crl_number: Option<CrlNumber>,
    pub idp: Idp,
    /// The delta addresses its freshestCRL names, and how many points it
    /// names, dialled or not.
    pub freshest: Vec<String>,
    pub freshest_named: usize,
    pub entries: Entries,
    pub issuer_key: String,
    pub this_update: String,
    pub next_update: String,
    pub next_update_ms: Option<i64>,
}

impl CrlFacts {
    #[must_use]
    pub fn is_delta(&self) -> bool {
        self.base_crl_number.is_some()
    }
}

struct RawEntry {
    serial: Vec<u8>,
    revoked_at: String,
    extensions: Vec<Extension>,
}

/// A CRL taken apart, nothing of it believed yet.
pub struct CrlDocument {
    tbs: Vec<u8>,
    pub issuer: Name,
    this_update: String,
    next_update_ms: Option<i64>,
    entries: Vec<RawEntry>,
    extensions: Vec<Extension>,
    signature_oid: String,
    signature_params: Vec<u8>,
    signature: Vec<u8>,
}

/// The Extensions of a SEQUENCE OF Extension element.
pub(super) fn extensions_of(seq: &Element<'_>) -> Option<Vec<Extension>> {
    der::children(seq.content)?
        .iter()
        .map(|e| {
            let parts = der::children(e.content)?;
            Some(Extension {
                oid: der::oid_string(parts.first()?.content)?,
                critical: parts
                    .get(1)
                    .is_some_and(|p| p.tag == der::BOOLEAN && p.content != [0]),
                value: parts
                    .last()
                    .filter(|p| p.tag == der::OCTET_STRING)?
                    .content
                    .to_vec(),
            })
        })
        .collect()
}

fn is_time(e: &Element<'_>) -> bool {
    e.tag == der::UTC_TIME || e.tag == der::GENERALIZED_TIME
}

fn read_entry(element: &Element<'_>) -> Option<RawEntry> {
    let parts = der::children(element.content)?;
    let serial = parts.first().filter(|p| p.tag == der::INTEGER)?;
    let revoked = parts.get(1).filter(|p| is_time(p))?;
    Some(RawEntry {
        serial: serial.content.to_vec(),
        revoked_at: iso_ms(read_time(revoked)?.timestamp_millis()),
        extensions: match parts.get(2) {
            Some(e) => extensions_of(e)?,
            None => Vec::new(),
        },
    })
}

impl CrlDocument {
    /// A CertificateList, as DER or as PEM text; an error is why it is not
    /// one.
    pub fn parse(document: &[u8]) -> Result<CrlDocument, String> {
        let decoded;
        let bytes = if document.starts_with(b"-----BEGIN") {
            let text: String =
                document.iter().map(|&b| char::from(b)).collect();
            decoded = crate::x509::keys::pem_to_der(&text)
                .map_err(|e| e.to_string())?;
            decoded.as_slice()
        } else {
            document
        };
        CrlDocument::read(bytes)
            .ok_or_else(|| "it does not parse as a CertificateList".to_string())
    }

    fn read(bytes: &[u8]) -> Option<CrlDocument> {
        let outer = der::read(bytes).filter(|e| e.tag == der::SEQUENCE)?;
        let top = der::children(outer.content)?;
        let [tbs, algorithm, signature] = top.as_slice() else {
            return None;
        };
        let mut fields = der::children(tbs.content)?.into_iter().peekable();
        if fields.peek()?.tag == der::INTEGER {
            fields.next();
        }
        let _inner_algorithm =
            fields.next().filter(|e| e.tag == der::SEQUENCE)?;
        let issuer = Name::from_der(fields.next()?.raw)?;
        let this_update = read_time(&fields.next()?)?;
        let mut next_update_ms = None;
        if let Some(e) = fields.next_if(is_time) {
            next_update_ms = Some(read_time(&e)?.timestamp_millis());
        }
        let mut entries = Vec::new();
        if let Some(list) = fields.next_if(|e| e.tag == der::SEQUENCE) {
            for one in der::children(list.content)? {
                entries.push(read_entry(&one)?);
            }
        }
        let mut extensions = Vec::new();
        if let Some(holder) = fields.next_if(|e| e.is_context(0)) {
            extensions = extensions_of(&der::read(holder.content)?)?;
        }
        if fields.next().is_some() {
            return None;
        }
        let parts = der::children(algorithm.content)?;
        Some(CrlDocument {
            tbs: tbs.raw.to_vec(),
            issuer,
            this_update: iso_ms(this_update.timestamp_millis()),
            next_update_ms,
            entries,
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
        })
    }

    #[must_use]
    pub fn signature_oid(&self) -> &str {
        &self.signature_oid
    }

    fn find(&self, wanted: &str) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.oid == wanted)
    }

    fn value(&self, wanted: &str) -> Option<&[u8]> {
        self.find(wanted).map(|e| e.value.as_slice())
    }

    /// The list's Authority Information Access: where its signer's
    /// certificate is published (section 5.2.7).
    #[must_use]
    pub fn authority_info_access(&self) -> Option<&[u8]> {
        self.value(oid::AUTHORITY_INFO_ACCESS)
    }

    /// Whether a key verifies the list; a key or an algorithm that cannot
    /// be used does not.
    #[must_use]
    pub fn verifies_under(&self, spki: &[u8]) -> bool {
        verify_signed(
            &Signed {
                tbs: &self.tbs,
                signature_oid: &self.signature_oid,
                signature_params: &self.signature_params,
                signature: &self.signature,
            },
            spki,
        )
        .unwrap_or(false)
    }

    /// Everything section 6.3.3 asks of the list itself, in Node's order:
    /// unknown critical extensions, the cRLNumber every list must carry,
    /// the extensions read, staleness, the entries. An error is why the
    /// list cannot be used.
    pub fn facts(
        &self,
        now_ms: i64,
        skew_ms: i64,
        dial: Dial<'_>,
    ) -> Result<CrlFacts, String> {
        let critical: Vec<&str> = self
            .extensions
            .iter()
            .filter(|e| e.critical && !UNDERSTOOD.contains(&e.oid.as_str()))
            .map(|e| e.oid.as_str())
            .collect();
        if !critical.is_empty() {
            return Err(format!(
                "it carries a critical extension this service does not implement ({}), which RFC 5280 section 6.3.3 says makes the list unusable",
                critical.join(", ")
            ));
        }
        match self.find(oid::CRL_NUMBER) {
            None => {
                return Err("it carries no cRLNumber, which RFC 5280 section \
                            5.2.3 requires in every CRL"
                    .to_string())
            }
            Some(e) if e.critical => {
                return Err("its cRLNumber is marked critical, which RFC \
                            5280 section 5.2.3 forbids"
                    .to_string())
            }
            Some(_) => {}
        }
        let unreadable = |what: &str| {
            format!("an extension it carries could not be read: {}", what)
        };
        let number = |wanted: &str| -> Result<Option<CrlNumber>, String> {
            self.value(wanted)
                .map(|value| {
                    der::read(value)
                        .filter(|e| !e.constructed)
                        .map(|e| CrlNumber::from_content(e.content))
                        .ok_or_else(|| unreadable("not an INTEGER"))
                })
                .transpose()
        };
        let crl_number = number(oid::CRL_NUMBER)?
            .ok_or_else(|| unreadable("no cRLNumber"))?;
        let base_crl_number = number(oid::DELTA_CRL_INDICATOR)?;
        let idp = self.issuing_distribution_point()?;
        let freshest = points_of_extension(self.value(oid::FRESHEST_CRL), dial);
        if let Some(at) = self.next_update_ms.filter(|at| at + skew_ms < now_ms)
        {
            return Err(format!(
                "it is STALE — its nextUpdate was {}, so the issuer has stopped vouching for it",
                iso_ms(at)
            ));
        }
        let issuer_key = self.issuer.key();
        let entries = self.entries_by_certificate(&issuer_key, idp.indirect)?;
        Ok(CrlFacts {
            crl_number,
            base_crl_number,
            idp,
            freshest_named: freshest.points.len(),
            freshest: freshest.fetchable,
            entries,
            issuer_key,
            this_update: self.this_update.clone(),
            next_update: self.next_update_ms.map(iso_ms).unwrap_or_default(),
            next_update_ms: self.next_update_ms,
        })
    }

    /// `readIssuingDistributionPoint()`, a relative name made whole.
    fn issuing_distribution_point(&self) -> Result<Idp, String> {
        let mut out = Idp::default();
        let Some(value) = self.value(oid::ISSUING_DISTRIBUTION_POINT) else {
            return Ok(out);
        };
        let unreadable = || {
            "an extension it carries could not be read: its issuing \
             distribution point is not DER"
                .to_string()
        };
        out.present = true;
        out.der = value.to_vec();
        let node = der::read(value).ok_or_else(unreadable)?;
        let truth =
            |e: &Element<'_>| e.content.first().is_some_and(|b| *b != 0);
        for field in der::children(node.content).ok_or_else(unreadable)? {
            if field.class != 2 {
                continue;
            }
            match field.number {
                0 => match point_name(&field).ok_or_else(unreadable)? {
                    PointName::Full(names) => {
                        out.keys = names.iter().map(GeneralName::key).collect();
                    }
                    PointName::Relative(rdn) => {
                        let whole =
                            whole_name(&self.issuer, &rdn).map_err(|why| {
                                format!(
                                    "its issuing distribution point {}",
                                    why.strip_prefix("its ").map_or_else(
                                        || why.clone(),
                                        |rest| format!("has a {}", rest)
                                    )
                                )
                            })?;
                        out.keys = vec![whole.key];
                    }
                    PointName::Neither => {}
                },
                1 => out.only_user = truth(&field),
                2 => out.only_ca = truth(&field),
                3 => out.reasons = reason_mask(field.content),
                4 => out.indirect = truth(&field),
                5 => out.only_attribute = truth(&field),
                _ => {}
            }
        }
        Ok(out)
    }

    /// `entriesOf()`: each entry under the issuer it is about — the list's
    /// own, or in an indirect list the last certificateIssuer named above
    /// it (section 5.3.3).
    fn entries_by_certificate(
        &self,
        issuer_key: &str,
        indirect: bool,
    ) -> Result<Entries, String> {
        let mut out = Entries::with_capacity(self.entries.len());
        let mut attributed = issuer_key.to_string();
        for entry in &self.entries {
            if let Some(unknown) = entry.extensions.iter().find(|e| {
                e.critical && !UNDERSTOOD_ENTRY.contains(&e.oid.as_str())
            }) {
                return Err(format!(
                    "an entry carries a critical extension this service does not implement ({}), which makes the list unusable",
                    unknown.oid
                ));
            }
            let named = entry
                .extensions
                .iter()
                .find(|e| e.oid == oid::CERTIFICATE_ISSUER);
            if let Some(named) = named {
                if !indirect {
                    return Err("an entry names a certificate issuer, but \
                                the list does not declare itself indirect \
                                in its issuing distribution point (RFC 5280 \
                                section 5.3.3)"
                        .to_string());
                }
                let name = der::read(&named.value)
                    .and_then(|e| GeneralName::all_in(&e))
                    .and_then(|names| directory_name(&names));
                let Some(name) = name else {
                    return Err("an entry names its certificate issuer in a \
                                form this service cannot compare — only a \
                                directory name is"
                        .to_string());
                };
                attributed = name.key();
            }
            let serial = serial_key(&entry.serial);
            let key = format!("{}|{}", attributed, serial);
            if out.contains_key(&key) {
                return Err(format!(
                    "it lists the same certificate (serial {}) twice, so what it says about that certificate is ambiguous",
                    serial
                ));
            }
            let (reason_code, reason) = reason_of(&entry.extensions);
            out.insert(
                key,
                Entry {
                    revoked_at: entry.revoked_at.clone(),
                    reason,
                    reason_code,
                },
            );
        }
        Ok(out)
    }
}

/// `reasonOfEntry()`: `unspecified` where the entry gives none. One that
/// cannot be read is still a revocation.
fn reason_of(extensions: &[Extension]) -> (i64, String) {
    let Some(found) = extensions.iter().find(|e| e.oid == oid::REASON_CODE)
    else {
        return (0, "unspecified".to_string());
    };
    match der::read(&found.value).and_then(|e| der::integer_value(e.content)) {
        Some(code) => (code, reason_name(code)),
        None => (-1, "undecodable".to_string()),
    }
}

/// `scopeProblem()`: why a verified list is not about this certificate
/// (section 6.3.3 (b)), or `None` when it is.
#[must_use]
pub fn scope_problem(
    list: &CrlFacts,
    target_is_ca: bool,
    point: &Point,
) -> Option<&'static str> {
    let idp = &list.idp;
    if list.is_delta() {
        return Some(
            "it is a DELTA CRL — it carries a deltaCRLIndicator — at a \
             distribution point, which names a complete list",
        );
    }
    if point.crl_issuer_named && !idp.indirect {
        return Some(
            "the certificate names a separate CRL issuer, and this list \
             does not declare itself indirect",
        );
    }
    if !idp.keys.is_empty() && !idp.keys.iter().any(|k| point.keys.contains(k))
    {
        return Some(
            "its issuing distribution point names a different list from the \
             one the certificate points at",
        );
    }
    if idp.only_user && target_is_ca {
        return Some(
            "it covers only end-entity certificates, and this is a CA \
             certificate",
        );
    }
    if idp.only_ca && !target_is_ca {
        return Some(
            "it covers only CA certificates, and this is an end-entity \
             certificate",
        );
    }
    idp.only_attribute
        .then_some("it covers only attribute certificates")
}

/// A list and the certificate that signed it, which a delta must share.
#[derive(Clone, Copy, Debug)]
pub struct SignedList<'a> {
    pub facts: &'a CrlFacts,
    pub signer_fingerprint: &'a str,
}

/// `deltaProblem()`: why a delta may not be merged into a base (section
/// 5.2.4), or `None` when it may.
#[must_use]
pub fn delta_problem(
    base: SignedList<'_>,
    delta: SignedList<'_>,
) -> Option<String> {
    let Some(built_on) = &delta.facts.base_crl_number else {
        return Some(
            "it carries no deltaCRLIndicator, so it is not a delta CRL"
                .to_string(),
        );
    };
    if delta.facts.issuer_key != base.facts.issuer_key
        || delta.signer_fingerprint != base.signer_fingerprint
    {
        return Some(
            "it was issued or signed by somebody other than the base CRL's \
             issuer"
                .to_string(),
        );
    }
    if delta.facts.idp.der != base.facts.idp.der {
        return Some(
            "its issuing distribution point differs from the base CRL's, so \
             it describes a different scope"
                .to_string(),
        );
    }
    if *built_on > base.facts.crl_number {
        return Some(format!(
            "its BaseCRLNumber is {}, newer than the base CRL's cRLNumber {}, so it was built on a list this service does not have",
            built_on, base.facts.crl_number
        ));
    }
    if delta.facts.crl_number <= base.facts.crl_number {
        return Some(
            "its cRLNumber is not greater than the base CRL's, so it is not \
             newer than the list it would update"
                .to_string(),
        );
    }
    None
}

/// What a base and its delta say together about ONE certificate
/// (`mergedEntries()` looked up): the delta's entry replaces the base's, and
/// `removeFromCRL` takes it away. Looked up rather than merged, because a
/// merged copy of a list of a million entries would be built per question.
#[must_use]
pub fn merged_entry<'a>(
    base: &'a Entries,
    delta: &'a Entries,
    key: &str,
) -> Option<&'a Entry> {
    match delta.get(key) {
        Some(e) if e.reason_code == REASON_REMOVE_FROM_CRL => None,
        Some(e) => Some(e),
        None => base.get(key),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_numbers_compare_as_integers() {
        let n = |b: &[u8]| CrlNumber::from_content(b);
        assert!(n(&[1, 0]) > n(&[0xff]));
        assert_eq!(n(&[0, 0, 5]), n(&[5]));
        assert_eq!(n(&[1, 0]).to_string(), "256");
        assert_eq!(n(&[0]).to_string(), "0");
    }

    #[test]
    fn a_delta_entry_wins() {
        let entry = |code| Entry {
            revoked_at: String::new(),
            reason: reason_name(code),
            reason_code: code,
        };
        let base = Entries::from([
            ("a".to_string(), entry(6)),
            ("b".to_string(), entry(1)),
        ]);
        let delta = Entries::from([
            ("a".to_string(), entry(8)),
            ("c".to_string(), entry(4)),
        ]);
        assert!(merged_entry(&base, &delta, "a").is_none());
        assert!(merged_entry(&base, &delta, "b").is_some());
        assert!(merged_entry(&base, &delta, "c").is_some());
    }

    #[test]
    fn what_is_not_a_list_says_so() {
        assert!(CrlDocument::parse(b"<html>").is_err());
        assert!(CrlDocument::parse(&[]).is_err());
    }
}
