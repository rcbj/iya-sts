// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE AN ISSUER SAYS ITS REVOCATION INFORMATION IS: `readPoint()`,
//! `pointsOfExtension()`, `ocspRespondersOf()`, `caIssuersOf()`.
//!
//! Whether an address may be dialled depends on settings and on the
//! outbound rules, so it is a function the caller hands in ([`Dial`]) and
//! an address it refuses is kept, with the reason, rather than dropped: a
//! certificate whose issuer published a list only where this service will
//! not look is a different finding from one that names none (#174).
//!
//! Every function here is a hot path, asked of every certificate of every
//! chain, and carries no span; the walk above them has its own.

use super::held::Held;
use super::names::{directory_name, GeneralName, Name};
use super::{oid, ALL_REASONS};
use crate::der::{self, Element};

/// `dialability()`: nothing when the address may be dialled, else why not.
pub type Dial<'a> = &'a (dyn Fn(&str) -> Result<(), String> + Send + Sync);

/// One DistributionPoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Point {
    pub urls: Vec<String>,
    /// Addresses not dialled, each with its reason.
    pub other: Vec<String>,
    /// Every spelling of the point's name, to match a list's own.
    pub keys: Vec<String>,
    pub reasons: u16,
    /// `nameRelativeToCRLIssuer`'s element, where the name is relative.
    pub relative_rdn: Option<Vec<u8>>,
    pub crl_issuer: Option<Name>,
    pub crl_issuer_named: bool,
}

impl Point {
    /// A point that says nothing: every reason, the certificate's issuer.
    #[must_use]
    pub fn unnamed() -> Point {
        Point {
            urls: Vec::new(),
            other: Vec::new(),
            keys: Vec::new(),
            reasons: ALL_REASONS,
            relative_rdn: None,
            crl_issuer: None,
            crl_issuer_named: false,
        }
    }
}

/// Every point an extension names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Points {
    pub points: Vec<Point>,
    pub fetchable: Vec<String>,
    pub other: Vec<String>,
    /// How many name a CRL issuer of their own.
    pub indirect: usize,
}

/// A DistributionPointName: the names of a full one, or the relative RDN.
pub(super) enum PointName {
    Full(Vec<GeneralName>),
    Relative(Vec<u8>),
    Neither,
}

/// `pointNameOf()`: `None` when a name inside it cannot be read.
pub(super) fn point_name(wrapper: &Element<'_>) -> Option<PointName> {
    let inner = der::children(wrapper.content)?;
    Some(match inner.first() {
        Some(e) if e.is_context(0) => PointName::Full(GeneralName::all_in(e)?),
        Some(e) if e.is_context(1) => PointName::Relative(e.raw.to_vec()),
        _ => PointName::Neither,
    })
}

/// `reasonMaskOf()`: ReasonFlags' content, as a mask by reason number.
pub(super) fn reason_mask(content: &[u8]) -> u16 {
    let bits = content.get(1..).unwrap_or_default();
    (1..=8u16)
        .filter(|r| {
            bits.get(usize::from(r >> 3))
                .is_some_and(|b| (b >> (7 - (r & 7))) & 1 == 1)
        })
        .fold(0, |mask, r| mask | (1 << r))
}

/// `readPoint()`. A field that cannot be read is left out, as in Node.
fn read_point(element: &Element<'_>, dial: Dial<'_>) -> Point {
    let mut point = Point::unnamed();
    for field in der::children(element.content).unwrap_or_default() {
        if field.is_context(0) {
            match point_name(&field) {
                Some(PointName::Relative(rdn)) => {
                    point.relative_rdn = Some(rdn);
                }
                Some(PointName::Full(names)) => {
                    for one in names {
                        point.keys.push(one.key());
                        let GeneralName::Uri(uri) = one else {
                            continue;
                        };
                        if uri.is_empty() {
                            continue;
                        }
                        match dial(&uri) {
                            Ok(()) => point.urls.push(uri),
                            Err(why) => {
                                point.other.push(format!("{} ({})", uri, why))
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if field.is_context(1) {
            point.reasons = reason_mask(field.content);
        } else if field.is_context(2) {
            point.crl_issuer_named = true;
            point.crl_issuer = GeneralName::all_in(&field)
                .and_then(|names| directory_name(&names));
        }
    }
    point
}

/// `pointsOfExtension()`: a CRLDistributionPoints or FreshestCRL value.
#[must_use]
pub fn points_of_extension(value: Option<&[u8]>, dial: Dial<'_>) -> Points {
    let mut out = Points::default();
    let points = value
        .and_then(der::read)
        .and_then(|seq| der::children(seq.content))
        .unwrap_or_default();
    for element in &points {
        let point = read_point(element, dial);
        out.indirect += usize::from(point.crl_issuer_named);
        out.fetchable.extend(point.urls.iter().cloned());
        out.other.extend(point.other.iter().cloned());
        out.points.push(point);
    }
    out
}

/// `distributionPointsOf(cert)`.
#[must_use]
pub fn distribution_points(cert: &Held, dial: Dial<'_>) -> Points {
    points_of_extension(cert.extension(oid::CRL_DISTRIBUTION_POINTS), dial)
}

/// `distributionPointsOf(cert, FRESHEST_CRL)`.
#[must_use]
pub fn freshest_points(cert: &Held, dial: Dial<'_>) -> Points {
    points_of_extension(cert.extension(oid::FRESHEST_CRL), dial)
}

/// The addresses an Authority Information Access value names under one
/// access method.
fn access_locations(value: Option<&[u8]>, method: &str) -> Vec<String> {
    value
        .and_then(der::read)
        .and_then(|seq| der::children(seq.content))
        .unwrap_or_default()
        .iter()
        .filter_map(|description| {
            let parts = der::children(description.content)?;
            if der::oid_string(parts.first()?.content)? != method {
                return None;
            }
            match GeneralName::from_element(parts.get(1)?)? {
                GeneralName::Uri(uri) => Some(uri),
                _ => None,
            }
        })
        .collect()
}

/// The OCSP responders a certificate names: those asked, and those in a
/// scheme RFC 6960 appendix A does not define.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Responders {
    pub fetchable: Vec<String>,
    pub other: Vec<String>,
}

/// `ocspRespondersOf()`.
#[must_use]
pub fn ocsp_responders(cert: &Held) -> Responders {
    let mut out = Responders::default();
    for uri in access_locations(
        cert.extension(oid::AUTHORITY_INFO_ACCESS),
        oid::AD_OCSP,
    ) {
        if is_http(&uri) {
            out.fetchable.push(uri);
        } else if !uri.is_empty() {
            out.other.push(uri);
        }
    }
    out
}

/// `caIssuersOf()`: the caIssuers addresses that may be dialled, out of an
/// Authority Information Access value (a certificate's or a list's).
#[must_use]
pub fn ca_issuers(value: Option<&[u8]>, dial: Dial<'_>) -> Vec<String> {
    access_locations(value, oid::AD_CA_ISSUERS)
        .into_iter()
        .filter(|uri| dial(uri).is_ok())
        .collect()
}

/// `/^https?:\/\//i`.
#[must_use]
pub fn is_http(uri: &str) -> bool {
    has_scheme(uri, &["http://", "https://"])
}

/// `/^ldaps?:\/\//i`.
#[must_use]
pub fn is_ldap(uri: &str) -> bool {
    has_scheme(uri, &["ldap://", "ldaps://"])
}

fn has_scheme(uri: &str, schemes: &[&str]) -> bool {
    schemes.iter().any(|s| {
        uri.as_bytes()
            .get(..s.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(s.as_bytes()))
    })
}

/// An RFC 9608 noRevAvail: the extensions section 3 forbids beside it.
/// `None` for a certificate that does not carry it (`noRevAvailOf()`).
#[must_use]
pub fn no_rev_avail_conflicts(cert: &Held) -> Option<Vec<&'static str>> {
    cert.extension(oid::NO_REV_AVAIL)?;
    let mut conflicts = Vec::new();
    if cert.is_ca() {
        conflicts.push("basicConstraints cA TRUE");
    }
    if cert.extension(oid::CRL_DISTRIBUTION_POINTS).is_some() {
        conflicts.push("cRLDistributionPoints");
    }
    if cert.extension(oid::FRESHEST_CRL).is_some() {
        conflicts.push("freshestCRL");
    }
    let responders = ocsp_responders(cert);
    if !responders.fetchable.is_empty() || !responders.other.is_empty() {
        conflicts.push(
            "an id-ad-ocsp responder in its Authority Information Access",
        );
    }
    Some(conflicts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_flags_by_number() {
        // keyCompromise (1) and cACompromise (2): bits 1 and 2.
        assert_eq!(reason_mask(&[5, 0b0110_0000]), 0b110);
        // aACompromise is bit 8, in the second octet.
        assert_eq!(reason_mask(&[7, 0, 0x80]), 1 << 8);
        assert_eq!(reason_mask(&[]), 0);
    }

    #[test]
    fn schemes_are_compared_without_case() {
        assert!(is_http("HTTPS://a"));
        assert!(is_ldap("LDAP://a"));
        assert!(!is_http("ftp://a"));
    }
}
