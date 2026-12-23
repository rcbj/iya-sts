// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SOMEBODY ELSE'S REVOCATION INFORMATION, READ: the documents
//! `common/revocation_status.js` reads and the rules it reads them by, with
//! nothing fetched, cached or decided here.
//!
//! * [`held`] — a certificate as the walk holds it: its names as node prints
//!   them, who issued it, what its extensions allow it to sign.
//! * [`names`] — a directory name as a key, as a sentence and as the RFC 4514
//!   string an LDAP address needs.
//! * [`points`] — the distribution points, OCSP responders and caIssuers
//!   addresses a certificate (or a list) names. Whether an address may be
//!   dialled is the caller's answer, handed in.
//! * [`crl`] — RFC 5280 section 5: a list parsed, its signature, its
//!   extensions, its entries by issuer and serial, its scope, its delta.
//! * [`ocsp`] — RFC 6960: the request, and a response taken apart.
//!
//! The policy, the fetches, the caches and the verdict are `sts-trust`'s;
//! certificates are parsed and verified here and in `sts-crypto` only.
//!
//! Every function here is a hot path, asked of every certificate of every
//! chain, and carries no span; the walk above them has its own.

pub mod crl;
pub mod held;
pub mod names;
pub mod ocsp;
pub mod points;

pub use held::Held;

/// Object identifiers these documents use (`revocation_status.js`'s `OID`).
pub mod oid {
    pub const CRL_DISTRIBUTION_POINTS: &str = "2.5.29.31";
    pub const FRESHEST_CRL: &str = "2.5.29.46";
    pub const AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";
    pub const AD_OCSP: &str = "1.3.6.1.5.5.7.48.1";
    pub const AD_CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
    pub const CRL_NUMBER: &str = "2.5.29.20";
    pub const REASON_CODE: &str = "2.5.29.21";
    pub const DELTA_CRL_INDICATOR: &str = "2.5.29.27";
    pub const ISSUING_DISTRIBUTION_POINT: &str = "2.5.29.28";
    pub const CERTIFICATE_ISSUER: &str = "2.5.29.29";
    pub const KEY_USAGE: &str = "2.5.29.15";
    pub const EXT_KEY_USAGE: &str = "2.5.29.37";
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
    pub const KP_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
    pub const OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
    pub const OCSP_NONCE: &str = "1.3.6.1.5.5.7.48.1.2";
    pub const OCSP_NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";
    /// RFC 9608.
    pub const NO_REV_AVAIL: &str = "2.5.29.56";
    pub const SHA1: &str = "1.3.14.3.2.26";
}

/// Every reason flag of RFC 5280's ReasonFlags but `unused` (bits 1 to 8).
pub const ALL_REASONS: u16 = 0x1FE;
/// CRLReason `certificateHold`.
pub const REASON_CERTIFICATE_HOLD: i64 = 6;
/// CRLReason `removeFromCRL`, a delta list's only.
pub const REASON_REMOVE_FROM_CRL: i64 = 8;
/// The KeyUsage bit that lets a key sign lists.
pub const KEY_USAGE_CRL_SIGN: usize = 6;

/// `reasonNameOf()`: a reason by its RFC 5280 name, `code N` for one the
/// register does not use.
#[must_use]
pub fn reason_name(code: i64) -> String {
    crate::authority::revocation::REASONS
        .iter()
        .find(|r| r.code == code)
        .map_or_else(|| format!("code {}", code), |r| r.id.to_string())
}

/// `serialKeyOf()`: a serial as SIGNED minimal hex, so that one written with
/// a redundant leading octet compares equal and a negative one does not
/// compare equal to the positive number sharing its low octets.
#[must_use]
pub fn serial_key(content: &[u8]) -> String {
    let mut b = content;
    while b.len() > 1
        && ((b[0] == 0 && b[1] < 0x80) || (b[0] == 0xff && b[1] >= 0x80))
    {
        b = &b[1..];
    }
    if b.is_empty() {
        "00".to_string()
    } else {
        crate::der::hex(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_serial_is_compared_as_a_signed_integer() {
        assert_eq!(serial_key(&[0, 0, 0x7f]), "7f");
        assert_eq!(serial_key(&[0, 0x80]), "0080");
        assert_eq!(serial_key(&[0x80]), "80");
        assert_ne!(serial_key(&[0, 0x80]), serial_key(&[0x80]));
        assert_eq!(serial_key(&[0xff, 0x80]), "80");
        assert_eq!(serial_key(&[]), "00");
    }

    #[test]
    fn reasons_by_name() {
        assert_eq!(reason_name(1), "keyCompromise");
        assert_eq!(reason_name(8), "code 8");
    }
}
