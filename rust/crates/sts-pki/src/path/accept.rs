// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE X.509 ACCEPT CHOKEPOINT (#1368): `SignaturePolicy.acceptX509Cause()`
//! over the X.509 rows of `common/crypto_impl/algorithm_registry.js`.
//!
//! A realm's `pki.acceptedSignatureAlgorithms` names registry ROWS, never
//! OIDs; empty, the default, accepts everything the path rules otherwise do.
//! A certificate's signature OID may mean more than one row — RSASSA-PSS's
//! OID names no hash — so every row it may mean counts, unless the
//! parameters named the hash. The rows are the registry's own, held to Node's
//! `algorithmRegistry.on('x509')` by `tests/x509_vectors.rs`; reading the
//! setting for the ambient realm is the caller's (the door's phase).

use sts_core::errors::{codes, ErrorCode};
use sts_crypto::algorithms::Surface;

/// One X.509 row of the registry: its id (what the setting names), its OID,
/// the node digest name where the OID fixes one, and `x509.js`'s id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: &'static str,
    pub oid: &'static str,
    pub hash: Option<&'static str>,
    pub x509: &'static str,
}

/// The registry's X.509 rows in its own order: a view of
/// `sts_crypto::algorithms`' one table, so an algorithm added there is here.
pub static X509_ROWS: std::sync::LazyLock<Vec<Row>> =
    std::sync::LazyLock::new(|| {
        sts_crypto::algorithms::Registry::get()
            .on(Surface::X509)
            .into_iter()
            .filter_map(|row| {
                Some(Row {
                    id: row.id.as_str(),
                    oid: row.oid.as_deref().unwrap_or(""),
                    hash: row.hash.as_deref(),
                    x509: row.spelling(Surface::X509)?.as_str()?,
                })
            })
            .collect()
    });

/// The code a refusal by the accept list is recorded under (`LISTS.x509`).
pub const ACCEPT_CODE: ErrorCode = codes::STS_KEYS_0185;

/// `algorithmRegistry.byOid()`: the rows an OID may mean.
pub fn rows_by_oid(oid: &str) -> Vec<&'static Row> {
    X509_ROWS.iter().filter(|r| r.oid == oid).collect()
}

/// `SignaturePolicy.acceptX509Cause()`: why a list does not accept a
/// certificate's signature, from what the certificate says (`hash` from the
/// RSASSA-PSS parameters, where they gave one), or `None` where it may.
pub fn accept_x509_cause(
    oid: &str,
    hash: &str,
    accepted: &[String],
) -> Option<String> {
    if accepted.is_empty() {
        return None;
    }
    let meant = rows_by_oid(oid)
        .into_iter()
        .filter(|row| hash.is_empty() || row.hash.is_none_or(|h| h == hash));
    if meant
        .into_iter()
        .any(|row| accepted.iter().any(|a| a == row.id))
    {
        return None;
    }
    Some(format!(
        "its signature algorithm {} is not one pki.acceptedSignatureAlgorithms lists",
        oid
    ))
}

/// `SignaturePolicy.parsed()`: a list setting's members, trimmed, the empty
/// ones dropped.
pub fn parse_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|one| !one.is_empty())
        .map(str::to_string)
        .collect()
}
