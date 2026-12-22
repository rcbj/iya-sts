// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The roots this service ships (`pki.js`'s vendor tables): each pinned by
//! its SHA-256, and one that does not match its pin is not used.

use std::sync::LazyLock;

use serde::Deserialize;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_pki::path::entry::Entry;

use crate::material::{entry_of_pem, fingerprint_of};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    subject: String,
    not_after: String,
    sha256: String,
    pem: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Table {
    yubico_piv_attestation: Vec<Row>,
    yubico_piv_intermediate: Vec<Row>,
    android_key_attestation: Vec<Row>,
    apple_app_attest: Vec<Row>,
    azure_roots: Vec<String>,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/shipped_anchors.json"))
        .unwrap_or_else(|e| {
            tracing::error!("the shipped anchors could not be read: {}", e);
            Table::default()
        })
});

/// A shipped set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    YubicoPivAttestation,
    YubicoPivIntermediate,
    AndroidKeyAttestation,
    AppleAppAttest,
}

/// One shipped certificate as the console draws it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Described {
    pub subject: String,
    pub not_after: String,
    pub sha256: String,
    /// Whether it matched its pin.
    pub used: bool,
}

impl Kind {
    fn rows(self) -> &'static [Row] {
        match self {
            Kind::YubicoPivAttestation => &TABLE.yubico_piv_attestation,
            Kind::YubicoPivIntermediate => &TABLE.yubico_piv_intermediate,
            Kind::AndroidKeyAttestation => &TABLE.android_key_attestation,
            Kind::AppleAppAttest => &TABLE.apple_app_attest,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::YubicoPivAttestation => "yubicoPivAttestation",
            Kind::YubicoPivIntermediate => "yubicoPivIntermediate",
            Kind::AndroidKeyAttestation => "androidKeyAttestation",
            Kind::AppleAppAttest => "appleAppAttest",
        }
    }

    fn code(self) -> ErrorCode {
        match self {
            Kind::YubicoPivAttestation | Kind::YubicoPivIntermediate => {
                codes::STS_PIV_0001
            }
            _ => codes::STS_DEVICE_0027,
        }
    }
}

/// The certificates of a table that match their pins.
fn matching(kind: Kind, rows: &[Row]) -> Vec<Vec<u8>> {
    rows.iter()
        .filter_map(|row| {
            let der = entry_of_pem(&row.pem).map(|e| e.der);
            match der {
                Some(d)
                    if fingerprint_of(&d).eq_ignore_ascii_case(&row.sha256) =>
                {
                    Some(d)
                }
                _ => {
                    tracing::error!(
                        "{}pki: the shipped {} certificate \"{}\" does not match its pinned SHA-256 and is not used.",
                        tag(kind.code()),
                        kind.name(),
                        row.subject
                    );
                    None
                }
            }
        })
        .collect()
}

static USABLE: LazyLock<Vec<(Kind, Vec<Vec<u8>>)>> = LazyLock::new(|| {
    [
        Kind::YubicoPivAttestation,
        Kind::YubicoPivIntermediate,
        Kind::AndroidKeyAttestation,
        Kind::AppleAppAttest,
    ]
    .into_iter()
    .map(|kind| (kind, matching(kind, kind.rows())))
    .collect()
});

/// A shipped set's certificates, as DER.
// Hot path: checked against their pins once, and read from memory after.
pub fn certificates(kind: Kind) -> Vec<Vec<u8>> {
    USABLE
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, held)| held.clone())
        .unwrap_or_default()
}

/// `describePivAnchors()` and `describeDeviceAnchors()`.
#[tracing::instrument(level = "debug")]
pub fn describe(kind: Kind) -> Vec<Described> {
    let used = certificates(kind);
    kind.rows()
        .iter()
        .map(|row| Described {
            subject: row.subject.clone(),
            not_after: row.not_after.clone(),
            sha256: row.sha256.clone(),
            used: entry_of_pem(&row.pem).is_some_and(|e| used.contains(&e.der)),
        })
        .collect()
}

/// `azureImdsRoots()`: the roots SPIRE embeds for its Azure attestor.
#[tracing::instrument(level = "debug")]
pub fn azure_roots() -> Vec<Vec<u8>> {
    sts_pki::foreign::certificate_bundle(&TABLE.azure_roots.join("\n"))
        .0
        .into_iter()
        .map(|e| e.der)
        .collect()
}

/// `fidoMdsRoots('')`: GlobalSign Root CA - R3, out of the runtime's own
/// store.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fido_mds_roots(bundled: &[String]) -> Vec<Vec<u8>> {
    static SUBJECT: LazyLock<Option<regex::Regex>> = LazyLock::new(|| {
        regex::Regex::new(r"CN=GlobalSign\b")
            .map_err(|e| tracing::error!("shipped: {}", e))
            .ok()
    });
    sts_pki::foreign::certificate_bundle(&bundled.join("\n"))
        .0
        .into_iter()
        .filter(|one: &Entry| {
            let subject = one.subject_text();
            SUBJECT.as_ref().is_some_and(|r| r.is_match(&subject))
                && subject.contains("OU=GlobalSign Root CA - R3")
        })
        .map(|e| e.der)
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn every_shipped_anchor_matches_its_pin() {
        for kind in [
            Kind::YubicoPivAttestation,
            Kind::YubicoPivIntermediate,
            Kind::AndroidKeyAttestation,
            Kind::AppleAppAttest,
        ] {
            assert!(!kind.rows().is_empty());
            assert!(describe(kind).iter().all(|row| row.used));
        }
        assert!(!azure_roots().is_empty());
    }

    #[test]
    fn one_that_does_not_is_left_out() {
        let mut row = Kind::AppleAppAttest.rows()[0].clone();
        row.sha256 = "00".repeat(32);
        assert!(matching(Kind::AppleAppAttest, &[row]).is_empty());
    }
}
