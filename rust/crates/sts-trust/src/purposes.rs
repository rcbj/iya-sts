// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a certificate is validated FOR (`certificate_trust.ts`'s
//! `PURPOSES`): which anchors it may end at, what is asked of the leaf,
//! which checks a specification exempts. Exported from Node by
//! `tests/tools/export-rust-tables.js`.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;
use sts_core::errors::{codes, known, ErrorCode};
use sts_pki::fields::{EkuRule, FieldOptions};

/// What a leaf's fields are held to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LeafRule {
    pub key_usage: Vec<String>,
    pub eku: Option<Eku>,
    pub may_be_ca: bool,
    pub rfc_rsa_floor: bool,
}

/// The extended key usages, any one of which will do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Eku {
    pub oids: Vec<String>,
    pub required: bool,
}

/// What a variant changes in the leaf's rule. `eku: null` in the table is
/// "ask none", which is not the same as an `eku` the variant leaves alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct LeafChange {
    key_usage: Option<Vec<String>>,
    #[serde(deserialize_with = "present")]
    eku: Option<Option<Eku>>,
    may_be_ca: Option<bool>,
    rfc_rsa_floor: Option<bool>,
}

fn present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<Eku>>, D::Error> {
    Option::<Eku>::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Variant {
    leaf: LeafChange,
    self_signed: Option<String>,
    validity: Option<String>,
    revocation: Option<String>,
    soft_revocation: bool,
}

/// A check a specification exempts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Exemption {
    pub check: String,
    pub spec: String,
}

/// One purpose.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Purpose {
    pub id: String,
    /// The setting that takes it out of paranoid PKI mode.
    pub setting: String,
    pub title: String,
    pub covers: String,
    pub adds: String,
    pub sites: Vec<String>,
    /// Where its anchors come from, in the order they are tried.
    pub anchors: Vec<String>,
    pub leaf: LeafRule,
    /// `refuse` or `allow-by-spec`.
    pub self_signed: String,
    /// `now` or `not-before-by-spec`.
    pub validity: String,
    /// `required` or `exempt-by-spec`.
    pub revocation: String,
    pub exemptions: Vec<Exemption>,
    #[serde(default)]
    variants: BTreeMap<String, Variant>,
    /// The check made while paranoid PKI mode is not in force.
    pub baseline: String,
    #[serde(rename = "code")]
    code_text: String,
    pub phase: i64,
}

/// A purpose's rule with a variant applied (`ruleOf()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub leaf: LeafRule,
    pub self_signed: String,
    pub validity: String,
    pub revocation: String,
    pub soft_revocation: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Table {
    check_order: Vec<String>,
    purposes: Vec<Purpose>,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/trust_purposes.json"))
        .unwrap_or_else(|e| {
            tracing::error!("the trust purposes could not be read: {}", e);
            Table {
                check_order: Vec::new(),
                purposes: Vec::new(),
            }
        })
});

/// Every purpose, in Node's order.
// Hot path: a static table.
pub fn rows() -> &'static [Purpose] {
    &TABLE.purposes
}

/// The checks of a verdict, in the order a refusal is reported.
// Hot path: a static table.
pub fn check_order() -> &'static [String] {
    &TABLE.check_order
}

/// `purpose(id)`; Node throws for an id the table does not have.
// Hot path: a static table.
pub fn get(id: &str) -> Option<&'static Purpose> {
    TABLE.purposes.iter().find(|row| row.id == id)
}

impl Purpose {
    /// The code its own refusals carry.
    // Hot path: a static table.
    pub fn code(&self) -> ErrorCode {
        known(&self.code_text).unwrap_or(codes::STS_PKI_0238)
    }

    /// `ruleOf()`.
    // Hot path: a static table.
    pub fn rule(&self, variant: &str) -> Rule {
        let v = self.variants.get(variant).cloned().unwrap_or_default();
        let leaf = LeafRule {
            key_usage: v
                .leaf
                .key_usage
                .unwrap_or_else(|| self.leaf.key_usage.clone()),
            eku: v.leaf.eku.unwrap_or_else(|| self.leaf.eku.clone()),
            may_be_ca: v.leaf.may_be_ca.unwrap_or(self.leaf.may_be_ca),
            rfc_rsa_floor: v
                .leaf
                .rfc_rsa_floor
                .unwrap_or(self.leaf.rfc_rsa_floor),
        };
        Rule {
            leaf,
            self_signed: v
                .self_signed
                .unwrap_or_else(|| self.self_signed.clone()),
            validity: v.validity.unwrap_or_else(|| self.validity.clone()),
            revocation: v.revocation.unwrap_or_else(|| self.revocation.clone()),
            soft_revocation: v.soft_revocation,
        }
    }
}

impl LeafRule {
    /// The rule as the field checks read it.
    // Hot path: a conversion.
    pub fn options(&self) -> FieldOptions {
        FieldOptions {
            role: Some("leaf".to_string()),
            key_usage: self.key_usage.clone(),
            eku: self.eku.as_ref().map(|e| EkuRule {
                oids: e.oids.clone(),
                required: e.required,
            }),
            may_be_ca: self.may_be_ca,
            rfc_rsa_floor: self.rfc_rsa_floor,
            ..FieldOptions::default()
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn every_purpose_reads_and_its_code_is_known() {
        assert_eq!(rows().len(), 26);
        for p in rows() {
            assert!(known(&p.code_text).is_some(), "{}", p.id);
        }
        assert_eq!(check_order().len(), 12);
    }

    #[test]
    fn a_variant_that_asks_no_eku_is_not_one_that_leaves_it_alone() {
        let p = get("enrollment-credential").unwrap();
        assert!(p.rule("").leaf.eku.is_some());
        assert!(p.rule("scep").leaf.eku.is_none());
        let s = get("spiffe-svid").unwrap();
        assert!(s.rule("federated").leaf.eku.is_some());
        assert_eq!(s.rule("federated").revocation, "exempt-by-spec");
    }
}
