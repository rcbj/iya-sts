// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE ISSUING CA, OR WHAT IT SIGNED, MADE AGAIN (`pki.js`'s
//! `reissueUseCase()`, `recertifyUseCase()` and `clearChain()`).
//!
//! A REISSUE gives one use case's Issuing CA a new key and certifies again
//! what it had signed; every other use case is untouched, which is why
//! each has an authority of its own. A RENEWAL keeps the authority and
//! every key, and gives each certificate a fresh serial and validity.
//!
//! **A REVOKED OR EXPIRED CERTIFICATE IS NEVER MADE AGAIN**: a new serial
//! over the same key would undo the revocation. What a reissue may make
//! again is chosen BEFORE it supersedes what the old authority signed,
//! because that act puts every one of them on a list.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

use super::catalog::{
    self, scope_id, scope_kind_of, use_case, use_cases_for, ScopeKind, UseCase,
    DEFAULT_ORGANISATION,
};
use super::hierarchy::{
    ms_of, now_ms, str_of, unknown_use_case, Authority, CaSpec, CertifySpec,
    Refusal,
};
use super::merge::normal_serial;
use crate::der;
use crate::x509::{keys, names, Certificate};

/// What a renewal did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Recertified {
    pub done: usize,
    /// `slot: why`.
    pub failed: Vec<String>,
    /// `slot (why)`: each revoked or expired.
    pub skipped: Vec<String>,
}

/// A slot's certificate and the key it is filed under.
type Slot = (String, Json);

/// `notReMintable()`: why a certificate may not be made again, or "".
fn not_remintable(row: &Json, one: &Json) -> String {
    let listed = row["revoked"][str_of(one, "useCase")].as_array();
    let serial = normal_serial(str_of(one, "serialHex"));
    let entry = listed.into_iter().flatten().find(|entry| {
        !serial.is_empty()
            && normal_serial(str_of(entry, "serialHex")) == serial
    });
    if let Some(entry) = entry {
        let reason = match str_of(entry, "reason") {
            "" => "unspecified",
            reason => reason,
        };
        return format!("revoked ({reason})");
    }
    let live = ms_of(str_of(one, "notAfter")).is_some_and(|t| t > now_ms());
    if live { "" } else { "expired" }.to_string()
}

/// The name of a certificate as `certify()` takes it: its common name, and
/// the attributes between that and the organisation the branch adds.
fn named(cert: &Certificate) -> (Option<String>, Vec<Json>) {
    let Some(subject) = der::read(&cert.subject_der) else {
        return (None, Vec::new());
    };
    let (mut common, mut others) = (None, Vec::new());
    for (oid, value) in names::name_attributes(&subject) {
        let known = names::DN_ATTRS.iter().find(|one| one.oid == oid);
        match known.map(|one| one.name) {
            Some("CN") if common.is_none() => common = Some(value),
            Some("O" | "C") | None => {}
            Some(name) => {
                others.push(json!({ "name": name, "value": value }));
            }
        }
    }
    (common, others)
}

impl Authority {
    /// `reMintable()`: a use case's certificates that may be made again,
    /// newest first, and those that may not.
    fn remintable(
        &self,
        scope: &str,
        uc: &UseCase,
    ) -> (Vec<Slot>, Vec<String>) {
        let row = self.raw_row_for(scope).unwrap_or(Json::Null);
        let prefix = format!("{}:", uc.id);
        let certs = row["certs"].as_object().into_iter().flatten();
        let mut own: Vec<Slot> = certs
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, one)| (key.clone(), one.clone()))
            .collect();
        own.sort_by(|(_, a), (_, b)| {
            let made = |one: &Json| one["createdAt"].as_f64().unwrap_or(0.0);
            made(b).total_cmp(&made(a))
        });
        let mut skipped = Vec::new();
        own.retain(|(_, one)| {
            let why = not_remintable(&row, one);
            if !why.is_empty() {
                skipped.push(format!("{} ({why})", str_of(one, "slot")));
            }
            why.is_empty()
        });
        (own, skipped)
    }

    /// `recertifyUseCase()`: fresh certificates over the same keys, from
    /// the same Issuing CA.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn recertify_use_case(
        &self,
        scope: &str,
        use_case_id: &str,
    ) -> Result<Recertified, Refusal> {
        let id = scope_id(scope);
        let Some(uc) = use_case(use_case_id) else {
            return Err(unknown_use_case(use_case_id));
        };
        let (own, skipped) = self.remintable(&id, uc);
        Ok(self.make_again(&id, uc, own, skipped, true))
    }

    /// Certifies each slot's key again. `ask_again` looks once more at the
    /// lists before each, since one may have been revoked meanwhile; after
    /// a reissue every one of them is on a list, by that act.
    fn make_again(
        &self,
        id: &str,
        uc: &UseCase,
        own: Vec<Slot>,
        mut skipped: Vec<String>,
        ask_again: bool,
    ) -> Recertified {
        let mut out = Recertified::default();
        for (key, was) in own {
            let slot = str_of(&was, "slot").to_string();
            // A pinned signer's record carries what else it is made of, and
            // `certify()` here would write a record without it.
            if was["pinned"] == true || was["pinnedSigner"].is_object() {
                skipped.push(format!("{slot} (a pinned signer)"));
                continue;
            }
            let row = self.raw_row_for(id).unwrap_or(Json::Null);
            let late = if ask_again {
                not_remintable(&row, &was)
            } else {
                String::new()
            };
            if !late.is_empty() {
                skipped.push(format!("{slot} ({late})"));
                continue;
            }
            match self.certify_again(id, uc, &key, &was) {
                Ok(made) => {
                    out.done += 1;
                    let old = normal_serial(str_of(&was, "serialHex"));
                    if old != normal_serial(str_of(&made, "serialHex")) {
                        self.supersede(id, uc.id, &was, "renewed");
                    }
                }
                Err(why) => out.failed.push(format!("{slot}: {why}")),
            }
        }
        if !skipped.is_empty() {
            tracing::info!(
                "pki: {} certificate(s) under the {} Issuing CA of \"{}\" \
                 were NOT re-minted, because each is revoked or expired and a \
                 new serial would undo that: {}.",
                skipped.len(),
                uc.label,
                id,
                skipped
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
        if !out.failed.is_empty() {
            tracing::warn!(
                "{}pki: {} certificate(s) under the {} Issuing CA could not be \
                 re-minted: {}",
                tag(codes::STS_PKI_0032),
                out.failed.len(),
                uc.label,
                out.failed.join("; ")
            );
        }
        out.skipped = skipped;
        out
    }

    fn certify_again(
        &self,
        id: &str,
        uc: &UseCase,
        key: &str,
        was: &Json,
    ) -> Result<Json, String> {
        let text = |name: &str| str_of(was, name).to_string();
        let some = |text: String| (!text.is_empty()).then_some(text);
        let cert = Certificate::from_pem(str_of(was, "certificatePem"))
            .map_err(|e| e.to_string())?;
        let public_key_pem = some(text("subjectPublicKeyPem"))
            .unwrap_or_else(|| keys::der_to_pem(&cert.spki, "PUBLIC KEY"));
        let (common, others) = named(&cert);
        let issued_as = &was["issuedAs"];
        let kid = some(text("kid"));
        let of_its_own = kid.as_ref().is_some_and(|kid| {
            key == format!("{}:{}@{kid}", uc.id, str_of(was, "slot"))
        });
        let usages = issued_as["keyUsage"].as_array().map(|all| {
            let all = all.iter().filter_map(Json::as_str);
            all.map(str::to_string).collect()
        });
        let spec = CertifySpec {
            slot: text("slot"),
            label: some(text("label")),
            common_name: common.or_else(|| some(text("slot"))),
            public_key_pem,
            alt_public_key_pem: some(text("altPublicKeyPem")),
            alg: text("alg"),
            key_alg: text("keyAlg"),
            generation_slot: of_its_own,
            kid,
            days: None,
            profile: some(str_of(issued_as, "profile").to_string()),
            key_usage: usages,
            extensions: Some(issued_as["extensions"].clone())
                .filter(Json::is_object),
            holder_subject: some(text("holderSubject")),
            names: others,
        };
        self.certify(id, uc.id, &spec).map_err(|r| r.sentence())
    }

    /// `reissueUseCase()`: a NEW KEY for one Issuing CA. What it had
    /// signed chains to nothing after it, so each is on that authority's
    /// list as superseded, and made again under the new one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn reissue_use_case(
        &self,
        scope: &str,
        use_case_id: &str,
    ) -> Result<Recertified, Refusal> {
        let id = scope_id(scope);
        let Some(uc) = use_case(use_case_id) else {
            return Err(unknown_use_case(use_case_id));
        };
        let chosen = {
            let _one = self.lock_builds();
            self.reissue_now(&id, uc)?
        };
        let (own, skipped) = chosen;
        let again = self.make_again(&id, uc, own, skipped, false);
        tracing::info!(
            "pki: the {} Issuing CA in \"{}\" was re-issued with a new key \
             pair, and {} certificate(s) under it were re-minted from it.",
            uc.label,
            id,
            again.done
        );
        Ok(again)
    }

    /// The new authority stored, and what it is to sign again.
    fn reissue_now(
        &self,
        id: &str,
        uc: &'static UseCase,
    ) -> Result<(Vec<Slot>, Vec<String>), Refusal> {
        let row = self.raw_row_for(id).unwrap_or(Json::Null);
        if !row["intermediate"].is_object() {
            return Err(Refusal::new(
                codes::STS_PKI_0034,
                "That scope has no Intermediate CA to issue from. Build its \
                 branch first.",
            ));
        }
        let kind = scope_kind_of(id);
        let multi_cell = self.config().multi_cell;
        if !use_cases_for(kind, multi_cell)
            .iter()
            .any(|one| one.id == uc.id)
        {
            let (whose, why) = if uc.scope == ScopeKind::Process {
                (
                    "process",
                    "It is under the process Intermediate, because the \
                     sockets it certifies are shared by every realm.",
                )
            } else {
                ("realm", "It is under a realm's Intermediate.")
            };
            return Err(Refusal::new(
                codes::STS_PKI_0035,
                format!(
                    "The {} use case belongs to the {whose} scope and not to \
                     this one. {why}",
                    uc.label
                ),
            ));
        }
        let old = row["issuing"][uc.id].clone();
        let either = |name: &str| match str_of(&old, name) {
            "" => str_of(&row, name).to_string(),
            own => own.to_string(),
        };
        // Null is a branch built classical on purpose; absent is one from
        // before the member was recorded, which follows the setting.
        let alternative = old.get("altKeyAlg").or_else(|| row.get("altKeyAlg"));
        let organisation = match str_of(&row, "organisation") {
            "" => DEFAULT_ORGANISATION.to_string(),
            own => own.to_string(),
        };
        let place = match kind {
            ScopeKind::Process => "Process",
            ScopeKind::Realm => id,
        };
        let made = self
            .issue_ca_tier(&CaSpec {
                tier: "issuing",
                profile: "issuing-ca",
                label: format!("{} CA", uc.label),
                use_case: Some(uc.id),
                scope: id.to_string(),
                cn: format!("{organisation} {} ({place})", uc.cn),
                organisation,
                country: str_of(&row, "country").to_string(),
                key_alg: either("keyAlg"),
                signature_alg: either("signatureAlg"),
                alt_key_alg: alternative
                    .map(|one| one.as_str().map(str::to_string)),
                path_len: Some(catalog::issuing_path_len(uc.id)),
                years: self.tier_years(None, "issuing")?,
                parent: Some(row["intermediate"].clone()),
            })
            .map_err(|e| {
                tracing::error!(
                    "{}pki: the {} Issuing CA could not be re-issued: {}",
                    tag(codes::STS_PKI_0036),
                    uc.label,
                    e
                );
                Refusal::new(
                    codes::STS_PKI_0036,
                    format!("That Issuing CA could not be re-issued: {e}"),
                )
            })?;
        let chosen = self.remintable(id, uc);
        self.supersede(
            id,
            "intermediate",
            &old,
            &format!("replaced by a reissue of the {} Issuing CA", uc.label),
        );
        for one in self.certificates_for(id, uc.id) {
            self.supersede(
                id,
                uc.id,
                &one,
                "its issuing authority was reissued, so this certificate \
                 chains to an authority that no longer exists",
            );
        }
        let _row = self.lock_row();
        let mut fresh = self.raw_row_for(id).unwrap_or_else(|| json!({}));
        if !fresh["issuing"].is_object() {
            fresh["issuing"] = Json::Object(Map::new());
        }
        fresh["issuing"][uc.id] = made;
        self.save_row(id, &fresh);
        Ok(chosen)
    }

    /// `clearChain()`: a realm's certificate authority removed, its lists
    /// and the workbench's objects kept. The number issued from it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn clear_chain(&self, scope: &str) -> Result<i64, Refusal> {
        let id = scope_id(scope);
        let _one = self.lock_builds();
        let _row = self.lock_row();
        let held = self.raw_row_for(&id);
        let Some(mut row) = held.filter(|_| self.has_chain(&id)) else {
            return Err(Refusal::new(
                codes::STS_PKI_0008,
                format!("The \"{id}\" realm has no certificate authority."),
            ));
        };
        if let Some(row) = row.as_object_mut() {
            for name in ["tiers", "intermediate", "issuing", "certs"] {
                row.remove(name);
            }
        }
        self.save_row(&id, &row);
        let issued = row["issuedCount"].as_i64().unwrap_or(0);
        tracing::warn!(
            "pki: the \"{}\" realm's certificate authority was removed. {} \
             certificate(s) were issued from it and every one of them now \
             chains to nothing. This service keeps no copy of what it issued, \
             so none of them can be listed.",
            id,
            issued
        );
        Ok(issued)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use std::sync::Arc;

    use super::super::config::PkiConfig;
    use super::super::rows::MemoryRows;
    use super::*;

    fn authority() -> Arc<Authority> {
        let pki = Authority::new(
            Arc::new(MemoryRows::new()),
            PkiConfig::development(),
        );
        pki.ensure_scope("default").unwrap();
        pki
    }

    fn signing(pki: &Authority, slot: &str) -> Json {
        let key = catalog::key_alg("ec-p256").unwrap().generate().unwrap();
        let spec = CertifySpec {
            slot: slot.into(),
            common_name: Some(format!("signer of {slot}")),
            public_key_pem: key.1,
            alg: slot.into(),
            names: vec![json!({ "name": "OU", "value": "a unit" })],
            kid: Some(format!("k-{slot}")),
            ..CertifySpec::default()
        };
        pki.certify("default", "jose", &spec).unwrap()
    }

    fn issuing(pki: &Authority, uc: &str) -> String {
        let row = pki.raw_row_for("default").unwrap();
        str_of(&row["issuing"][uc], "certificatePem").to_string()
    }

    fn listed(pki: &Authority, one: &Json) -> bool {
        pki.is_revoked("default", "jose", str_of(one, "serialHex"))
            .is_some()
    }

    #[test]
    fn a_renewal_keeps_the_key_and_the_authority_and_no_revoked_one() {
        let pki = authority();
        let (kept, revoked) = (signing(&pki, "a"), signing(&pki, "b"));
        let serial = str_of(&revoked, "serialHex");
        pki.revoke("default", "jose", serial, Some("keyCompromise"), "", "")
            .unwrap();
        let ca = issuing(&pki, "jose");
        let done = pki.recertify_use_case("default", "jose").unwrap();
        assert_eq!(done.done, 1);
        assert_eq!(done.skipped, ["b (revoked (keyCompromise))"]);
        assert!(done.failed.is_empty());
        assert_eq!(ca, issuing(&pki, "jose"));
        let now = pki.certificates_for("default", "jose");
        let a = now.iter().find(|one| one["slot"] == "a").unwrap();
        let b = now.iter().find(|one| one["slot"] == "b").unwrap();
        assert_ne!(a["serialHex"], kept["serialHex"]);
        assert_eq!(a["subjectPublicKeyPem"], kept["subjectPublicKeyPem"]);
        assert_eq!(a["subject"], kept["subject"]);
        assert_eq!(a["kid"], "k-a");
        assert_eq!(b["serialHex"], revoked["serialHex"]);
        assert!(listed(&pki, &kept));
        assert!(!listed(&pki, a));
    }

    #[test]
    fn a_reissue_makes_one_authority_and_what_it_signed_again() {
        let pki = authority();
        let kept = signing(&pki, "a");
        let (jose, xml) = (issuing(&pki, "jose"), issuing(&pki, "xml"));
        let done = pki.reissue_use_case("default", "jose").unwrap();
        assert_eq!(done.done, 1);
        assert_ne!(jose, issuing(&pki, "jose"));
        assert_eq!(xml, issuing(&pki, "xml"));
        let now = pki.certificates_for("default", "jose");
        assert_eq!(now.len(), 1);
        assert_eq!(now[0]["chainPem"][0], json!(issuing(&pki, "jose")));
        assert_eq!(now[0]["subject"], kept["subject"]);
        assert!(listed(&pki, &kept));
        assert!(!listed(&pki, &now[0]));
        let old = Certificate::from_pem(&jose).unwrap();
        let old = der::hex(&old.serial);
        assert!(pki.is_revoked("default", "intermediate", &old).is_some());
    }

    #[test]
    fn what_cannot_be_made_again_is_refused_by_name() {
        let pki = authority();
        let code = |scope: &str, uc: &str| {
            pki.reissue_use_case(scope, uc).unwrap_err().code
        };
        assert_eq!(code("default", "nothing"), codes::STS_PKI_0022);
        assert_eq!(code("default", "tls"), codes::STS_PKI_0035);
        assert_eq!(code("acme", "jose"), codes::STS_PKI_0034);
        assert_eq!(
            pki.clear_chain("acme").unwrap_err().code,
            codes::STS_PKI_0008
        );
    }

    #[test]
    fn a_cleared_realm_has_no_authority_and_keeps_its_lists() {
        let pki = authority();
        let kept = signing(&pki, "a");
        pki.recertify_use_case("default", "jose").unwrap();
        pki.clear_chain("default").unwrap();
        assert!(!pki.has_chain("default"));
        assert!(pki.certificates_for("default", "jose").is_empty());
        assert!(listed(&pki, &kept));
    }
}
