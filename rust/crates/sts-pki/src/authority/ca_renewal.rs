// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CA CERTIFICATE RENEWED OVER THE SAME KEY, BEFORE IT EXPIRES (`pki.js`'s
//! `caRenewalPlan()` and `renewCaCertificate()`, #2220).
//!
//! The same authority with a fresh certificate: its key and its subject do
//! not move, and its parent signs it (a Root by itself). So every
//! certificate it signed verifies against the old certificate and the new
//! one alike (RFC 5280 section 6.1 builds a path by the issuer's name and
//! checks it with its key), and a pin on the authority's key holds. A
//! reissue or a rebuilt branch is a NEW key, which is another authority, and
//! is an administrator's act.
//!
//! **THE CERTIFICATE REPLACED IS NOT REVOKED**, since a client may still
//! hold a chain that carries it. It is kept in the tier's `previous`, public
//! only, so the revocation responder goes on knowing its serial, and a
//! replaced Root stays published (`root-previous.cer`) until it expires.
//!
//! **AN IMPORTED AUTHORITY IS THE OPERATOR'S TO RENEW**, as its key is, and
//! **A RENEWAL THAT WOULD GAIN NOTHING IS NOT MADE**: an authority cannot
//! outlive its parent, so it waits until the parent is renewed. That is why
//! whoever renews them goes top down.

use openssl::sha::sha256;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

use super::catalog::{
    intermediate_path_len, issuing_path_len, scope_kind_of, PROCESS_SCOPE,
    SERVICE_SCOPE,
};
use super::hierarchy::{
    add_years, certificate_instant, ms_of, now_ms, str_of, Authority, Refusal,
};
use crate::der;
use crate::x509::issue::issue_certificate;
use crate::x509::{extensions as ext, keys, names, time, Certificate};

const DAY_MS: i64 = 86_400_000;

/// The fewest milliseconds a renewal must add (`CA_RENEW_MIN_GAIN_MS`).
const MIN_GAIN_MS: i64 = DAY_MS;

/// How many replaced certificates a tier keeps (`CA_RENEW_KEPT`).
const KEPT: usize = 4;

/// One authority as the scheduled renewal looks at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    pub scope: String,
    /// `root`, `intermediate` or `issuing`.
    pub tier: &'static str,
    pub use_case: String,
    pub not_after: String,
    pub due: bool,
    pub why: String,
    /// It is inside its lead, and its parent ends first.
    pub waits_for_parent: bool,
}

/// A renewal made: the serial and the expiry there were, and there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewed {
    pub from: (String, String),
    pub to: (String, String),
}

/// `caTierDue()`'s answer.
struct Verdict {
    due: bool,
    why: String,
    waits: bool,
}

impl Verdict {
    fn no(why: impl Into<String>) -> Verdict {
        Verdict {
            due: false,
            why: why.into(),
            waits: false,
        }
    }
}

fn iso(ms: i64) -> String {
    time::iso(&certificate_instant(Some(ms)))
}

fn profile_of(tier: &str) -> &'static str {
    match tier {
        "root" => "root-ca",
        "intermediate" => "intermediate-ca",
        _ => "issuing-ca",
    }
}

/// The subject of a certificate as the encoder takes it, read from the
/// certificate itself: its children name exactly that as their issuer.
fn subject_of(cert: &Certificate) -> Vec<Json> {
    let Some(name) = der::read(&cert.subject_der) else {
        return Vec::new();
    };
    names::name_attributes(&name)
        .into_iter()
        .map(|(oid, value)| {
            let known = names::DN_ATTRS.iter().find(|one| one.oid == oid);
            let name = known.map_or(oid, |one| one.name.to_string());
            json!({ "name": name, "value": value })
        })
        .collect()
}

impl Authority {
    /// `caRenewedValidity()`: until when a renewal made now would last.
    fn renewed_until(
        &self,
        tier: &str,
        parent: Option<&Json>,
        now: i64,
    ) -> Option<i64> {
        let profile = ext::profile(profile_of(tier))?;
        let years = match self.config().tier_years(tier) {
            0 => i64::from(profile.years),
            set => set,
        };
        let begins = certificate_instant(Some(now));
        let ends = add_years(begins, years)?.timestamp_millis();
        let clip = parent.and_then(|one| ms_of(str_of(one, "notAfter")));
        Some(clip.map_or(ends, |clip| ends.min(clip)))
    }

    /// `caTierDue()`.
    fn tier_due(
        &self,
        name: &str,
        tier: &Json,
        parent: Option<&Json>,
        now: i64,
    ) -> Verdict {
        let holds = |member: &str| !str_of(tier, member).is_empty();
        if !holds("certificatePem") || !holds("privateKeyPem") {
            return Verdict::no("nothing is held");
        }
        if tier["imported"] == true {
            return Verdict::no(
                "it was imported, so its renewal is the operator's",
            );
        }
        let at = |member: &str| ms_of(str_of(tier, member));
        let (Some(begins), Some(ends)) = (at("notBefore"), at("notAfter"))
        else {
            return Verdict::no("its validity does not read");
        };
        // NEVER MORE THAN HALF ITS OWN LIFE: one made shorter than its lead
        // would otherwise be due from the day it was made, and every day.
        let asked = self.config().renewal_lead_days(name) * DAY_MS;
        let lead = asked.min((ends - begins).max(0) / 2);
        if lead <= 0 || ends - now > lead {
            return Verdict::no(format!("not due until {}", iso(ends - lead)));
        }
        match self.renewed_until(name, parent, now) {
            Some(until) if until >= ends + MIN_GAIN_MS => Verdict {
                due: true,
                why: format!(
                    "it expires {}, inside its renewal lead",
                    str_of(tier, "notAfter")
                ),
                waits: false,
            },
            _ => Verdict {
                waits: true,
                ..Verdict::no(
                    "its parent expires first, so a renewal would gain \
                     nothing until the parent is renewed",
                )
            },
        }
    }

    /// `caRenewalPlan()`: every authority the scheduled renewal would look
    /// at, top down.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ca_renewal_plan(&self, now: i64) -> Vec<Planned> {
        let mut out = Vec::new();
        let mut add = |scope: &str,
                       name: &'static str,
                       use_case: &str,
                       tier: &Json,
                       parent: Option<&Json>| {
            let verdict = self.tier_due(name, tier, parent, now);
            out.push(Planned {
                scope: scope.to_string(),
                tier: name,
                use_case: use_case.to_string(),
                not_after: str_of(tier, "notAfter").to_string(),
                due: verdict.due,
                why: verdict.why,
                waits_for_parent: verdict.waits,
            });
        };
        let root = self.service_root();
        if let Some(root) = &root {
            add(SERVICE_SCOPE, "root", "", root, None);
        }
        let mut scopes = vec![PROCESS_SCOPE.to_string()];
        let known = self.known_scopes().into_iter();
        scopes.extend(known.filter(|one| one != PROCESS_SCOPE));
        for scope in scopes {
            let Some(row) = self.raw_row_for(&scope) else {
                continue;
            };
            let branch = &row["intermediate"];
            if !branch.is_object() {
                continue;
            }
            add(&scope, "intermediate", "", branch, root.as_ref());
            for (id, tier) in row["issuing"].as_object().into_iter().flatten() {
                add(&scope, "issuing", id, tier, Some(branch));
            }
        }
        out
    }

    /// `renewCaCertificate()`: one authority's certificate made again over
    /// its key and stored, or `None` where it is not due any more.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn renew_ca_certificate(
        &self,
        scope: &str,
        tier: &str,
        use_case: &str,
        now: i64,
    ) -> Result<Option<Renewed>, Refusal> {
        let _one = self.lock_builds();
        let is_root = tier == "root";
        let id = if is_root { SERVICE_SCOPE } else { scope };
        let row = self.raw_row_for(id).unwrap_or(Json::Null);
        let held = match tier {
            "root" => &row["root"],
            "intermediate" => &row["intermediate"],
            _ => &row["issuing"][use_case],
        };
        let parent = match tier {
            "root" => None,
            "intermediate" => self.service_root(),
            _ => Some(row["intermediate"].clone()),
        };
        if !self.tier_due(tier, held, parent.as_ref(), now).due {
            return Ok(None);
        }
        let label = match str_of(held, "label") {
            "" => tier,
            label => label,
        };
        let made = self.renewed_tier(id, tier, held, parent.as_ref(), now);
        let made = made.map_err(|r| {
            tracing::error!(
                "{}pki: the {label} of \"{id}\" could not be renewed: {}. It \
                 goes on as it is, and expires {}.",
                tag(r.code),
                r.sentence(),
                str_of(held, "notAfter")
            );
            let why =
                format!("The {label} could not be renewed: {}", r.sentence());
            Refusal::new(r.code, why)
        })?;
        let told = |one: &Json| {
            let text = |name: &str| str_of(one, name).to_string();
            (text("serialHex"), text("notAfter"))
        };
        let done = Renewed {
            from: told(held),
            to: told(&made),
        };
        {
            // On the row as it is now: a revocation meanwhile stands.
            let _row = self.lock_row();
            let mut fresh = self.raw_row_for(id).unwrap_or(row.clone());
            match tier {
                "root" => fresh["root"] = made,
                "intermediate" => fresh["intermediate"] = made,
                _ => fresh["issuing"][use_case] = made,
            }
            if is_root {
                self.attach_service_row(&fresh);
            } else {
                self.save_row(id, &fresh);
            }
        }
        tracing::info!(
            "pki: the {label} of \"{id}\" was renewed over the same key and \
             subject: serial {} (expires {}) -> {} (expires {}).{}",
            done.from.0,
            done.from.1,
            done.to.0,
            done.to.1,
            if is_root {
                " The Root it replaced is still published at \
                 /pki/ca/service/root-previous.cer until it expires; give \
                 relying parties the renewed one before then."
            } else {
                ""
            }
        );
        Ok(Some(done))
    }

    /// `issueRenewedCaCertificate()`.
    fn renewed_tier(
        &self,
        scope: &str,
        name: &str,
        tier: &Json,
        parent: Option<&Json>,
        now: i64,
    ) -> Result<Json, Refusal> {
        let failed = |why: String| Refusal::new(codes::STS_PKI_0310, why);
        let old = Certificate::from_pem(str_of(tier, "certificatePem"))
            .map_err(|e| failed(e.to_string()))?;
        let profile = ext::profile(profile_of(name))
            .ok_or_else(|| failed(format!("there is no {name} profile")))?;
        let until = self
            .renewed_until(name, parent, now)
            .ok_or_else(|| failed("Invalid time value".to_string()))?;
        let signer = parent.unwrap_or(tier);
        let sig_alg = self.signature_for_issuer(
            str_of(signer, "keyAlg"),
            str_of(tier, "signatureAlg"),
        );
        let path_len = match name {
            "intermediate" => Some(intermediate_path_len(
                scope_kind_of(scope),
                self.config().multi_cell,
            )),
            "issuing" => Some(issuing_path_len(str_of(tier, "useCase"))),
            _ => profile.path_len,
        };
        let public_key = match str_of(tier, "publicKeyPem") {
            "" => keys::der_to_pem(&old.spki, "PUBLIC KEY"),
            held => held.to_string(),
        };
        let mut issue = json!({
            "subject": subject_of(&old),
            "subjectPublicKey": public_key,
            "signatureAlg": sig_alg,
            "profile": profile_of(name),
            "notBefore": iso(now),
            "notAfter": iso(until),
            "issuer": {
                "privateKeyPem": str_of(signer, "privateKeyPem"),
                "keyAlg": str_of(signer, "keyAlg"),
            },
            "extensions":
                self.ca_extensions(profile, path_len, scope, parent),
        });
        if parent.is_some() {
            issue["issuer"]["certificatePem"] =
                json!(str_of(signer, "certificatePem"));
        }
        let alternative = str_of(tier, "altPublicKeyPem");
        if !alternative.is_empty() {
            issue["subjectAltPublicKey"] = json!(alternative);
        }
        let (alt_alg, alt_key) = (
            str_of(signer, "altKeyAlg"),
            str_of(signer, "altPrivateKeyPem"),
        );
        let is_hybrid = !alt_alg.is_empty() && !alt_key.is_empty();
        if is_hybrid {
            issue["altSignature"] = json!({ "signatureAlg": alt_alg,
                "privateKeyPem": alt_key, "keyAlg": alt_alg });
        }
        let issued =
            issue_certificate(&issue).map_err(|e| failed(e.to_string()))?;
        // THE NAME MUST NOT MOVE: another subject is another authority, and
        // every child would stop finding its issuer.
        let made = Certificate::from_pem(&issued.pem)
            .map_err(|e| failed(e.to_string()))?;
        if made.subject_der != old.subject_der {
            return Err(Refusal::new(
                codes::STS_PKI_0311,
                format!(
                    "the renewed certificate's subject ({}) is not the one \
                     it renews ({})",
                    issued.subject,
                    str_of(tier, "subject")
                ),
            ));
        }
        let mut previous = vec![json!({
            "serialHex": tier["serialHex"], "subject": tier["subject"],
            "notBefore": tier["notBefore"], "notAfter": tier["notAfter"],
            "certificatePem": tier["certificatePem"], "renewedAt": now_ms(),
        })];
        let before = tier["previous"].as_array().into_iter().flatten();
        previous.extend(before.cloned());
        previous.retain(|one| {
            ms_of(str_of(one, "notAfter")).is_some_and(|t| t > now_ms())
        });
        previous.truncate(KEPT);
        let mut out = tier.clone();
        out["serialHex"] = json!(issued.serial_hex);
        if !issued.subject.is_empty() {
            out["subject"] = json!(issued.subject);
        }
        out["notBefore"] = json!(iso(now));
        out["notAfter"] = json!(iso(until));
        out["certificatePem"] = json!(issued.pem);
        out["signatureAlg"] = json!(sig_alg);
        if is_hybrid {
            out["altSignatureAlg"] = json!(alt_alg);
        }
        out["thumbprint"] = json!(der::hex(&sha256(&issued.der)));
        out["renewedAt"] = json!(now_ms());
        out["previous"] = json!(previous);
        Ok(out)
    }

    /// `previousRootCertificates()`: the Roots a renewal replaced that have
    /// not expired, newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn previous_roots(&self) -> Vec<String> {
        let root = self.service_root().unwrap_or(Json::Null);
        let held = root["previous"].as_array().into_iter().flatten();
        held.filter(|one| {
            ms_of(str_of(one, "notAfter")).is_some_and(|t| t > now_ms())
        })
        .map(|one| str_of(one, "certificatePem").to_string())
        .filter(|pem| !pem.is_empty())
        .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;

    use super::super::config::PkiConfig;
    use super::super::rows::MemoryRows;
    use super::super::surface::ca_certificate_for;
    use super::*;

    fn authority() -> Arc<Authority> {
        let pki = Authority::new(
            Arc::new(MemoryRows::new()),
            PkiConfig::development(),
        );
        pki.ensure_scope("default").unwrap();
        pki
    }

    fn cert(tier: &Json) -> Certificate {
        Certificate::from_pem(str_of(tier, "certificatePem")).unwrap()
    }

    fn at(pki: &Authority, tier: &str) -> Planned {
        let far = now_ms() + 4 * 365 * DAY_MS + 200 * DAY_MS;
        let all = pki.ca_renewal_plan(far);
        all.into_iter()
            .find(|one| {
                one.tier == tier
                    && ["", "jose"].contains(&one.use_case.as_str())
                    && one.scope != PROCESS_SCOPE
            })
            .unwrap()
    }

    #[test]
    fn nothing_is_due_on_the_day_it_is_made() {
        let pki = authority();
        let plan = pki.ca_renewal_plan(now_ms());
        assert!(
            plan.len() > 3 && plan.iter().all(|one| !one.due),
            "{plan:?}"
        );
        assert_eq!(plan[0].tier, "root");
        assert_eq!(
            pki.renew_ca_certificate("default", "issuing", "jose", now_ms()),
            Ok(None)
        );
    }

    /// Five years of life, a year of lead.
    #[test]
    fn an_authority_is_renewed_over_its_key_and_its_name() {
        let pki = authority();
        assert!(at(&pki, "issuing").due);
        assert!(!at(&pki, "root").due && !at(&pki, "intermediate").due);
        let row = pki.raw_row_for("default").unwrap();
        let was = row["issuing"]["jose"].clone();
        let far = now_ms() + 4 * 365 * DAY_MS + 200 * DAY_MS;
        let done = pki
            .renew_ca_certificate("default", "issuing", "jose", far)
            .unwrap()
            .unwrap();
        let row = pki.raw_row_for("default").unwrap();
        let is = row["issuing"]["jose"].clone();
        assert_eq!(done.from.0, str_of(&was, "serialHex"));
        assert_eq!(done.to.0, str_of(&is, "serialHex"));
        assert_ne!(done.from.0, done.to.0);
        assert!(ms_of(&done.to.1) > ms_of(&done.from.1));
        let (old, new) = (cert(&was), cert(&is));
        assert_eq!(old.spki, new.spki);
        assert_eq!(old.subject_der, new.subject_der);
        assert_eq!(old.issuer_der, new.issuer_der);
        assert_eq!(is["privateKeyPem"], was["privateKeyPem"]);
        // The responder goes on knowing the one it replaced.
        assert_eq!(is["previous"][0]["serialHex"], was["serialHex"]);
        assert!(is["previous"][0].get("privateKeyPem").is_none());
        let listed = pki.issued_list("default", "intermediate");
        for serial in [&done.from.0, &done.to.0] {
            let serial = super::super::merge::normal_serial(serial);
            let named = |one: &&Json| one["serialHex"] == json!(serial);
            assert_eq!(listed.iter().filter(named).count(), 1, "{serial}");
        }
        assert!(pki
            .is_revoked("default", "intermediate", &done.from.0)
            .is_none());
        assert!(!at(&pki, "issuing").due, "renewed already");
    }

    #[test]
    fn a_renewed_root_leaves_the_old_one_published() {
        let pki = authority();
        let was = pki.service_root().unwrap();
        assert_eq!(
            ca_certificate_for(&pki, "service", "root-previous.cer").status,
            404
        );
        let ends = ms_of(str_of(&was, "notAfter")).unwrap();
        let late = ends - 30 * DAY_MS;
        // Every authority under it ends with it, and waits for it.
        let done = pki.renew_ca_certificate("", "root", "", late).unwrap();
        assert!(done.is_some());
        let is = pki.service_root().unwrap();
        assert_eq!(cert(&was).spki, cert(&is).spki);
        assert_eq!(pki.previous_roots(), [str_of(&was, "certificatePem")]);
        let served = ca_certificate_for(&pki, "service", "root-previous.cer");
        assert_eq!(served.status, 200);
        let now = ca_certificate_for(&pki, "service", "root.cer");
        assert_ne!(served.body, now.body);
    }

    #[test]
    fn one_that_would_gain_nothing_waits_and_an_imported_one_is_left() {
        let pki = authority();
        let root = pki.service_root().unwrap();
        let mut row = pki.raw_row_for("default").unwrap();
        // As long as its parent, so inside its lead only with it.
        let ends = str_of(&root, "notAfter").to_string();
        row["intermediate"]["notAfter"] = json!(ends);
        pki.save_row("default", &row);
        let late = ms_of(&ends).unwrap() - 30 * DAY_MS;
        let one = |pki: &Authority| {
            let all = pki.ca_renewal_plan(late).into_iter();
            all.filter(|one| one.scope != PROCESS_SCOPE)
                .find(|one| one.tier == "intermediate")
                .unwrap()
        };
        assert!(!one(&pki).due && one(&pki).waits_for_parent);
        pki.renew_ca_certificate("", "root", "", late).unwrap();
        assert!(one(&pki).due, "its parent has been renewed");
        row["intermediate"]["imported"] = json!(true);
        pki.save_row("default", &row);
        assert!(!one(&pki).due && !one(&pki).waits_for_parent);
    }
}
