// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_mdoc_issue.ts`: an ISO/IEC 18013-5 IssuerSigned structure, signed by
//! a document signer the caller holds.
//!
//! Every refusal here carries STS-VC-0187 but those of the signing
//! algorithm, which have their own.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::algorithms::{Registry, SignaturePolicy, Surface};
use sts_crypto::jws_alg::Hash;
use sts_oauth::js::{iso_instant, node_base64url};

use crate::algorithms::Algorithms;
use crate::cbor::{encode, Cbor};
use crate::js;
use crate::ports::{CoseSigner, Randomness, Settings};
use crate::properties::{TAG_ENCODED_CBOR, TAG_FULL_DATE, X5CHAIN};
use crate::status_codec::Reference;
use crate::{VcError, VcResult};

const TAG_TDATE: u64 = 0;
/// The setting an mdoc's algorithm is chosen in.
pub const CHOSEN_BY: &str = "oid4vci.mdocSigningAlgorithm";
/// The `kty` of a COSE_Key whose algorithm names it (RFC 9964).
const COSE_KTY_AKP: i64 = 7;

/// `SIGNING_ALGS`: ES256, by its two COSE identifiers.
pub const SIGNING_ALGS: [i64; 2] = [-7, -9];

const LABELS: [(&str, &str); 8] = [
    ("given_name", "Given name"),
    ("family_name", "Family name"),
    ("birth_date", "Date of birth"),
    ("issue_date", "Date of issue"),
    ("expiry_date", "Date of expiry"),
    ("issuing_country", "Issuing country"),
    ("issuing_authority", "Issuing authority"),
    ("document_number", "Document number"),
];

/// `postQuantumAlgs()`: each post-quantum algorithm an mdoc is signed with,
/// and its COSE identifier.
#[tracing::instrument(level = "debug")]
pub fn post_quantum_algs() -> Vec<(&'static str, i64)> {
    let registry = Registry::get();
    registry
        .cose_ids("cose.mdoc")
        .into_iter()
        .filter_map(|id| {
            let row = registry.by_spelling(Surface::Cose, &id.to_string())?;
            row.is_post_quantum().then_some((row.id.as_str(), id))
        })
        .collect()
}

/// `nameOf()`: the JOSE name of an identifier an mdoc is signed with.
#[tracing::instrument(level = "debug")]
pub fn name_of(cose_alg: i64) -> Option<&'static str> {
    if SIGNING_ALGS.contains(&cose_alg) {
        return Some("ES256");
    }
    post_quantum_algs()
        .into_iter()
        .find(|(_, id)| *id == cose_alg)
        .map(|(name, _)| name)
}

/// `elementForOidc()`: the element an OpenID Connect claim is issued as.
#[tracing::instrument(level = "debug")]
pub fn element_for_oidc(claim: &str) -> Option<&'static str> {
    match claim {
        "given_name" => Some("given_name"),
        "family_name" => Some("family_name"),
        "birthdate" => Some("birth_date"),
        "document_number" => Some("document_number"),
        _ => None,
    }
}

fn fail(message: String) -> VcError {
    tracing::error!("{}vc_mdoc_issue: {}", tag(codes::STS_VC_0187), message);
    VcError::coded(message, codes::STS_VC_0187)
}

/// An mdoc to be issued.
pub struct NewMdoc<'a> {
    pub holder_jwk: &'a Json,
    pub elements: Vec<(String, Cbor)>,
    pub doctype: &'a str,
    pub namespace: &'a str,
    pub signed_ms: i64,
    pub valid_from_ms: i64,
    pub valid_until_ms: i64,
    pub cose_alg: i64,
    /// The document signer's certificate, and what its key signs with.
    pub signer_der: Vec<u8>,
    pub signer_alg: &'a str,
    pub status: Option<(u64, &'a str)>,
}

/// An issued mdoc.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuedMdoc {
    /// The IssuerSigned structure in base64url, for the wallet and nobody
    /// else.
    pub credential: String,
    /// The bytes that were signed, in base64url: what a digest of this
    /// credential is recorded over, holding no element's value.
    pub signed_object: String,
    pub expires_at_ms: i64,
    pub valid_from: String,
    pub valid_until: String,
    pub device_key_jwk: Json,
}

/// `VcMdocIssue`, over the ambient realm.
pub struct MdocIssuer<'a> {
    pub algorithms: &'a Algorithms,
    /// The realm's `cose` sign list.
    pub policy: &'a dyn SignaturePolicy,
    pub random: &'a dyn Randomness,
}

impl MdocIssuer<'_> {
    fn settings(&self) -> &dyn Settings {
        self.algorithms.settings()
    }

    /// `signingRefusal()`: why this realm signs no mdoc with a post-quantum
    /// algorithm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signing_refusal(&self, cose_alg: i64) -> Option<VcError> {
        let (name, _) = post_quantum_algs()
            .into_iter()
            .find(|(_, id)| *id == cose_alg)?;
        if let Some(refused) = self.algorithms.signing_refusal(name, CHOSEN_BY)
        {
            return Some(refused);
        }
        let (code, message) = if !self.algorithms.policy().post_quantum_on() {
            let message = format!(
                "{} names {}, and keys.postQuantumSigning is off, so no \
                     mdoc is signed with it, and none in another algorithm \
                     in its place.",
                CHOSEN_BY, name
            );
            (codes::STS_VC_0195, message)
        } else {
            let cause = self.policy.sign_cause_chosen(
                Surface::Cose,
                name,
                Some(CHOSEN_BY),
            )?;
            (cause.code, cause.message)
        };
        tracing::error!("{}vc_mdoc_issue: {}", tag(code), message);
        Some(VcError {
            credential_request_denied: true,
            ..VcError::coded(message, code)
        })
    }

    /// `oid4vci.mdocNamespace`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn namespace(&self) -> String {
        self.named("oid4vci.mdocNamespace", "urn:iya:sts:mdoc")
    }

    fn named(&self, setting: &str, otherwise: &str) -> String {
        let value = self.settings().text(setting);
        if value.is_empty() {
            otherwise.to_string()
        } else {
            value
        }
    }

    /// `oid4vci.mdocAgeThresholds`: whole years from 0 to 150, once each.
    fn thresholds(&self) -> Vec<i64> {
        let mut out = Vec::new();
        for one in self.settings().list("oid4vci.mdocAgeThresholds") {
            let text = one.trim_matches(js::is_space);
            // `Number('')` is zero.
            let years = if text.is_empty() {
                Some(0)
            } else {
                text.parse::<i64>().ok()
            };
            if let Some(years) = years.filter(|n| (0..=150).contains(n)) {
                if !out.contains(&years) {
                    out.push(years);
                }
            }
        }
        out
    }

    /// `elementNames()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn element_names(&self) -> Vec<String> {
        let ages = self.thresholds();
        LABELS
            .iter()
            .map(|(name, _)| (*name).to_string())
            .chain(ages.iter().map(|years| format!("age_over_{}", years)))
            .collect()
    }

    /// `claimPaths()`: the `claims` of the Credential Issuer Metadata.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claim_paths(&self) -> Json {
        let ns = self.namespace();
        self.element_names()
            .into_iter()
            .map(|name| {
                let label = LABELS.iter().find(|(one, _)| *one == name);
                let label = label.map_or(name.as_str(), |(_, label)| label);
                json!({ "path": [ns, name],
                        "display": [{ "locale": "en-US", "name": label }] })
            })
            .collect()
    }

    /// `elementsOf()`: what a person's claims are issued as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn elements_of(
        &self,
        claims: &Json,
        valid_from_ms: i64,
        valid_until_ms: i64,
        now_ms: i64,
    ) -> Vec<(String, Cbor)> {
        let mut out: Vec<(String, Cbor)> = Vec::new();
        let mut put = |name: &str, value: Cbor| {
            out.push((name.to_string(), value));
        };
        let text = |name: &str| {
            let value = claims.get(name).filter(|one| !one.is_null());
            value
                .map(|one| js::text(Some(one)))
                .filter(|one| !one.is_empty())
        };
        let day = |text: &str| Cbor::tagged(TAG_FULL_DATE, Cbor::from(text));
        for name in ["given_name", "family_name"] {
            if let Some(value) = text(name) {
                put(name, Cbor::from(value));
            }
        }
        if let Some((birth, parts)) = full_date(claims.get("birthdate")) {
            put("birth_date", day(&birth));
            for years in self.thresholds() {
                let name = format!("age_over_{}", years);
                let over = now_ms >= anniversary(parts, years);
                put(&name, Cbor::Bool(over));
            }
        }
        put("issue_date", day(&day_of(valid_from_ms)));
        put("expiry_date", day(&day_of(valid_until_ms)));
        for (name, setting, otherwise) in [
            ("issuing_country", "oid4vci.mdocIssuingCountry", "US"),
            (
                "issuing_authority",
                "oid4vci.mdocIssuingAuthority",
                "Iya STS",
            ),
        ] {
            put(name, Cbor::from(self.named(setting, otherwise)));
        }
        if let Some(value) = text("document_number") {
            put("document_number", Cbor::from(value));
        }
        out
    }

    /// `issue()`: signed by the document signer, whose signature is awaited
    /// CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn issue(
        &self,
        new: NewMdoc<'_>,
        signer: &dyn CoseSigner,
    ) -> VcResult<IssuedMdoc> {
        let name = name_of(new.cose_alg).ok_or_else(|| {
            fail(format!(
                "the mdoc is signed with COSE -7, -9, ML-DSA (-48 to -50) or \
                 a composite (-54 to -58), not {}.",
                new.cose_alg
            ))
        })?;
        if new.signer_alg != name {
            return Err(fail(format!(
                "the document signer holds a {} key, and the MSO is to be \
                 signed with {}.",
                new.signer_alg, name
            )));
        }
        if let Some(refused) = self.signing_refusal(new.cose_alg) {
            return Err(refused);
        }
        let device_key = self.cose_key(new.holder_jwk)?;
        if new.namespace.is_empty() || new.doctype.is_empty() {
            return Err(fail(
                "an mdoc needs a docType and a namespace.".to_string(),
            ));
        }
        if new.elements.is_empty() {
            return Err(fail(
                "an mdoc with no elements is not a document.".to_string(),
            ));
        }
        let ids = self.digest_ids(new.elements.len())?;
        let mut digests = Vec::new();
        let mut items = Vec::new();
        for ((name, value), id) in new.elements.into_iter().zip(ids) {
            let item = encode(&Cbor::Map(vec![
                ("random".into(), Cbor::Bytes(self.random.bytes(16)?)),
                ("digestID".into(), Cbor::Int(id)),
                ("elementValue".into(), value),
                ("elementIdentifier".into(), Cbor::from(name)),
            ]))?;
            let item = Cbor::tagged(TAG_ENCODED_CBOR, Cbor::Bytes(item));
            let digest = Hash::Sha256.digest(&encode(&item)?).to_vec();
            digests.push((id, digest));
            items.push(item);
        }
        // In the order their encodings sort, which for an unsigned integer
        // is its own.
        digests.sort_by_key(|(id, _)| *id);
        let digests = digests
            .into_iter()
            .map(|(id, digest)| (Cbor::Int(id), Cbor::Bytes(digest)))
            .collect();
        let mut mso = Vec::new();
        if let Some((idx, uri)) = new.status.filter(|(_, uri)| !uri.is_empty())
        {
            let status = Reference::new(idx, uri)?.to_cbor();
            mso.push(("status".into(), status));
        }
        let date = |at: i64| Cbor::tagged(TAG_TDATE, tdate(at).into());
        mso.extend([
            ("docType".into(), Cbor::from(new.doctype)),
            ("version".into(), Cbor::from("1.0")),
            (
                "validityInfo".into(),
                Cbor::Map(vec![
                    ("signed".into(), date(new.signed_ms)),
                    ("validFrom".into(), date(new.valid_from_ms)),
                    ("validUntil".into(), date(new.valid_until_ms)),
                ]),
            ),
            (
                "valueDigests".into(),
                Cbor::Map(vec![(new.namespace.into(), Cbor::Map(digests))]),
            ),
            (
                "deviceKeyInfo".into(),
                Cbor::Map(vec![("deviceKey".into(), device_key)]),
            ),
            ("digestAlgorithm".into(), Cbor::from("SHA-256")),
        ]);
        let mso = Cbor::Bytes(encode(&Cbor::Map(mso))?);
        let payload = encode(&Cbor::tagged(TAG_ENCODED_CBOR, mso))?;
        let protected =
            encode(&Cbor::Map(vec![(Cbor::Int(1), new.cose_alg.into())]))?;
        let signature = signer
            .sign(new.cose_alg, &protected, &payload)
            .await
            .map_err(|e| {
            fail(format!(
                "the document signer could not sign the Mobile Security \
                     Object: {}",
                e
            ))
        })?;
        let signed_object = sts_crypto::b64::encode(&payload);
        let issuer_auth = Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(vec![(X5CHAIN.into(), Cbor::Bytes(new.signer_der))]),
            Cbor::Bytes(payload),
            Cbor::Bytes(signature),
        ]);
        let credential = encode(&Cbor::Map(vec![
            (
                "nameSpaces".into(),
                Cbor::Map(vec![(new.namespace.into(), Cbor::Array(items))]),
            ),
            ("issuerAuth".into(), issuer_auth),
        ]))?;
        Ok(IssuedMdoc {
            credential: sts_crypto::b64::encode(&credential),
            signed_object,
            expires_at_ms: new.valid_until_ms,
            valid_from: iso_instant(new.valid_from_ms),
            valid_until: iso_instant(new.valid_until_ms),
            device_key_jwk: public_jwk(new.holder_jwk),
        })
    }

    /// Distinct, and each the same length in CBOR.
    fn digest_ids(&self, count: usize) -> VcResult<Vec<i64>> {
        let mut ids = Vec::new();
        while ids.len() < count {
            let id = self.random.integer(24, 0x7fff_ffff)? as i64;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    /// `coseKey()`: the holder's key, which its proof of possession showed.
    fn cose_key(&self, jwk: &Json) -> VcResult<Cbor> {
        let member = |name: &str| js::or_empty(jwk.get(name));
        if jwk["kty"] == "AKP" {
            return self.akp_key(&member("alg"), &member("pub"));
        }
        let (x, y) = (member("x"), member("y"));
        if jwk["kty"] != "EC"
            || jwk["crv"] != "P-256"
            || x.is_empty()
            || y.is_empty()
        {
            let (kty, crv) = (member("kty"), member("crv"));
            return Err(fail(format!(
                "an mdoc's holder key must be P-256 (COSE ES256), or ML-DSA \
                 or a COSE composite where this realm accepts post-quantum \
                 signatures; this proof named {}{}{}.",
                if kty.is_empty() { "no key" } else { &kty },
                if crv.is_empty() { "" } else { " " },
                crv
            )));
        }
        let (x, y) = (node_base64url(&x), node_base64url(&y));
        if x.len() != 32 || y.len() != 32 {
            return Err(fail(
                "an mdoc's P-256 holder key has coordinates that are not 32 \
                 bytes."
                    .to_string(),
            ));
        }
        Ok(Cbor::Map(vec![
            (Cbor::Int(1), Cbor::Int(2)),
            (Cbor::Int(-1), Cbor::Int(1)),
            (Cbor::Int(-2), Cbor::Bytes(x)),
            (Cbor::Int(-3), Cbor::Bytes(y)),
        ]))
    }

    fn akp_key(&self, name: &str, public: &str) -> VcResult<Cbor> {
        let public = node_base64url(public);
        let found = post_quantum_algs().into_iter().find(|(n, _)| *n == name);
        let Some((_, id)) = found.filter(|_| !public.is_empty()) else {
            return Err(fail(format!(
                "an mdoc's AKP holder key must name ML-DSA-44, -65 or -87 or \
                 one of the five COSE composites, and carry its pub; this \
                 one names \"{}\".",
                name
            )));
        };
        if !self.algorithms.policy().post_quantum_on()
            || self.algorithms.wallet_compatibility()
        {
            return Err(fail(format!(
                "an mdoc's {} holder key is accepted only while \
                 keys.postQuantumSigning is on and oid4vc.walletCompatibility \
                 is off.",
                name
            )));
        }
        Ok(Cbor::Map(vec![
            (Cbor::Int(1), Cbor::Int(COSE_KTY_AKP)),
            (Cbor::Int(3), Cbor::Int(id)),
            (Cbor::Int(-1), Cbor::Bytes(public)),
        ]))
    }
}

fn public_jwk(jwk: &Json) -> Json {
    let names: &[&str] = if jwk["kty"] == "AKP" {
        &["kty", "alg", "pub"]
    } else {
        &["kty", "crv", "x", "y"]
    };
    let members = names
        .iter()
        .filter_map(|name| Some(((*name).to_string(), jwk.get(*name)?.clone())))
        .collect();
    Json::Object(members)
}

/// A date-time with no fraction, as `#6.0` carries one.
fn tdate(at_ms: i64) -> String {
    let text = iso_instant(at_ms);
    format!("{}Z", text.split('.').next().unwrap_or(""))
}

fn day_of(at_ms: i64) -> String {
    iso_instant(at_ms).chars().take(10).collect()
}

/// `fullDateText()`: the day a claim starts with, as text and as numbers.
fn full_date(value: Option<&Json>) -> Option<(String, [i64; 3])> {
    let text = js::or_empty(value);
    let day = text.get(..10)?;
    let shape = day.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        _ => b.is_ascii_digit(),
    });
    if !shape {
        return None;
    }
    let part = |from: usize, to: usize| day[from..to].parse().ok();
    Some((day.to_string(), [part(0, 4)?, part(5, 7)?, part(8, 10)?]))
}

/// `Date.UTC(year + years, month - 1, day)`: a month or a day past its end
/// runs into the next, and a year under 100 is of the twentieth century.
fn anniversary([year, month, day]: [i64; 3], years: i64) -> i64 {
    let year = match year + years {
        early @ 0..=99 => 1900 + early,
        other => other,
    };
    let month = month - 1;
    let first = js::days_from_civil(
        year + month.div_euclid(12),
        month.rem_euclid(12) + 1,
        1,
    );
    (first + day - 1) * 86_400_000
}
