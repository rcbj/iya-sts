// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE CERTIFICATE, EVERY FIELD, AND THE PATH IT BUILDS
//! (`common/certificate_details.ts`): what a certificate dialog draws, and
//! which post-quantum key a certificate carries (`common/pqc_support.ts`).
//!
//! A path is walked by SIGNATURE and never by name alone: a Root that was
//! replaced has the subject of the one before it, and a walk by name would
//! draw a complete chain to a certificate that signs nothing on it.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use openssl::pkey::{Id, PKey};
use serde_json::{json, Map, Value as Json};
use sts_crypto::pq_x509::{self, Trad, Use};

use super::keys;
use super::names::{self, DN_ATTRS};
use super::read::{
    describe_certificate, key_usage_permits, verify_chain_at, Certificate,
};
use super::time;
use crate::der;
use crate::error::{PkiError, PkiResult};

/// `MAX_PATH`: how many certificates a walk may pass, which only a loop
/// does.
pub const MAX_PATH: usize = 8;

const ALT_PUBLIC_KEY: &str = "2.5.29.72";

fn sha256(bytes: &[u8]) -> Vec<u8> {
    sts_crypto::jws_alg::Hash::Sha256.digest(bytes)
}

/// `fingerprintOf()`: the SHA-256 of the DER, the handle a page links a
/// certificate by.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fingerprint_of(der: &[u8]) -> String {
    der::hex(&sha256(der))
}

/// `extensionLabel()`.
fn extension_label(name: &str, oid: &str) -> String {
    let fixed = match name {
        "cRLDistributionPoints" => "CRL Distribution Points",
        "extKeyUsage" => "Extended Key Usage",
        "authorityInfoAccess" => "Authority Information Access",
        "subjectInfoAccess" => "Subject Information Access",
        "freshestCRL" => "Freshest CRL (Delta CRL Distribution Point)",
        "ocspNoCheck" => "OCSP No Check",
        "netscapeCertType" => "Netscape Certificate Type",
        "subjectAltPublicKeyInfo" => "Subject Alternative Public Key Info",
        "tlsFeature" => "TLS Feature (Must-Staple)",
        _ if name.is_empty() || name == oid => "Unrecognised extension",
        _ => "",
    };
    if !fixed.is_empty() {
        return fixed.to_string();
    }
    let mut out = String::new();
    let mut before = ' ';
    for c in name.chars() {
        if c.is_ascii_uppercase()
            && (before.is_ascii_lowercase() || before.is_ascii_digit())
        {
            out.push(' ');
        }
        out.push(if out.is_empty() {
            c.to_ascii_uppercase()
        } else {
            c
        });
        before = c;
    }
    out
}

/// `extensionValueText()`.
fn value_text(value: &Json) -> String {
    let one = |v: &Json| match v {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    };
    match value {
        Json::Null => "(present)".into(),
        Json::Array(all) => all.iter().map(one).collect::<Vec<_>>().join(", "),
        other => one(other),
    }
}

/// `nameOf()`: a name as text, and each attribute of it in its own order.
fn name_of(name_der: &[u8]) -> Json {
    let Some(name) = der::read(name_der) else {
        return json!({ "text": "", "attributes": [] });
    };
    let rows: Vec<Json> = names::name_attributes(&name)
        .into_iter()
        .map(|(oid, value)| {
            let known = DN_ATTRS.iter().find(|a| a.oid == oid);
            let label = known.map_or_else(
                || format!("Attribute {oid}"),
                |a| a.label.to_string(),
            );
            json!({ "oid": oid, "short": known.map_or("", |a| a.name),
                    "label": label, "value": value })
        })
        .collect();
    json!({ "text": names::dn_to_string(&name), "attributes": rows })
}

/// `algorithmOf()` over an AlgorithmIdentifier.
fn algorithm_of(identifier: &der::Element<'_>) -> Json {
    let parts = der::children(identifier.content).unwrap_or_default();
    let oid = parts
        .first()
        .and_then(|p| der::oid_string(p.content))
        .unwrap_or_default();
    let parameters = match parts.get(1) {
        None => "absent".to_string(),
        Some(p) if p.tag == der::NULL => "NULL".to_string(),
        Some(p) if p.tag == der::OID => {
            der::oid_string(p.content).unwrap_or_default()
        }
        Some(p) => der::hex(p.raw),
    };
    // A PSS signature names its hash inside the parameters.
    let hash = parts.get(1).and_then(|p| {
        let fields = der::children(p.content)?;
        let hash = fields.iter().find(|f| f.tag == 0xa0)?;
        let hash = der::read(hash.content)?;
        der::oid_string(der::children(hash.content)?.first()?.content)
    });
    let name = super::algorithms::sig_alg_for_oid(&oid, hash.as_deref())
        .map(|alg| alg.label)
        .unwrap_or_default();
    json!({ "oid": oid, "name": name, "parameters": parameters })
}

/// `keyFactsOf()`: what OpenSSL says beyond the algorithm. Null for a key
/// it does not read, whose algorithm and size are named all the same.
fn key_facts(spki: &[u8]) -> Json {
    let Ok(key) = PKey::public_key_from_der(spki) else {
        return Json::Null;
    };
    match key.id() {
        Id::RSA | Id::RSA_PSS => {
            let mut out = json!({ "type":
                if key.id() == Id::RSA { "rsa" } else { "rsa-pss" } });
            if let Ok(rsa) = key.rsa() {
                out["modulusBits"] = json!(rsa.n().num_bits());
                let exponent = rsa.e().to_dec_str();
                out["publicExponent"] =
                    json!(exponent.map(|e| e.to_string()).unwrap_or_default());
            }
            out
        }
        Id::EC => {
            let curve = key.ec_key().ok().and_then(|ec| {
                ec.group().curve_name().and_then(|n| n.short_name().ok())
            });
            json!({ "type": "ec", "namedCurve": curve })
        }
        Id::ED25519 => json!({ "type": "ed25519" }),
        Id::ED448 => json!({ "type": "ed448" }),
        _ => match pq_x509::is_pq_key(&key) {
            Some(alg) => json!({ "type": alg.id.to_lowercase() }),
            None => Json::Null,
        },
    }
}

/// The hexadecimal text of an unsigned number, in decimal.
fn decimal(hex: &str) -> String {
    if hex.is_empty() {
        return "0".into();
    }
    openssl::bn::BigNum::from_hex_str(hex)
        .and_then(|n| n.to_dec_str().map(|text| text.to_string()))
        .unwrap_or_default()
}

/// The parts of a TBSCertificate this view needs beside [`Certificate`]'s.
struct Inner {
    signature: Json,
    not_before: &'static str,
    not_after: &'static str,
    spki_algorithm: Json,
    spki_oid: String,
    public_key: Vec<u8>,
    issuer_id: Json,
    subject_id: Json,
}

fn inner(cert: &Certificate) -> Option<Inner> {
    let tbs = der::read(&cert.tbs)?;
    let mut fields = der::children(tbs.content)?;
    if fields.first()?.tag == 0xa0 {
        fields.remove(0);
    }
    let times = der::children(fields.get(3)?.content)?;
    let kind = |i: usize| match times.get(i).map(|t| t.tag) {
        Some(der::GENERALIZED_TIME) => "GeneralizedTime",
        _ => "UTCTime",
    };
    let key = der::children(fields.get(5)?.content)?;
    let algorithm = algorithm_of(key.first()?);
    let unique = |number: u32| {
        let found = fields.iter().find(|f| f.class == 2 && f.number == number);
        match found.and_then(|f| f.content.get(1..)) {
            Some(bits) if !bits.is_empty() => json!(der::hex(bits)),
            _ => Json::Null,
        }
    };
    Some(Inner {
        signature: algorithm_of(fields.get(1)?),
        not_before: kind(0),
        not_after: kind(1),
        spki_oid: algorithm["oid"].as_str().unwrap_or_default().to_string(),
        spki_algorithm: algorithm,
        public_key: key.get(1)?.content.get(1..)?.to_vec(),
        issuer_id: unique(1),
        subject_id: unique(2),
    })
}

/// `describe(pem)`: the certificate whole, its fields in ASN.1's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(pem: &str, now: DateTime<Utc>) -> PkiResult<Json> {
    let cert = Certificate::from_pem(pem)?;
    let said = describe_certificate(&cert)?;
    let unread = || PkiError::new("the certificate's fields do not parse");
    let part = inner(&cert).ok_or_else(unread)?;
    let outer = der::read(&cert.der)
        .and_then(|whole| {
            let top = der::children(whole.content)?;
            top.get(1).map(algorithm_of)
        })
        .ok_or_else(unread)?;
    // A composite is named by its registry: described by what imports of it,
    // it would be called by the half that is not post-quantum.
    let public_key = match pq_x509::alg_for_oid(&part.spki_oid) {
        Some(alg) => json!(pq_x509::label_for(alg.id)),
        None => said["publicKey"].clone(),
    };
    let extensions: Vec<Json> = said["extensions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|one| {
            let oid = one["oid"].as_str().unwrap_or_default();
            let name = one["name"].as_str().unwrap_or_default();
            json!({
                "oid": oid,
                "name": if name == oid { "" } else { name },
                "label": extension_label(name, oid),
                "critical": one["critical"] == true,
                "value": one["value"],
                "text": value_text(&one["value"]),
                "parseError": one.get("parseError").cloned()
                    .unwrap_or(Json::Null),
            })
        })
        .collect();
    let ca = extensions.iter().any(|one| {
        one["name"] == "basicConstraints" && one["value"]["ca"] == true
    });
    let serial = der::hex(&cert.serial);
    let left = (cert.not_after - now).num_milliseconds();
    let (key, signed) = (&part.public_key, &cert.signature);
    let mut tbs = Map::new();
    for (name, value) in [
        (
            "version",
            json!({ "value": cert.version + 1, "encoded": cert.version }),
        ),
        (
            "serialNumber",
            json!({ "hex": serial, "decimal": decimal(&serial),
                    "octets": cert.serial.len() }),
        ),
        ("signature", part.signature.clone()),
        ("issuer", name_of(&cert.issuer_der)),
        (
            "validity",
            json!({
                "notBefore": { "iso": time::iso(&cert.not_before),
                               "type": part.not_before },
                "notAfter": { "iso": time::iso(&cert.not_after),
                              "type": part.not_after },
            }),
        ),
        ("subject", name_of(&cert.subject_der)),
        (
            "subjectPublicKeyInfo",
            json!({
                "algorithm": {
                    "oid": part.spki_oid,
                    "name": said["publicKeyAlgorithm"],
                    "parameters": part.spki_algorithm["parameters"],
                },
                "description": public_key,
                "key": key_facts(&cert.spki),
                "publicKeyOctets": key.len(),
                "publicKeyHex": der::hex(key),
                "spkiSha256": openssl::base64::encode_block(&sha256(&cert.spki)),
            }),
        ),
        ("issuerUniqueID", part.issuer_id),
        ("subjectUniqueID", part.subject_id),
        ("extensions", json!(extensions)),
    ] {
        tbs.insert(name.into(), value);
    }
    let agree = part.signature["oid"] == outer["oid"]
        && part.signature["parameters"] == outer["parameters"];
    Ok(json!({
        "fingerprint": fingerprint_of(&cert.der),
        "pem": format!("{}\n", pem.trim_end()),
        "summary": {
            "subject": said["subject"],
            "issuer": said["issuer"],
            "serialHex": serial,
            "notBefore": said["notBefore"],
            "notAfter": said["notAfter"],
            "expired": cert.not_after < now,
            "notYetValid": cert.not_before > now,
            "daysRemaining": left.div_euclid(86_400_000),
            "publicKey": public_key,
            "signatureAlgorithm": said["signatureAlgorithm"],
            "selfIssued": said["subject"] == said["issuer"],
            "ca": ca,
            "extensionCount": extensions.len(),
        },
        "fingerprints": said["fingerprints"],
        "fields": {
            "tbsCertificate": tbs,
            "signatureAlgorithm": outer,
            // RFC 5280 section 4.1.1.2: they MUST be the same.
            "signatureAlgorithmsAgree": agree,
            "signatureValue": {
                "octets": signed.len(), "hex": der::hex(signed),
            },
        },
    }))
}

/// How a walk ended: `complete` at a certificate that signed itself.
struct Path {
    pems: Vec<String>,
    status: &'static str,
    reason: String,
}

/// One certificate a path may use.
struct Link {
    pem: String,
    fingerprint: String,
    subject: String,
    issuer: String,
}

fn link_of(pem: &str) -> PkiResult<Link> {
    let cert = Certificate::from_pem(pem)?;
    Ok(Link {
        pem: pem.to_string(),
        fingerprint: fingerprint_of(&cert.der),
        subject: cert.subject(),
        issuer: cert.issuer(),
    })
}

fn signed_by(child: &str, parent: &str, now: DateTime<Utc>) -> bool {
    verify_chain_at(&[child, parent], now)
        .is_ok_and(|links| links[0]["signatureValid"] == true)
}

/// `pathFor()`.
fn path_for(
    pem: &str,
    candidates: &[String],
    now: DateTime<Utc>,
) -> PkiResult<Path> {
    let mut seen = HashSet::new();
    let pool: Vec<Link> = candidates
        .iter()
        .filter_map(|one| link_of(one).ok())
        .filter(|one| seen.insert(one.fingerprint.clone()))
        .collect();
    let mut current = link_of(pem)?;
    let mut walked = HashSet::from([current.fingerprint.clone()]);
    let mut pems = vec![pem.to_string()];
    let ended = |pems, status, reason| {
        Ok(Path {
            pems,
            status,
            reason,
        })
    };
    loop {
        if current.subject == current.issuer
            && signed_by(&current.pem, &current.pem, now)
        {
            return ended(pems, "complete", String::new());
        }
        if pems.len() >= MAX_PATH {
            let why = format!(
                "The walk passed {MAX_PATH} certificates without reaching \
                 one that signed itself, which only a loop produces."
            );
            return ended(pems, "too-deep", why);
        }
        let named: Vec<&Link> = pool
            .iter()
            .filter(|one| one.subject == current.issuer)
            .filter(|one| !walked.contains(&one.fingerprint))
            .collect();
        if named.is_empty() {
            let why = format!(
                "No certificate this service holds is named \"{}\", so the \
                 path stops at \"{}\".",
                current.issuer, current.subject
            );
            return ended(pems, "incomplete", why);
        }
        let above = named
            .iter()
            .find(|one| signed_by(&current.pem, &one.pem, now));
        let Some(above) = above else {
            let why = format!(
                "{} certificate(s) held here are named \"{}\" and none of \
                 their keys verifies the signature on \"{}\" — the issuer \
                 was replaced by one with the same name.",
                named.len(),
                current.issuer,
                current.subject
            );
            return ended(pems, "unverified", why);
        };
        walked.insert(above.fingerprint.clone());
        pems.push(above.pem.clone());
        current = link_of(&above.pem)?;
    }
}

/// `detailsFor()`: a certificate and its chain. `anchors` says, by
/// fingerprint, what a self-signed certificate is to this service.
#[tracing::instrument(level = "debug", skip_all)]
pub fn details_for(
    pem: &str,
    candidates: &[String],
    anchors: &HashMap<String, String>,
    now: DateTime<Utc>,
) -> PkiResult<Json> {
    let built = path_for(pem, candidates, now)?;
    let pems: Vec<&str> = built.pems.iter().map(String::as_str).collect();
    let links = verify_chain_at(&pems, now)?;
    let complete = built.status == "complete";
    let mut chain = Vec::new();
    let mut trusted = complete;
    for (i, pem) in pems.iter().enumerate() {
        let (link, last) = (&links[i], i + 1 == pems.len());
        let ends = last && complete;
        // A link is signed by the next; the last by itself, where the walk
        // ended there.
        let above = links.get(i + 1).or(ends.then_some(link));
        let may_certify =
            above.map(|up| key_usage_permits(&up["keyUsage"], "keyCertSign"));
        let described = describe(pem, now)?;
        let fingerprint = described["fingerprint"].clone();
        let anchor = ends
            .then(|| anchors.get(fingerprint.as_str().unwrap_or_default()))
            .flatten();
        let valid = above.map(|_| link["signatureValid"] == true);
        trusted &= valid != Some(false)
            && link["expired"] != true
            && link["notYetValid"] != true
            && may_certify != Some(false)
            && (!last || anchor.is_some());
        chain.push(json!({
            "position": i,
            "fingerprint": fingerprint,
            "subject": link["subject"],
            "issuer": link["issuer"],
            "role": match i {
                0 => "the certificate",
                _ if ends => "trust anchor",
                _ => "intermediate",
            },
            "signatureValid": valid,
            "signedBy": above.map(|up| up["subject"].clone()),
            "expired": link["expired"] == true,
            "notYetValid": link["notYetValid"] == true,
            "issuerMayCertify": may_certify,
            "anchor": anchor,
            "certificate": described,
        }));
    }
    Ok(json!({
        "fingerprint": chain[0]["fingerprint"],
        "certificate": chain[0]["certificate"],
        "chain": chain,
        "chainStatus": built.status,
        "chainReason": built.reason,
        "chainTrusted": trusted,
    }))
}

/// `fromRegistry()`: a post-quantum algorithm as a page marks it.
fn marked(alg: &pq_x509::Alg) -> Json {
    let family = alg.family.name();
    if let Some(composite) = alg.composite {
        let classical = match composite.trad {
            Trad::Rsa { bits, pss, .. } => {
                format!("RSA-{bits}{}", if pss { "-PSS" } else { "" })
            }
            Trad::Ec { curve, .. } => format!("ECDSA {curve}"),
            Trad::Ed { ed448: true } => "Ed448".to_string(),
            Trad::Ed { ed448: false } => "Ed25519".to_string(),
        };
        return json!({
            "kind": "composite", "algorithm": alg.id,
            "label": format!("{} + {classical}", composite.mldsa),
            "family": family,
            "standard": "draft-ietf-lamps-pq-composite-sigs",
        });
    }
    json!({
        "kind": if alg.usage == Use::Kem { "kem" } else { "pq" },
        "algorithm": alg.id, "label": alg.name, "family": family,
        "standard": match family {
            "ML-DSA" => "FIPS 204",
            "SLH-DSA" => "FIPS 205",
            "ML-KEM" => "FIPS 203",
            _ => "",
        },
    })
}

/// `ofAlgorithm()` of a key algorithm this service names: null for a
/// classical one.
#[tracing::instrument(level = "debug")]
pub fn pqc_of_algorithm(name: &str) -> Json {
    pq_x509::alg(name).map_or(Json::Null, marked)
}

/// `ofSignature()`: the post-quantum algorithm an issuer signed a
/// certificate with; null for a classical one, and for a certificate that
/// does not parse.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pqc_of_signature(pem: &str) -> Json {
    keys::pem_to_der(pem)
        .ok()
        .and_then(|der| {
            let all = der::children(der::read(&der)?.content)?;
            let algorithm = der::children(all.get(1)?.content)?;
            pq_x509::alg_for_oid(&der::oid_string(algorithm.first()?.content)?)
        })
        .map_or(Json::Null, marked)
}

/// `ofCertificate()`: the post-quantum key of a certificate, or the
/// alternative one beside a classical key; null for neither, and for one
/// that does not parse.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pqc_of(pem: &str) -> Json {
    let Some(cert) = keys::pem_to_der(pem)
        .ok()
        .and_then(|der| Certificate::from_der(&der).ok())
    else {
        return Json::Null;
    };
    let algorithm = |spki: &[u8]| {
        let parts = der::children(der::read(spki)?.content)?;
        let oid = der::children(parts.first()?.content)?;
        pq_x509::alg_for_oid(&der::oid_string(oid.first()?.content)?)
    };
    if let Some(alg) = algorithm(&cert.spki) {
        return marked(alg);
    }
    let beside = cert.extension(ALT_PUBLIC_KEY);
    let Some(alg) = beside.and_then(|one| algorithm(&one.value)) else {
        return Json::Null;
    };
    let mut out = marked(alg);
    let text = |out: &Json, name: &str| {
        out[name].as_str().unwrap_or_default().to_string()
    };
    out["kind"] = json!("hybrid");
    out["label"] = json!(format!("alternative {} key", text(&out, "label")));
    out["standard"] = json!(format!(
        "X.509 (2019) clause 9.8, {}",
        text(&out, "standard")
    ));
    out
}
