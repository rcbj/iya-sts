// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEYS A RELATIONSHIP HOLDS (`federation_encryption.ts`,
//! `federation_client_certificate.ts`), and the documents a partner reads
//! them from: the rows as the entry keeps them, when one is due, and the
//! metadata. What issues a certificate and what seals a key are the
//! caller's. No private key is in anything a view answers.

use serde_json::{json, Value as Json};
use sts_core::time::iso;
use sts_crypto::xmlenc::BLOCK_CIPHERS;
use sts_crypto::{secrets, CryptoResult};
use sts_registers::js;
use sts_saml::assertion::x509_data_xml;
use sts_xml::dom::escape_attr;

use super::asks;
use super::encryption::ROW_VERSION;
use super::fapi::Profile;
use crate::record::Record;
use crate::rules::{self, Facts};
use crate::secrets::pem_of;

/// What a client certificate's private key is sealed under.
pub const CLIENT_SEAL_LABEL: &str = "federation-client-certificate";
/// The attribute of the encryption keys, and of the client certificate.
pub const ENCRYPTION_KEY: &str = "fedEncryptionKey";
pub const CLIENT_CERTIFICATE: &str = "fedClientCertificate";

const DAY_MS: f64 = 86_400_000.0;

const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11: &str = "http://www.w3.org/2009/xmlenc11#";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAMLP11: &str = "urn:oasis:names:tc:SAML:1.0:protocol";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const FED: &str = "http://docs.oasis-open.org/wsfed/federation/200706";

/// `jwkThumbprint(jwk, { truncate: 16 })` (RFC 7638; RFC 9964 for an AKP
/// key).
#[tracing::instrument(level = "debug", skip_all)]
pub fn short_thumbprint(jwk: &Json) -> CryptoResult<String> {
    let members: &[&str] = match jwk["kty"].as_str() {
        Some("RSA") => &["e", "kty", "n"],
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("OKP") => &["crv", "kty", "x"],
        _ => &["alg", "kty", "pub"],
    };
    let of = |name: &&str| format!("\"{name}\":{}", jwk[*name]);
    let all: Vec<String> = members.iter().map(of).collect();
    let digest = secrets::credential_digest(&format!("{{{}}}", all.join(",")))?;
    Ok(digest.chars().take(16).collect())
}

fn instant(row: &Json, name: &str) -> f64 {
    let text = row[name].as_str().unwrap_or("");
    super::assertion::instant(text).unwrap_or(0) as f64
}

fn text(row: &Json, name: &str) -> String {
    js::or_empty(row.get(name))
}

// ---------------------------------------------------------------------------
// The encryption key.
// ---------------------------------------------------------------------------

/// Why a relationship holds no encryption key (`STS-FED-0144`), or `None`
/// where it does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decrypts_nothing(id: &str, record: Option<&Record>) -> Option<String> {
    let Some(record) = record else {
        return Some(format!(
            "There is no federation relationship called \"{id}\"."
        ));
    };
    if record.encrypts() {
        return None;
    }
    let why = if record.is_relying() {
        format!(
            "a {} relationship: SAML 1.1 has no encryption construct and a \
             plain OAuth 2.0 relationship reads no ID Token",
            record.protocol()
        )
    } else {
        "an identity-provider-side relationship, which decrypts nothing"
            .to_string()
    };
    Some(format!("\"{id}\" is {why}, so it holds no encryption key."))
}

/// `store()`'s rows: the new key current, and the one it replaces still
/// decrypting for `grace_ms`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rotated(
    record: &Record,
    mut fresh: Json,
    now_ms: f64,
    grace_ms: f64,
) -> Vec<Json> {
    fresh["v"] = json!(ROW_VERSION as u32);
    fresh["state"] = json!("current");
    fresh["createdAt"] = json!(now_ms as i64);
    let mut out = vec![fresh];
    for mut row in rules::encryption_keys(record) {
        if row["state"] == "current" && grace_ms > 0.0 {
            row["state"] = json!("previous");
            row["retiresAt"] = json!((now_ms + grace_ms) as i64);
            out.push(row);
        }
    }
    out
}

/// `retireDue()`: the rows without those past their grace, where there is
/// one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn retired(record: &Record, now_ms: f64) -> Option<Vec<Json>> {
    let rows = rules::encryption_keys(record);
    let before = rows.len();
    let kept: Vec<Json> = rows
        .into_iter()
        .filter(|row| {
            row["state"] != "previous"
                || row["retiresAt"].as_f64().unwrap_or(0.0) > now_ms
        })
        .collect();
    (kept.len() < before).then_some(kept)
}

/// The rows onto the record, one JSON text each.
#[tracing::instrument(level = "debug", skip_all)]
pub fn write_keys(record: &mut Record, rows: &[Json]) {
    let all = rows.iter().map(Json::to_string).collect();
    record.set_list(ENCRYPTION_KEY, all);
}

/// `publicJwkOf(record)`: what `/federation/jwks/{id}` publishes.
#[tracing::instrument(level = "debug", skip_all)]
pub fn public_jwk(record: &Record) -> Option<Json> {
    let row = rules::current_encryption_key(record)?;
    let mut jwk = row.get("publicJwk").filter(|j| j.is_object())?.clone();
    // Whatever was written with it, a private half is not published.
    if let Some(all) = jwk.as_object_mut() {
        for name in ["d", "p", "q", "dp", "dq", "qi", "priv", "k"] {
            all.shift_remove(name);
        }
    }
    jwk["kid"] = row["kid"].clone();
    jwk["use"] = json!("enc");
    jwk["alg"] = json!(rules::encryption_policy(record).management);
    Some(jwk)
}

fn list(row: &Json, name: &str) -> Vec<String> {
    let all = row[name].as_array().into_iter().flatten();
    all.map(js::string).collect()
}

/// `keyDescriptorOf(record)`: the current key as metadata names one, with
/// the algorithms the relationship accepts; '' for none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_descriptor(record: &Record) -> String {
    let Some(row) = rules::current_encryption_key(record) else {
        return String::new();
    };
    let policy = rules::encryption_policy(record);
    let cipher = BLOCK_CIPHERS.iter().find(|c| c.name == policy.content);
    let content = cipher.map_or("", |c| c.uri);
    let methods = if policy.management == "rsa-oaep" {
        format!(
            "<md:EncryptionMethod Algorithm=\"{XENC11}rsa-oaep\">\
             <ds:DigestMethod Algorithm=\"{XENC}sha256\"/>\
             <xenc11:MGF xmlns:xenc11=\"{XENC11}\" \
             Algorithm=\"{XENC11}mgf1sha256\"/></md:EncryptionMethod>"
        )
    } else {
        format!(
            "<md:EncryptionMethod Algorithm=\"{XENC11}ECDH-ES\"/>\
             <md:EncryptionMethod Algorithm=\"{XENC}kw-aes256\"/>"
        )
    };
    format!(
        "<md:KeyDescriptor use=\"encryption\"><ds:KeyInfo \
         xmlns:ds=\"{DS}\"><ds:KeyName>{}</ds:KeyName>{}</ds:KeyInfo>\
         <md:EncryptionMethod Algorithm=\"{content}\"/>{methods}\
         </md:KeyDescriptor>",
        escape_attr(&text(&row, "kid")),
        x509_data_xml(&text(&row, "certificate"), &list(&row, "chain")),
    )
}

/// `viewOf(record)` of the encryption, for the relationship's page.
#[tracing::instrument(level = "debug", skip_all)]
pub fn encryption_view(
    facts: &dyn Facts,
    record: &Record,
    now_ms: f64,
) -> Option<Json> {
    if !record.encrypts() {
        return None;
    }
    let current = rules::current_encryption_key(record);
    let current = current.unwrap_or(Json::Null);
    let certificate = text(&current, "certificate");
    let policy = rules::encryption_policy(record);
    let keys: Vec<Json> = rules::encryption_keys(record)
        .iter()
        .map(|row| {
            let ends = row["retiresAt"].as_f64().unwrap_or(0.0);
            json!({
                "kid": row["kid"], "keyType": row["keyType"],
                "state": row["state"], "notAfter": row["notAfter"],
                "createdAt": row["createdAt"], "retiresAt": row["retiresAt"],
                "decrypts": row["state"] == "current" || ends > now_ms,
                "sealed": js::truthy(&row["sealed"]),
            })
        })
        .collect();
    Some(json!({
        "policy": {
            "family": if policy.jose { "jose" } else { "xml" },
            "keyType": policy.key_type,
            "management": policy.management,
            "content": policy.content,
        },
        "required": rules::encryption_required(facts, record),
        "allowUnencrypted": record.on("fedAllowUnencrypted", false),
        "graceS": facts.setting("federation.encryptionKeyGraceS"),
        "current": text(&current, "kid"),
        "certificatePem": match certificate.as_str() {
            "" => String::new(),
            body => pem_of("CERTIFICATE", body),
        },
        "jwk": match record.protocol() {
            "oidc" => public_jwk(record),
            _ => None,
        },
        "keys": keys,
    }))
}

// ---------------------------------------------------------------------------
// The client certificate.
// ---------------------------------------------------------------------------

/// `needed(record)`: only a FAPI 1.0 Advanced relationship presents one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn presents_certificate(record: &Record) -> bool {
    record.is_relying() && Profile::of(record) == Some(Profile::Advanced)
}

/// `clientCertificateOf(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_certificate(record: &Record) -> Option<Json> {
    let held = record.trimmed(CLIENT_CERTIFICATE);
    if held.is_empty() {
        return None;
    }
    let row: Json = match serde_json::from_str(held) {
        Ok(row) => row,
        Err(e) => {
            tracing::warn!(
                "federation: {} holds a fedClientCertificate value that is \
                 not JSON, and it is ignored: {e}",
                record.id()
            );
            return None;
        }
    };
    let has = |name: &str| row.get(name).is_some_and(js::truthy);
    (has("certificate") && has("privateKey")).then_some(row)
}

/// `currentOf(record, now)`: one of this format that has not ended.
#[tracing::instrument(level = "debug", skip_all)]
pub fn usable_certificate(record: &Record, now_ms: f64) -> Option<Json> {
    client_certificate(record).filter(|row| {
        row["v"].as_f64() == Some(ROW_VERSION)
            && instant(row, "notAfter") > now_ms
    })
}

/// `due(record, now)`: there is none to use, or it ends within `days`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_is_due(record: &Record, now_ms: f64, days: f64) -> bool {
    usable_certificate(record, now_ms)
        .is_none_or(|row| instant(&row, "notAfter") - now_ms <= days * DAY_MS)
}

/// The leaf and its chain as PEM, for a TLS client to present.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_pems(row: &Json) -> Vec<String> {
    let mut all = vec![text(row, "certificate")];
    all.extend(list(row, "chain"));
    let all = all.iter().filter(|one| !one.is_empty());
    all.map(|one| pem_of("CERTIFICATE", one)).collect()
}

/// `viewOf(record)` of the client certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn certificate_view(facts: &dyn Facts, record: &Record) -> Option<Json> {
    if !presents_certificate(record) {
        return None;
    }
    let days = facts.setting("federation.clientCertificateRenewDays");
    let row = client_certificate(record);
    let held = row.is_some();
    let row = row.unwrap_or(Json::Null);
    let mut pems = if held {
        certificate_pems(&row)
    } else {
        Vec::new()
    };
    let leaf = if pems.is_empty() {
        String::new()
    } else {
        pems.remove(0)
    };
    let ends = instant(&row, "notAfter");
    let renews = ends - days.as_f64().unwrap_or(0.0) * DAY_MS;
    let renews = (ends > 0.0)
        .then_some(renews)
        .and_then(|at| chrono::DateTime::from_timestamp_millis(at as i64))
        .map(iso)
        .unwrap_or_default();
    Some(json!({
        "held": held,
        "tokenAuth": record.text("fedTokenAuth"),
        "renewDays": days,
        "certificatePem": leaf,
        "chainPem": pems,
        "subject": text(&row, "subject"),
        "x5tS256": text(&row, "x5tS256"),
        "serialHex": text(&row, "serialHex"),
        "notBefore": text(&row, "notBefore"),
        "notAfter": text(&row, "notAfter"),
        "renewsAt": renews,
        "sealed": js::truthy(&row["sealed"]),
    }))
}

// ---------------------------------------------------------------------------
// The metadata.
// ---------------------------------------------------------------------------

/// Whether a relationship publishes metadata.
#[tracing::instrument(level = "debug", skip_all)]
pub fn has_metadata(record: &Record) -> bool {
    record.is_relying()
        && matches!(record.protocol(), "saml2" | "saml11" | "wsfed")
}

fn entity(base: &str, record: &Record, role: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<md:EntityDescriptor \
         xmlns:md=\"{MD}\" xmlns:ds=\"{DS}\" entityID=\"{}\">{role}\
         </md:EntityDescriptor>",
        escape_attr(&asks::our_entity_id(base, record))
    )
}

/// `metadataEndpoint()`'s document. `signing` is the realm's XML signer as
/// a `ds:X509Data`, and `name_id_format` the setting's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn metadata(
    base: &str,
    record: &Record,
    signing: &str,
    name_id_format: &str,
) -> String {
    let acs = escape_attr(&asks::acs_url(base, record));
    if record.protocol() == "wsfed" {
        let at = format!(
            "<wsa:EndpointReference \
             xmlns:wsa=\"http://www.w3.org/2005/08/addressing\">\
             <wsa:Address>{acs}</wsa:Address></wsa:EndpointReference>"
        );
        let role = format!(
            "<md:RoleDescriptor \
             xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
             xmlns:fed=\"{FED}\" xsi:type=\"fed:ApplicationServiceType\" \
             protocolSupportEnumeration=\"{FED}\">{}\
             <fed:ApplicationServiceEndpoint>{at}\
             </fed:ApplicationServiceEndpoint>\
             <fed:PassiveRequestorEndpoint>{at}\
             </fed:PassiveRequestorEndpoint></md:RoleDescriptor>",
            key_descriptor(record)
        );
        return entity(base, record, &role);
    }
    let two = record.protocol() == "saml2";
    let (protocol, more) = if two {
        // On the bindings a sign-out of the partner's is accepted on. SAML
        // 1.1 has none.
        let slo = escape_attr(&asks::slo_url(base, record));
        let service = |binding: &str| {
            format!(
                "<md:SingleLogoutService Binding=\"{binding}\" \
                 Location=\"{slo}\"/>"
            )
        };
        let at = format!("{}{}", service(REDIRECT), service(POST));
        (SAMLP, format!("{}{at}", key_descriptor(record)))
    } else {
        (SAMLP11, String::new())
    };
    let role = format!(
        "<md:SPSSODescriptor AuthnRequestsSigned=\"{}\" \
         WantAssertionsSigned=\"true\" \
         protocolSupportEnumeration=\"{protocol}\"><md:KeyDescriptor \
         use=\"signing\"><ds:KeyInfo>{signing}</ds:KeyInfo>\
         </md:KeyDescriptor>{more}<md:NameIDFormat>{}\
         </md:NameIDFormat><md:AssertionConsumerService Binding=\"{POST}\" \
         Location=\"{acs}\" index=\"0\" isDefault=\"true\"/>\
         </md:SPSSODescriptor>",
        record.on("fedSignRequest", false),
        escape_attr(name_id_format)
    );
    entity(base, record, &role)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn of(more: Json) -> Record {
        let mut all = json!({
            "fedId": "p", "fedProtocol": "saml2",
            "fedRole": "service-provider",
        });
        for (name, value) in more.as_object().unwrap() {
            all[name] = value.clone();
        }
        Record::from_json(&all)
    }

    fn key(kid: &str) -> Json {
        json!({ "kid": kid, "certificate": "QUJD", "keyType": "rsa-3072",
                "publicJwk": { "kty": "RSA", "n": "x", "e": "AQAB",
                               "d": "secret" },
                "privateKey": "secret" })
    }

    #[test]
    fn a_key_that_was_replaced_decrypts_for_its_grace() {
        let mut record = of(json!({}));
        for (n, kid) in ["a", "b"].iter().enumerate() {
            let now = 1000.0 * n as f64;
            let rows = rotated(&record, key(kid), now, 5000.0);
            write_keys(&mut record, &rows);
        }
        let kids = |record: &Record, at: f64| -> Vec<String> {
            let all = super::super::encryption::usable_keys(record, at);
            all.iter().map(|row| text(row, "kid")).collect()
        };
        assert_eq!(kids(&record, 5999.0), ["b", "a"]);
        assert_eq!(kids(&record, 6000.0), ["b"]);
        assert_eq!(retired(&record, 5999.0), None);
        let left = retired(&record, 6000.0).unwrap();
        assert_eq!(left.len(), 1);
        // With no grace the old one is gone at once.
        let rows = rotated(&record, key("c"), 0.0, 0.0);
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn nothing_that_is_published_holds_a_private_key() {
        struct No;
        impl Facts for No {
            fn setting(&self, _: &str) -> Json {
                Json::Null
            }
            fn mode(&self, _: &str) -> bool {
                false
            }
        }
        let mut record = of(json!({ "fedProtocol": "oidc" }));
        let rows = rotated(&record, key("a"), 0.0, 0.0);
        write_keys(&mut record, &rows);
        let jwk = public_jwk(&record).unwrap();
        assert_eq!(jwk["use"], "enc");
        assert_eq!(jwk["kid"], "a");
        let view = encryption_view(&No, &record, 0.0).unwrap().to_string();
        assert!(!jwk.to_string().contains("secret"));
        assert!(!view.contains("secret"), "{view}");
        let mut record = of(json!({ "fedProtocol": "oidc",
                                    "fedFapi": "1-advanced" }));
        let row = json!({ "v": 1, "certificate": "QUJD", "chain": ["REVG"],
                          "privateKey": "secret",
                          "notAfter": "2030-01-01T00:00:00.000Z" });
        record.set(CLIENT_CERTIFICATE, row.to_string());
        let view = certificate_view(&No, &record).unwrap();
        assert!(!view.to_string().contains("secret"), "{view}");
        assert_eq!(view["held"], true);
        assert_eq!(view["chainPem"].as_array().unwrap().len(), 1);
        let ends = instant(&row, "notAfter");
        assert!(usable_certificate(&record, ends - 1.0).is_some());
        assert!(usable_certificate(&record, ends).is_none());
        assert!(certificate_is_due(&record, ends - DAY_MS, 1.0));
        assert!(!certificate_is_due(&record, ends - DAY_MS - 1.0, 1.0));
    }

    #[test]
    fn metadata_names_what_a_partner_is_to_use() {
        let mut record = of(json!({ "fedLocalEntityId": "urn:a&\"b" }));
        let rows = rotated(&record, key("a<b"), 0.0, 0.0);
        write_keys(&mut record, &rows);
        for (protocol, holds) in [
            ("saml2", vec!["SPSSODescriptor", "use=\"encryption\""]),
            ("saml11", vec!["SPSSODescriptor", "SAML:1.0:protocol"]),
            (
                "wsfed",
                vec!["ApplicationServiceType", "use=\"encryption\""],
            ),
        ] {
            record.set("fedProtocol", protocol);
            let xml = metadata("https://sts", &record, "<ds:X509Data/>", "n");
            assert!(sts_xml::dom::Document::parse(&xml).is_ok(), "{xml}");
            assert!(xml.contains("https://sts/federation/acs/p"), "{xml}");
            assert!(!xml.contains("a<b"), "{xml}");
            // SAML 2.0 alone has a sign-out to publish, on two bindings.
            let slo = xml.matches("<md:SingleLogoutService").count();
            assert_eq!(slo, if protocol == "saml2" { 2 } else { 0 }, "{xml}");
            for one in holds {
                assert!(xml.contains(one), "{protocol}: {one}");
            }
        }
        record.set("fedProtocol", "saml11");
        let xml = metadata("https://sts", &record, "", "n");
        assert!(!xml.contains("encryption"), "{xml}");
    }
}
