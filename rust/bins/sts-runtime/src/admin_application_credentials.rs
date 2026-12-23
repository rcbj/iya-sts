// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `credentials` member of `GET /admin-api/applications?application=`
//! (`admin_views.ts`'s `applicationCredentialsState().json`): the client
//! secrets by id and expiry, the managed key pair of each assertion
//! profile, and the message-signing certificates. Never a secret, and never
//! a private key: whether one is held is all that is said.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value as Json};
use sts_crypto::jws_alg::Hash;
use sts_enroll::holder_certificates::Kind;
use sts_pki::listener::split_pem_certificates;
use sts_pki::path::entry::name_lines;
use sts_pki::x509::keys::pem_to_der;
use sts_pki::x509::read::Certificate;
use sts_registers::applications::write::KEY_SOURCES;
use sts_registers::applications::ApplicationRegistry;

/// `KEY_PAIR_ATTRIBUTES[purpose]`, with the purpose's label.
struct Purpose {
    id: &'static str,
    label: &'static str,
    issuer: &'static str,
    certificate: &'static str,
    chain: &'static str,
    private_key: &'static str,
    handle: &'static str,
    handle_label: &'static str,
    expires: &'static str,
    source: &'static str,
    jwks: &'static str,
    registered: &'static str,
}

const PURPOSES: [Purpose; 2] = [
    Purpose {
        id: "jwt",
        label: "RFC 7523 — a JWT assertion",
        issuer: "oauthAssertionIssuer",
        certificate: "oauthAssertionCertificate",
        chain: "oauthAssertionCertificateChain",
        private_key: "oauthAssertionPrivateKey",
        handle: "oauthAssertionKid",
        handle_label: "kid",
        expires: "oauthAssertionExpiresAt",
        source: "oauthAssertionKeySource",
        jwks: "oauthAssertionJwks",
        registered: "oauthJwks",
    },
    Purpose {
        id: "saml",
        label: "RFC 7522 — a SAML 2.0 assertion",
        issuer: "oauthSamlAssertionIssuer",
        certificate: "oauthSamlAssertionCertificate",
        chain: "oauthSamlAssertionCertificateChain",
        private_key: "oauthSamlAssertionPrivateKey",
        handle: "oauthSamlAssertionThumbprint",
        handle_label: "thumbprint",
        expires: "oauthSamlAssertionExpiresAt",
        source: "oauthSamlAssertionKeySource",
        jwks: "",
        registered: "oauthSamlAssertionSigningCertificate",
    },
];

/// A field's values as text, empty ones left out.
fn values(fields: &Json, name: &str) -> Vec<String> {
    let text = |one: &Json| match one {
        Json::Null => String::new(),
        Json::String(one) => one.clone(),
        other => other.to_string(),
    };
    let all = match &fields[name] {
        Json::Array(all) => all.iter().map(text).collect(),
        one => vec![text(one)],
    };
    all.into_iter().filter(|one| !one.is_empty()).collect()
}

/// `certificateSummary()`: one that does not parse says so, because an
/// attribute written over LDAP may hold anything.
fn certificate_summary(pem: &str) -> Json {
    let read = pem_to_der(pem).map_err(|e| e.to_string()).and_then(|der| {
        let cert = Certificate::from_der(&der).map_err(|e| e.to_string())?;
        let facts = sts_pki::fields::certificate_facts(&der)?;
        Ok((cert, facts, der))
    });
    let (cert, facts, der) = match read {
        Ok(read) => read,
        Err(why) => return json!({ "unreadable": why }),
    };
    let at = |t: &DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Millis, true);
    let subject = name_lines(&cert.subject_der).join(", ");
    let issuer = name_lines(&cert.issuer_der).join(", ");
    json!({
        "selfSigned": subject == issuer,
        "subject": subject,
        "issuer": issuer,
        "serialHex": facts.serial_hex,
        "notBefore": at(&cert.not_before),
        "notAfter": at(&cert.not_after),
        "expired": cert.not_after < Utc::now(),
        "keyType": facts.key_alg,
        "thumbprint": URL_SAFE_NO_PAD.encode(Hash::Sha256.digest(&der)),
    })
}

/// `pki.PURPOSES`' label of one.
// Hot path: one row of a table.
pub(super) fn purpose_label(id: &str) -> &'static str {
    PURPOSES.iter().find(|p| p.id == id).map_or("", |p| p.label)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn summaries(pem: &str) -> Vec<Json> {
    let all = split_pem_certificates(pem);
    all.iter().map(|one| certificate_summary(one)).collect()
}

/// `registeredJwksKeys()`: the keys a party registered itself.
fn registered_keys(held: &str) -> (Vec<Json>, String) {
    if held.is_empty() {
        return (Vec::new(), String::new());
    }
    let doc: Json = match serde_json::from_str(held) {
        Ok(doc) => doc,
        Err(e) => return (Vec::new(), format!("not valid JSON: {e}")),
    };
    let keys = doc["keys"].as_array().into_iter().flatten().map(|jwk| {
        let member = |name: &str| jwk[name].as_str().unwrap_or_default();
        let certificate = jwk["x5c"][0].as_str().map(|der| {
            certificate_summary(&format!(
                "-----BEGIN CERTIFICATE-----\n{der}\n-----END \
                 CERTIFICATE-----"
            ))
        });
        json!({
            "kid": member("kid"), "kty": member("kty"),
            "alg": member("alg"), "use": member("use"),
            "certificate": certificate,
        })
    });
    (keys.collect(), String::new())
}

fn key_pair(purpose: &Purpose, fields: &Json) -> Json {
    let one = |name: &str| values(fields, name).join("\n");
    let certificate = one(purpose.certificate);
    let private_key = !one(purpose.private_key).is_empty();
    let source = match one(purpose.source) {
        recorded if !recorded.is_empty() => recorded,
        _ if private_key => "issued".to_string(),
        _ if !certificate.is_empty() => "unrecorded".to_string(),
        _ => String::new(),
    };
    let own = one(purpose.registered);
    let mut registered = json!({ "attribute": purpose.registered });
    if purpose.id == "jwt" {
        let (keys, problem) = registered_keys(&own);
        registered["keys"] = json!(keys);
        registered["problem"] = json!(problem);
    } else {
        let certificates = summaries(&own);
        let none = !own.is_empty() && certificates.is_empty();
        registered["certificates"] = json!(certificates);
        registered["problem"] = json!(if none {
            "it holds no PEM certificate block"
        } else {
            ""
        });
    }
    json!({
        "purpose": purpose.id,
        "label": purpose.label,
        "held": private_key || !certificate.is_empty(),
        "source": source,
        "privateKeyHeld": private_key,
        "certificate": match certificate.as_str() {
            "" => Json::Null,
            pem => certificate_summary(pem),
        },
        "chain": summaries(&one(purpose.chain)),
        "handle": one(purpose.handle),
        "handleLabel": purpose.handle_label,
        "issuers": values(fields, purpose.issuer),
        "attributes": {
            "issuer": purpose.issuer,
            "certificate": purpose.certificate,
            "chain": purpose.chain,
            "privateKey": purpose.private_key,
            "handle": purpose.handle,
            "handleLabel": purpose.handle_label,
            "expires": purpose.expires,
            "source": purpose.source,
            "jwks": purpose.jwks,
            "registered": purpose.registered,
        },
        "registered": registered,
    })
}

/// `certificate_subject.MEMBERS`: the subject a `tls_client_auth` client
/// registers, one of these.
const SUBJECTS: [(&str, &str, &str); 5] = [
    (
        "tls_client_auth_subject_dn",
        "oauthTlsClientAuthSubjectDn",
        "Subject DN",
    ),
    (
        "tls_client_auth_san_dns",
        "oauthTlsClientAuthSanDns",
        "SAN dNSName",
    ),
    (
        "tls_client_auth_san_uri",
        "oauthTlsClientAuthSanUri",
        "SAN uniformResourceIdentifier",
    ),
    (
        "tls_client_auth_san_ip",
        "oauthTlsClientAuthSanIp",
        "SAN iPAddress",
    ),
    (
        "tls_client_auth_san_email",
        "oauthTlsClientAuthSanEmail",
        "SAN rfc822Name",
    ),
];

/// `applicationMtlsState()` beside the certificates issued: how the
/// application authenticates with one, and whether its tokens are bound.
fn merge_mtls(out: &mut Json, fields: &Json, ca_available: bool) {
    const BOUND: &str = "oauthTlsClientCertificateBoundAccessTokens";
    let one = |name: &str| values(fields, name).join("\n");
    let methods = values(fields, "oauthTokenEndpointAuthMethod");
    let methods: Vec<&str> = methods
        .iter()
        .flat_map(|one| one.split('\n'))
        .filter(|one| !one.is_empty())
        .collect();
    let certificate = methods.iter().find(|one| {
        matches!(**one, "tls_client_auth" | "self_signed_tls_client_auth")
    });
    let subjects = SUBJECTS.map(|(member, attribute, label)| {
        json!({ "member": member, "attribute": attribute, "label": label,
                "value": one(attribute) })
    });
    let registered: Vec<&Json> = subjects
        .iter()
        .filter(|one| one["value"] != json!(""))
        .map(|one| &one["member"])
        .collect();
    let bound = one(BOUND).eq_ignore_ascii_case("true");
    out["authMethod"] = match certificate {
        Some(one) => json!(one),
        None => json!(methods.join(", ")),
    };
    out["certificateMethod"] = json!(certificate.is_some());
    out["registeredSubject"] = json!(registered);
    out["subjects"] = json!(subjects);
    out["boundTokensAttribute"] = json!(BOUND);
    out["boundTokens"] = json!(bound);
    // The management API's tokens are issued and taken only bound to the
    // certificate then.
    out["adminApiBound"] = json!(certificate.is_some() || bound);
    out["selfSignedThumbprint"] =
        json!(one("oauthTlsClientCertificateThumbprint"));
    // The listener asks every client for a certificate.
    out["bindingAvailable"] = json!(true);
    out["caAvailable"] = json!(ca_available);
}

/// The section, of an application's own view.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn state(
    apps: &ApplicationRegistry,
    enroll: Option<&sts_enroll::wiring::Families>,
    ca_available: bool,
    max_secrets: i64,
    row: &Json,
) -> Json {
    let fields = &row["fields"];
    let of_record = fields.as_object().cloned().unwrap_or_default();
    let secrets = apps.client_secret_summaries_of(&of_record, None);
    let declared = values(row, "allowedProtocols");
    let speaks = |family: &str| declared.iter().any(|one| one == family);
    let methods = values(fields, "oauthTokenEndpointAuthMethod");
    let methods = methods
        .iter()
        .flat_map(|one| one.split('\n'))
        .filter(|one| !one.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = json!({
        "clientSecret": {
            "held": !secrets.is_empty(),
            "authMethod": methods,
            "registered": row["registered"] == json!(true),
            "registrationAccessTokenHeld":
                !values(fields, "appRegistrationAccessToken").is_empty(),
            "expiresAt": apps.secret_expiry_of(&of_record),
            "secrets": secrets,
            "max": max_secrets.max(1),
        },
        "keyPairs": PURPOSES
            .iter()
            .map(|purpose| key_pair(purpose, fields))
            .collect::<Vec<_>>(),
        "caAvailable": ca_available,
        "oauthDeclared": speaks("oauth2") || speaks("oidc"),
        "sources": KEY_SOURCES,
        "wstrustDecryption":
            crate::family_ws_trust::decryption_admin::state_of(
                apps,
                ca_available,
                row["identifier"].as_str().unwrap_or_default(),
            ),
    });
    if let Some(enroll) = enroll {
        let holder = row["identifier"].as_str().unwrap_or_default();
        let mut mtls = enroll.tls_client.standing(Kind::Application, holder);
        merge_mtls(&mut mtls, fields, ca_available);
        // The view says whose page it is; only a person's repeats it.
        if let Some(members) = mtls.as_object_mut() {
            for repeated in ["ok", "kind", "holder"] {
                members.remove(repeated);
            }
        }
        out["mtls"] = mtls;
        let mut held =
            enroll.message_signing.standing(Kind::Application, holder);
        held["wstrustDeclared"] = json!(speaks("wstrust"));
        held["caAvailable"] = json!(ca_available);
        out["signing"] = held;
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_key_pair_is_told_by_what_the_entry_holds() {
        let jwt = |fields: Json| key_pair(&PURPOSES[0], &fields);
        let none = jwt(json!({}));
        assert_eq!(none["held"], false);
        assert_eq!(none["source"], "");
        assert_eq!(none["certificate"], Json::Null);
        let issued = jwt(json!({ "oauthAssertionPrivateKey": "a-key",
                                 "oauthAssertionKid": "k-one" }));
        assert_eq!(issued["source"], "issued");
        assert_eq!(issued["handle"], "k-one");
        assert!(!issued.to_string().contains("a-key"));
        let written = jwt(json!({ "oauthAssertionCertificate": "nothing" }));
        assert_eq!(written["source"], "unrecorded");
        assert!(written["certificate"]["unreadable"].is_string());
    }

    #[test]
    fn a_registered_key_that_is_not_one_says_so() {
        let held = json!({ "oauthJwks": "{\"keys\":[{\"kid\":\"k-one\"}]}" });
        let read = key_pair(&PURPOSES[0], &held);
        assert_eq!(read["registered"]["keys"][0]["kid"], "k-one");
        let held = json!({ "oauthJwks": "not json",
                           "oauthSamlAssertionSigningCertificate": "x" });
        let read = key_pair(&PURPOSES[0], &held);
        let why = read["registered"]["problem"].as_str().unwrap();
        assert!(why.starts_with("not valid JSON"), "{why}");
        let read = key_pair(&PURPOSES[1], &held);
        let why = read["registered"]["problem"].as_str().unwrap();
        assert!(why.contains("no PEM"), "{why}");
    }
}
