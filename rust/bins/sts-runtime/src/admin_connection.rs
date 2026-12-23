// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What certificate trust says of the client certificate a management
//! request's connection carried, for `GET /admin-api/tls-connection`
//! (`connectionView()`, #597). It reads: no session, no sighting.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_mgmt_api::tls_connection::{ConnectionReads, Presented};
use sts_pki::x509::read::{describe_certificate, Certificate};
use sts_tls::ConnectionFacts;
use sts_trust::revocation::presented::Handshake;
use sts_trust::revocation::Options;

use crate::trust::Trust;

pub(crate) struct Connections(pub Arc<Trust>);

/// `describeCertificate()`, as far as this certificate reader goes: the
/// key's size and curve and the names beside the subject are null.
fn described(der: &[u8]) -> Json {
    let Ok(cert) = Certificate::from_der(der) else {
        return Json::Null;
    };
    let all = describe_certificate(&cert).unwrap_or(Json::Null);
    let date = |at: &chrono::DateTime<chrono::Utc>| {
        at.format("%b %e %H:%M:%S %Y GMT").to_string()
    };
    let serial = all["serialHex"].as_str().unwrap_or("").to_uppercase();
    json!({
        "depth": 0,
        "subject": cert.subject(),
        "issuer": cert.issuer(),
        "serialNumber": serial,
        "validFrom": date(&cert.not_before),
        "validTo": date(&cert.not_after),
        "subjectAltName": null,
        "extendedKeyUsage": null,
        "keySize": null,
        "curve": null,
        "fingerprint256": all["fingerprints"]["sha256"],
        "pem": sts_pki::x509::keys::der_to_pem(der, "CERTIFICATE"),
    })
}

/// `revocationStatusOf()`: the verdict in a few words.
fn in_words(verdict: &Json) -> Json {
    let status = verdict["status"].as_str().unwrap_or("");
    let source = verdict["revoked"]["source"]
        .as_str()
        .or_else(|| verdict["links"][0]["source"].as_str())
        .filter(|_| status != "unchecked");
    json!({
        "status": status,
        "refused": verdict["refused"] == json!(true),
        "checked": verdict["checked"] == json!(true),
        "policy": verdict["policy"].as_str().unwrap_or(""),
        "source": source.unwrap_or(""),
    })
}

impl Connections {
    async fn read(&self, connection: ConnectionFacts) -> Option<Presented> {
        let trust = &self.0;
        let peer = trust.client_of(Some(connection.clone())).await?;
        let tls = connection.tls?;
        let (leaf, sent) = tls.peer_chain.split_first()?;
        let verified = tls.verified_chain.get(1..).unwrap_or_default();
        let chain = if verified.is_empty() { sent } else { verified };
        let held = trust.door.presented(&Handshake {
            leaf: leaf.clone(),
            chain: chain.to_vec(),
            authorized: tls.authorized,
            resumed: tls.resumed,
        })?;
        let asked = trust.door.revocation();
        let verdict = match asked.verdict_for(&held, &Options::default()).await
        {
            Ok(v) => serde_json::to_value(&v).unwrap_or(Json::Null),
            Err(fault) => {
                tracing::debug!("tls: no revocation verdict: {fault}");
                Json::Null
            }
        };
        let named = |v: &str| (!v.is_empty()).then(|| v.to_string());
        Some(Presented {
            certificate: described(leaf),
            thumbprint: peer.thumbprint(),
            identity: peer.issued.as_ref().map_or(Json::Null, |i| {
                json!({
                    "issuedHere": i.issued_here, "accepted": i.accepted,
                    "kind": named(&i.kind), "username": named(&i.username),
                    "realm": null, "why": named(&i.why),
                })
            }),
            revocation_status: if verdict.is_null() {
                Json::Null
            } else {
                in_words(&verdict)
            },
            revocation: verdict,
            refused_on_revocation: peer.revocation_refused.is_some(),
        })
    }
}

impl ConnectionReads for Connections {
    fn presented(
        &self,
        connection: ConnectionFacts,
    ) -> Pin<Box<dyn Future<Output = Option<Presented>> + Send + '_>> {
        Box::pin(self.read(connection))
    }
}
