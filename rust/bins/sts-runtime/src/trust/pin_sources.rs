// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE CERTIFICATES ARE PINNED (`common/certificate_pins.ts`, #1360): the
//! settings, the applications, the federation partners, the GNAP clients
//! and the client-certificate truststore, each a source of the audit
//! [`sts_trust::pins`] makes. SPIFFE's foreign bundles are registered by
//! that family, which holds them.
//!
//! The registers are held weakly: they hold the trust they are asked by.
//!
//! Two of Node's are not here, because this runtime does not use what they
//! name: the cloud attestation anchors and `tls.trustedProxyCertificates`.

use std::sync::{Arc, Weak};

use serde_json::{json, Value as Json};
use sts_core::realm::DEFAULT_ID;
use sts_core::settings::{SettingValue, Settings};
use sts_directory::EntryExt;
use sts_registers::applications::ApplicationRegistry;
use sts_tls::truststore::Truststore;
use sts_trust::material::blocks_of;
use sts_trust::pins::{
    application_pins, federation_pins, gnap_pins, PinSource, PinnedSource, Pins,
};
use sts_trust::ports::BoxFuture;
use sts_trust::Fault;

use crate::admin_api::LiveDir;

const ADMISSION: &str = "anchor-admission";

/// The setting, the page that edits it, and the purpose its contents are
/// held to.
const SETTINGS: [(&str, &str, &str); 15] = [
    ("oid4vp.trustedIssuerCertificates", "/admin/vc", "vc-issuer"),
    ("oid4vp.mdocTrustAnchors", "/admin/vc", ADMISSION),
    (
        "oid4vci.keyAttestationTrustedCertificates",
        "/admin/vc",
        ADMISSION,
    ),
    (
        "webauthn.attestationTrustAnchors",
        "/admin/webauthn",
        ADMISSION,
    ),
    (
        "webauthn.attestationEvidenceTsaTrustAnchors",
        "/admin/webauthn",
        ADMISSION,
    ),
    (
        "oauth2.clientAttestationTrustAnchors",
        "/admin/oauth2",
        ADMISSION,
    ),
    (
        "devices.androidAttestationTrustAnchors",
        "/admin/devices",
        ADMISSION,
    ),
    (
        "devices.appleAppAttestTrustAnchors",
        "/admin/devices",
        ADMISSION,
    ),
    ("devices.tpmTrustAnchors", "/admin/devices", ADMISSION),
    ("saml2.metadataTrustAnchors", "/admin/saml2", ADMISSION),
    ("risk.mdsTrustAnchors", "/admin/risk", ADMISSION),
    ("spiffe.x509popCaBundle", "/admin/spiffe", ADMISSION),
    ("spiffe.tpmDevidCaBundle", "/admin/spiffe", ADMISSION),
    ("spiffe.tpmEndorsementCaBundle", "/admin/spiffe", ADMISSION),
    ("spiffe.azureImdsTrustBundle", "/admin/spiffe", ADMISSION),
];

/// What lists one source, asked with the realm ambient.
type List = Box<dyn Fn(&str) -> Result<Vec<PinnedSource>, Fault> + Send + Sync>;

/// A source that is read without waiting.
struct Read(List);

impl PinSource for Read {
    fn list<'a>(
        &'a self,
        realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        Box::pin(async move { (self.0)(realm) })
    }
}

/// Registers what lists one source.
#[tracing::instrument(level = "debug", skip(pins, list))]
pub(crate) fn register<L>(pins: &Pins, name: &str, list: L)
where
    L: Fn(&str) -> Result<Vec<PinnedSource>, Fault> + Send + Sync + 'static,
{
    pins.register(name, Arc::new(Read(Box::new(list))));
}

/// `fromSettings()`.
fn of_settings(settings: &Settings) -> Vec<PinnedSource> {
    let mut rows = Vec::new();
    for (key, page, purpose) in SETTINGS {
        let held = match settings.value_of(key) {
            SettingValue::List(all) => all.join("\n"),
            other => other.as_str().to_string(),
        };
        for (at, pem) in blocks_of(&held).into_iter().enumerate() {
            rows.push(PinnedSource {
                source: "setting".into(),
                place: format!("{key} #{}", at + 1),
                purpose: purpose.into(),
                pem,
                href: page.into(),
                ..PinnedSource::default()
            });
        }
    }
    rows
}

/// The partners of the ambient realm, with what each signs with.
fn partners(dir: &LiveDir) -> Vec<Json> {
    dir.with(|tree| {
        let id = sts_core::realm::current_id();
        let Some(realm) = LiveDir::realm_index(tree, &id) else {
            return Vec::new();
        };
        tree.in_container(realm, "federations")
            .into_iter()
            .map(|entry| {
                let all = |name: &str| {
                    entry.attributes.get(name).cloned().unwrap_or_default()
                };
                json!({
                    "id": entry.first("fedid").or(entry.first("cn")),
                    "fedSigningCertificate":
                        all("fedsigningcertificate").join("\n"),
                    "fedJwks": entry.first("fedjwks").unwrap_or(""),
                })
            })
            .collect()
    })
}

/// The registers this process has, asked at each audit.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn of_registers(
    pins: &Pins,
    settings: &Arc<Settings>,
    apps: &Arc<ApplicationRegistry>,
    dir: &Arc<LiveDir>,
) {
    let settings = settings.clone();
    register(pins, "settings", move |_| Ok(of_settings(&settings)));
    let listed = |apps: &Weak<ApplicationRegistry>| {
        apps.upgrade().map(|apps| apps.list()).unwrap_or_default()
    };
    let held = Arc::downgrade(apps);
    register(pins, "applications", move |_| {
        Ok(listed(&held).iter().flat_map(application_pins).collect())
    });
    let held = Arc::downgrade(dir);
    register(pins, "federation", move |_| {
        let all = held.upgrade().map(|dir| partners(&dir));
        let all = all.unwrap_or_default();
        Ok(all.iter().flat_map(federation_pins).collect())
    });
    let held = Arc::downgrade(apps);
    register(pins, "gnap-clients", move |_| {
        Ok(listed(&held).iter().flat_map(gnap_pins).collect())
    });
}

/// `fromClientTruststore()`: the process's, told of once, in the default
/// realm.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn of_clients(pins: &Pins, held: &Arc<Truststore>) {
    let held = Arc::downgrade(held);
    register(pins, "client-truststore", move |realm| {
        let anchors = held.upgrade().map(|held| held.list());
        let anchors = anchors.unwrap_or_default();
        if realm != DEFAULT_ID {
            return Ok(Vec::new());
        }
        Ok(anchors
            .iter()
            .map(|one| PinnedSource {
                source: "client-truststore".into(),
                place: one.facts.subject.clone(),
                purpose: ADMISSION.into(),
                thumbprint: one.facts.fingerprint256.clone(),
                href: "/admin/tls/trust".into(),
                ..PinnedSource::default()
            })
            .collect())
    });
}
