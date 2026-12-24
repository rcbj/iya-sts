// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE SAML FAMILIES STAND ON: the stores, the realm's XML signer and
//! the metadata document. The endpoints are `family_saml.rs`'s.
//!
//! THE STORES ARE DECLARED UNDER NODE'S HANDLES before the store opens —
//! `saml2_sso.artifacts` (keyed by the artifact's digest, `expires` in ms)
//! and `saml2_sso.pendingRequests` — so what a 1.x install held is what this
//! runtime holds (D11).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::key_certification::Certifier;
use axum::response::{IntoResponse, Response};
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, RealmMap, Retain, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_crypto::xmldsig::{self, XmlPolicy};
use sts_registers::issued_artifacts::IssuedArtifacts;
use sts_saml::assertion::{Instants, XmlSigner};
use sts_saml::metadata::{self, MetadataInputs, Published};
use sts_saml::saml11_profile;
use sts_saml::signing_failure::SigningFailure;
use sts_store::key_sets::published_in;
use sts_store::persistence::Persistence;
use sts_ws_federation::metadata::{role_descriptor, RoleFacts};

/// `recordAssertion()` of one that was signed. `version` is `2.0` or `1.1`.
#[tracing::instrument(level = "debug", skip(artifacts, at))]
pub fn note_assertion(
    artifacts: &IssuedArtifacts,
    version: &str,
    at: &Instants,
    subject: &str,
    audience: &str,
) {
    let until = chrono::DateTime::parse_from_rfc3339(&at.not_on_or_after);
    let row = serde_json::json!({
        "id": at.id, "subject": subject, "audience": audience,
        "expiresAt": until.map_or(0, |t| t.timestamp_millis()),
        "signed": true,
    });
    let key = artifacts.record(&format!("SAML {version}"), row);
    tracing::debug!("saml: SAML {version} assertion recorded as {key}.");
}

/// What the back channel presents: each listener certificate (PEM) with
/// the chain the first is stored with, and the service Root.
pub type BackChannel =
    Arc<dyn Fn() -> (Vec<String>, Vec<String>, Option<String>) + Send + Sync>;

/// What the main listener presents, read when a document is drawn (a
/// rebuilt hierarchy replaces it in place).
#[tracing::instrument(level = "debug", skip_all)]
pub fn back_channel_of(
    listeners: &Arc<crate::listeners::Listeners>,
) -> BackChannel {
    let listeners = listeners.clone();
    Arc::new(move || {
        let material = listeners
            .material
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let certs: Vec<String> = material
            .certificates
            .iter()
            .map(|c| c.cert_pem.clone())
            .collect();
        let chain = material
            .certificates
            .first()
            .map(|c| c.chain_pem.clone())
            .unwrap_or_default();
        (certs, chain, material.root_pem())
    })
}

/// SAML 2.0, built.
pub struct SamlStack {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub persistence: Arc<Persistence>,
    /// `saml2_sso.artifacts`.
    pub artifacts: RealmMap<Json>,
    /// `saml2_sso.pendingRequests`.
    pub pending: RealmMap<Json>,
    /// `saml11_sso.pendingFlows`.
    pub flows11: RealmMap<Json>,
    /// `saml11_sso.artifacts`.
    pub artifacts11: RealmMap<Json>,
    /// `saml11_sso.assertionsById`.
    pub assertions11: RealmMap<Json>,
    back_channel: OnceLock<BackChannel>,
    /// What a surface could not sign with, by realm: said once.
    // realm: only which log lines were said.
    said: Mutex<HashSet<(String, String)>>,
    certifier: Arc<Certifier>,
}

/// `settingList()`: an array, or a comma-separated string.
fn list_of(settings: &Settings, key: &str) -> Vec<String> {
    let v = settings.value_of(key);
    let raw: Vec<String> = if v.as_list().is_empty() {
        v.as_str().split(',').map(str::to_string).collect()
    } else {
        v.as_list().to_vec()
    };
    raw.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// The realm's XML signature policy (#1368), as `signature_policy.ts` reads
/// it for the `xml` surface.
#[tracing::instrument(level = "debug", skip_all)]
pub fn xml_policy(settings: &Settings, mode: &Mode) -> XmlPolicy {
    XmlPolicy {
        sha1_allowed: mode.value_in_force("saml.allowSha1Signatures").as_bool(),
        broken_algorithms: mode.uses_broken_algorithms(),
        signature_algorithms: list_of(settings, "saml.signatureAlgorithms"),
        accepted_signature_algorithms: list_of(
            settings,
            "saml.acceptedSignatureAlgorithms",
        ),
        accepted_digest_algorithms: list_of(
            settings,
            "saml.acceptedDigestAlgorithms",
        ),
        pqc_only: settings.value_of("keys.pqcOnly").as_bool(),
        jose_signing_algorithms: list_of(settings, "keys.signingAlgorithms"),
        jose_accepted_algorithms: list_of(
            settings,
            "keys.acceptedSigningAlgorithms",
        ),
        omits_unapproved_curves: mode.omits_unapproved_signing_curves(),
        min_rsa_bits: u32::try_from(
            settings.value_of("saml.xmlSignatureMinRsaBits").as_int(),
        )
        .unwrap_or(0),
        rsa_exempt_keys: list_of(settings, "saml.xmlSignatureRsaExemptKeys"),
        // `common/xml_rsa_grandfathered.js`'s record has no reader here yet,
        // so a key registered before the floor is refused until it is listed.
        rsa_grandfathered: None,
    }
}

/// Which view of the realm's one metadata document (#524).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View {
    /// SAML's, scoped to a service provider or not: its path segment and
    /// its `samlSpAuthnRequestsSigned`, '' for the unscoped one.
    Saml { slug: String, declared: String },
    /// WS-Federation's: its role beside SAML's, whose endpoints are
    /// unscoped, since a `wtrealm` need not be a SAML provider.
    Federation,
}

/// `pki.chainThroughRoot()`: the certificate, its chain, and the service
/// Root where the chain's top was issued by it.
fn through_root(chain: &[String], root: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = chain.to_vec();
    if let (Some(top), Some(root)) = (chain.last(), root) {
        if !out.iter().any(|c| c == root)
            && sts_crypto::keys::certificate_signed_by(top, root)
        {
            out.push(root.to_string());
        }
    }
    out
}

/// `IssuerNames.issuer(base)` through `oauth2.issuerOf()`: a pinned
/// `oauth2.issuer` wins — upgraded to `https://` on an HTTPS listener —
/// and otherwise the base (#523).
#[tracing::instrument(level = "debug", skip(settings))]
pub(crate) fn issuer_of(settings: &Settings, base: &str) -> String {
    let pinned = settings.value_of("oauth2.issuer").as_str().to_string();
    if pinned.is_empty() {
        return base.to_string();
    }
    if settings.value_of("global.https").as_bool()
        && pinned.len() >= 7
        && pinned[..7].eq_ignore_ascii_case("http://")
    {
        return format!("https://{}", &pinned[7..]);
    }
    pinned
}

/// A base64 DER as PEM.
fn pem_of(b64: &str) -> String {
    sts_saml::sp_signature::pem_of(b64)
}

impl SamlStack {
    /// The stores, under Node's handles, before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        persistence: Arc<Persistence>,
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        certifier: Arc<Certifier>,
    ) -> Arc<SamlStack> {
        let spec = |handle: &str| StoreSpec {
            retain: Retain::Age,
            expires_at: Some(expiry_field(Some("expires"), 1.0)),
            ..StoreSpec::persisted(handle)
        };
        Arc::new(SamlStack {
            settings,
            mode,
            persistence,
            artifacts: RealmMap::new(
                lifecycle,
                handles,
                spec(sts_saml::artifact::STORE_HANDLE),
            ),
            pending: RealmMap::new(
                lifecycle,
                handles,
                spec("saml2_sso.pendingRequests"),
            ),
            flows11: RealmMap::new(
                lifecycle,
                handles,
                spec(saml11_profile::FLOWS_HANDLE),
            ),
            artifacts11: RealmMap::new(
                lifecycle,
                handles,
                spec(saml11_profile::ARTIFACTS_HANDLE),
            ),
            assertions11: RealmMap::new(
                lifecycle,
                handles,
                spec(saml11_profile::ASSERTIONS_HANDLE),
            ),
            back_channel: OnceLock::new(),
            said: Mutex::default(),
            certifier,
        })
    }

    /// What the back channel presents (`listener_keys.ts`), once the
    /// listeners are made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_back_channel(&self, source: BackChannel) {
        if self.back_channel.set(source).is_err() {
            tracing::debug!("saml2: the back channel was already set");
        }
    }

    /// `xmlSignatureChoice()`: the SignatureMethod `surface` signs with, its
    /// own setting before the realm's. The key sets here hold the realm's
    /// RSA key only: an algorithm that needs another key falls back to
    /// rsa-sha256, as Node's does in a realm without that key, and it is
    /// said once.
    fn sig_alg(&self, surface: &str, policy: &XmlPolicy) -> String {
        let named = |key: &str| {
            let held = self.mode.value_in_force(key);
            held.as_str().to_string()
        };
        let own = named(&format!("{surface}.signatureAlgorithm"));
        let composite = own.contains("-es384");
        if composite {
            self.say_once(codes::STS_CORE_0190, surface, &own);
        }
        let asked = match own.is_empty() || composite {
            true => named("saml.signatureAlgorithm"),
            false => own,
        };
        let row = |name: &str| {
            xmldsig::signature_methods()
                .iter()
                .find(|m| m.uri.rsplit('#').next() == Some(name))
        };
        // One the realm's list leaves out gives way to the first it has.
        let listed = row(&asked).and_then(|row| {
            policy.sign_cause(&row.id)?;
            let first = policy.signature_algorithms.first()?;
            xmldsig::signature_methods().iter().find(|m| m.id == *first)
        });
        match listed.or_else(|| row(&asked)) {
            Some(m) if m.family == xmldsig::Family::Rsa => m.uri.clone(),
            _ => {
                if !asked.is_empty() {
                    self.say_once(codes::STS_CORE_0028, surface, &asked);
                }
                xmldsig::uri::RSA_SHA256.to_string()
            }
        }
    }

    fn say_once(&self, code: ErrorCode, surface: &str, alg: &str) {
        let realm = sts_core::realm::current_id();
        let said = (realm.clone(), format!("{surface} {alg}"));
        let mut held = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        if held.insert(said) {
            tracing::warn!(
                "{}saml: {surface} is set to sign with {alg} in the \"{realm}\" \
                 realm, which holds no certified key for it; XML is signed \
                 with an RSA algorithm instead.",
                sts_core::log::tag(code)
            );
        }
    }

    /// The realm's XML signer (`STS.xmlSigner`) for `surface`, with the
    /// configured canonicalization: the key set's `xmlKey`, with the
    /// certificate its hierarchy issued over it where there is one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn signer(&self, surface: &str) -> Option<(XmlSigner, Vec<Published>)> {
        let realm = sts_core::realm::current_id();
        let set = self.persistence.key_sets()?.open(&realm)?;
        let xml = set.blob.get("xmlKey")?;
        let private_key_pem = xml.get("privateKeyPem")?.as_str()?.to_string();
        let self_b64 = xml.get("certB64")?.as_str()?.to_string();
        let kid = sts_store::key_sets::kid_of(&self_b64);
        let row = self.certifier.row(&realm);
        let root = self.back_channel.get().and_then(|f| f().2);
        // The certificate the realm's hierarchy issued over a key, or the
        // one the key was made with.
        let certified = |kid: &str, own: String| {
            let (certificate, chain) = row
                .as_ref()
                .and_then(|row| published_in(row, "xml", "RS256", kid))
                .unwrap_or((own, Vec::new()));
            let chain: Vec<String> = chain.iter().map(|c| pem_of(c)).collect();
            Published {
                cert_pem: pem_of(&certificate),
                chain_pem: through_root(&chain, root.as_deref()),
            }
        };
        let Published {
            cert_pem,
            chain_pem,
        } = certified(&kid, self_b64);
        // `documentSettings.signatureOptions()`: exclusive only, with or
        // without comments.
        let c14n_alg = match self
            .settings
            .value_of("saml.canonicalizationAlgorithm")
            .as_str()
        {
            "exclusive-with-comments" => xmldsig::uri::C14N_EXCLUSIVE_WC,
            _ => xmldsig::uri::C14N_EXCLUSIVE,
        };
        let policy = xml_policy(&self.settings, &self.mode);
        // The key that signs first; then the one that will, published before
        // it does, and each retired one whose signatures are still read.
        let mut published = vec![Published {
            cert_pem: cert_pem.clone(),
            chain_pem: chain_pem.clone(),
        }];
        let now = crate::family_oid4vc::now_ms() as f64;
        published.extend(set.standby_xml_certificates(now).into_iter().map(
            |(kid, pem)| certified(&kid, sts_saml::assertion::strip_pem(&pem)),
        ));
        Some((
            XmlSigner {
                private_key_pem,
                cert_pem,
                chain_pem,
                sig_alg: self.sig_alg(surface, &policy),
                c14n_alg: c14n_alg.to_string(),
                policy,
            },
            published,
        ))
    }

    /// `ownRsaDecryptionKeys('xml')` of the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decryption_keys(&self) -> Vec<String> {
        let realm = sts_core::realm::current_id();
        let now = crate::family_oid4vc::now_ms() as f64;
        self.persistence
            .key_sets()
            .and_then(|sets| sets.open(&realm))
            .map(|set| set.xml_decryption_keys(now))
            .unwrap_or_default()
    }

    /// `listenerChainPem()`: what the main listener presents and is
    /// verified against, empty until it is made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn listener_pem(&self) -> String {
        let Some((leaves, chain, root)) = self.back_channel.get().map(|f| f())
        else {
            return String::new();
        };
        let mut out: Vec<String> = Vec::new();
        for pem in leaves.into_iter().chain(chain).chain(root) {
            let pem = format!("{}\n", pem.trim());
            if !out.contains(&pem) {
                out.push(pem);
            }
        }
        out.concat()
    }

    /// `listenerKeys.keyDescriptors()`: one signing KeyDescriptor per
    /// certificate the back channel presents, on an HTTPS main port.
    fn back_channel_keys(&self) -> String {
        if !self.settings.value_of("global.https").as_bool() {
            return String::new();
        }
        let Some((certs, chain, root)) = self.back_channel.get().map(|f| f())
        else {
            return String::new();
        };
        let chain = through_root(&chain, root.as_deref());
        let mut seen: Vec<String> = Vec::new();
        let mut out = String::new();
        for pem in certs {
            let b64 = sts_saml::assertion::strip_pem(&pem);
            if b64.is_empty() || seen.contains(&b64) {
                continue;
            }
            seen.push(b64);
            out.push_str(&format!(
                "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{}\">\
                 {}</ds:KeyInfo></md:KeyDescriptor>",
                xmldsig::uri::DS_NS,
                sts_saml::assertion::x509_data_xml(&pem, &chain)
            ));
        }
        out
    }

    /// `metadataFor(base, sp)`: the document, or the signing failure
    /// (#1865), a realm with no XML signing key included.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn metadata_for(
        &self,
        surface: &str,
        base: &str,
        issuer: &str,
        view: &View,
    ) -> Result<String, SigningFailure> {
        let (slug, declared) = match view {
            View::Saml { slug, declared } => (slug.as_str(), declared.as_str()),
            View::Federation => ("", ""),
        };
        let s = &self.settings;
        let policy = xml_policy(s, &self.mode);
        let (digests, signing) = xmldsig::xml_algorithm_support(&policy);
        // `config.value('saml2.publishAlgorithmSupport') === false`.
        let support = if s.value_of("saml2.publishAlgorithmSupport").as_bool() {
            metadata::algorithm_support(&digests, &signing)
        } else {
            String::new()
        };
        let need = sts_saml::sp_signature::Requirement {
            declared: declared.to_string(),
            setting: s
                .value_of("saml2.requireSignedAuthnRequests")
                .as_str()
                .to_string(),
            accepts_unsigned: self.mode.accepts_unsigned_saml_requests(),
        };
        let Some((signer, published)) = self.signer(surface) else {
            return Err(SigningFailure::refuse(
                codes::STS_SAML_0014,
                "SAML identity provider metadata",
                "this realm has no XML signing key",
            ));
        };
        // The security token service is on the same listener: this runtime
        // knows no other yet.
        let role = (*view == View::Federation).then(|| {
            role_descriptor(&RoleFacts {
                base,
                ws_trust_base: base,
                signing: &published,
                invents_claim_values: self.mode.invents_claim_values(),
            })
        });
        let inputs = MetadataInputs {
            id: sts_saml::assertion::gen_id(),
            idp_entity_id: issuer.to_string(),
            base: base.to_string(),
            endpoints: metadata::endpoints_for(base, slug),
            // To the current key alone: what is encrypted to it now opens
            // until long after it is retired.
            encryption: published.iter().take(1).cloned().collect(),
            signing: published,
            back_channel_keys: self.back_channel_keys(),
            saml11: metadata::saml11_parts(base, slug),
            wsfed_role: role.unwrap_or_default(),
            elsewhere: Vec::new(),
            want_authn_requests_signed: need.required().0,
            // Nothing answers `/crypto/metadata.xml` here yet.
            pki_base: String::new(),
            algorithm_support: support,
            organization: metadata::organization_element(
                s.value_of("saml.organizationName").as_str(),
                s.value_of("saml.organizationDisplayName").as_str(),
                s.value_of("saml.organizationUrl").as_str(),
                base,
            ),
        };
        metadata::metadata_for(&inputs, &signer)
    }

    /// `artifactCount()` and `pendingRequestCount()`: what the ambient
    /// realm holds unresolved, for the console.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn counts(&self) -> (usize, usize) {
        (self.artifacts.len(), self.pending.len())
    }

    /// The realm's key set, made and certified, before anything is signed
    /// with it or published of it. One that cannot be is refused where it
    /// is signed with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn certified(&self) {
        let realm = sts_core::realm::current_id();
        if let Err(e) = self.certifier.set(&realm, false).await {
            tracing::warn!("saml: the realm's key set: {}", e);
        }
    }
}

/// `metadataSigningFailed()` (#1865): a 500 and no document, never the
/// unsigned one in its place.
#[tracing::instrument(level = "debug")]
pub(crate) fn metadata_signing_failed(
    code: sts_core::errors::ErrorCode,
) -> Response {
    sts_http::mark(
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; charset=utf-8",
                ),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            "The identity provider metadata could not be signed, so it is \
             not served.\n",
        )
            .into_response(),
        code,
    )
}

/// The one script a self-posting page names, under the policy without
/// `style-src` and `img-src`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn script(text: &'static str) -> Response {
    let mut response = (
        axum::http::StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        text,
    )
        .into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str(
        &sts_http::csp::content_security_policy(&[
            ("style-src", None),
            ("img-src", None),
        ]),
    ) {
        response.headers_mut().insert("content-security-policy", v);
    }
    response
}

#[cfg(test)]
mod tests {

    use super::*;
    use serde_json::json;

    fn signs(settings: serde_json::Value, surface: &str) -> String {
        let settings = Arc::new(Settings::new(
            settings,
            crate::test_environment::dials_nobody(),
        ));
        let stack = crate::stack::Stack::build(settings).unwrap();
        let saml = &stack.saml;
        let policy = xml_policy(&saml.settings, &saml.mode);
        let uri = saml.sig_alg(surface, &policy);
        uri.rsplit('#').next().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn xml_is_signed_with_the_algorithm_that_was_set() {
        let one = |alg: &str| json!({ "saml": { "signatureAlgorithm": alg } });
        for (set, made) in [
            ("rsa-sha256", "rsa-sha256"),
            ("rsa-sha384", "rsa-sha384"),
            ("rsa-sha512", "rsa-sha512"),
            ("rsa-sha1", "rsa-sha1"),
            // No key of this realm's signs these.
            ("ecdsa-sha256", "rsa-sha256"),
            ("ml-dsa-65", "rsa-sha256"),
        ] {
            assert_eq!(signs(one(set), "saml2"), made, "{set}");
        }
        assert_eq!(signs(json!({}), "saml2"), "rsa-sha256");
        // Broken algorithms are development's.
        let product = json!({
            "mode": "product",
            "saml": { "signatureAlgorithm": "rsa-sha1" },
        });
        assert_eq!(signs(product, "saml2"), "rsa-sha256");
        // A surface's own comes first, and is that surface's only.
        let own = json!({
            "saml": { "signatureAlgorithm": "rsa-sha512" },
            "saml11": { "signatureAlgorithm": "rsa-sha384" },
        });
        assert_eq!(signs(own.clone(), "saml11"), "rsa-sha384");
        assert_eq!(signs(own, "saml2"), "rsa-sha512");
        // What the realm's list leaves out gives way to the first it has.
        let listed = json!({ "saml": {
            "signatureAlgorithm": "rsa-sha256",
            "signatureAlgorithms": "RS512,RS384",
        } });
        assert_eq!(signs(listed, "saml2"), "rsa-sha512");
    }
}
