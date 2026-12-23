// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! TRUST BUNDLES: the one a realm publishes, and the foreign ones it was
//! given.
//!
//! **A bundle under a name this service serves is never believed**, neither
//! when it is given nor when it is read back: it would let a foreign key
//! vouch for this service's own identities. A realm added later under a
//! name already federated is why reading asks again.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_pki::foreign::node_base64;
use sts_pki::x509::keys::der_to_pem;
use sts_pki::x509::read::Certificate;

use super::{der_of, public_jwk, Authorities, SpiffeAuthority};
use crate::id::{trust_domain_id, SpiffeId};
use crate::{js, model};

/// A foreign trust domain's bundle (`spiffe.federatedBundles`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Federated {
    pub trust_domain: String,
    pub document: Json,
    pub bundle_endpoint_url: String,
    pub bundle_endpoint_profile: String,
    pub endpoint_spiffe_id: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Federated {
    /// Node's stored form.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({
            "trustDomain": self.trust_domain,
            "document": self.document,
            "bundleEndpointUrl": self.bundle_endpoint_url,
            "bundleEndpointProfile": self.bundle_endpoint_profile,
            "endpointSpiffeId": self.endpoint_spiffe_id,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_json(row: &Json) -> Federated {
        let text = |name: &str| js::text_or_empty(&row[name]);
        Federated {
            trust_domain: text("trustDomain"),
            document: row["document"].clone(),
            bundle_endpoint_url: text("bundleEndpointUrl"),
            bundle_endpoint_profile: text("bundleEndpointProfile"),
            endpoint_spiffe_id: text("endpointSpiffeId"),
            created_at: row["createdAt"].as_i64().unwrap_or(0),
            updated_at: row["updatedAt"].as_i64().unwrap_or(0),
        }
    }

    /// The document's keys of one `use`.
    // A hot path, every reader's one-line helper: no span.
    pub(crate) fn keys<'a>(
        &'a self,
        usage: &'a str,
    ) -> impl Iterator<Item = &'a Json> {
        let keys = self.document["keys"].as_array();
        keys.into_iter()
            .flatten()
            .filter(move |k| k["use"] == usage)
    }

    /// The certificates of its X.509 authorities.
    // A hot path, every reader's one-line helper: no span.
    pub fn certificates(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.keys("x509-svid")
            .filter_map(|key| key["x5c"].as_array())
            .flatten()
            .map(|one| node_base64(&js::string(Some(one))))
    }

    /// What the console's list says of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn summary(&self) -> Json {
        let number = |name: &str| match &self.document[name] {
            n if js::truthy(n) => n.clone(),
            _ => json!(0),
        };
        json!({
            "trustDomain": self.trust_domain,
            "trustDomainId": trust_domain_id(&self.trust_domain),
            "x509Keys": self.keys("x509-svid").count(),
            "jwtKeys": self.keys("jwt-svid").count(),
            "keys": self.document["keys"].as_array().map_or(0, Vec::len),
            "sequence": number("spiffe_sequence"),
            "refreshHint": number("spiffe_refresh_hint"),
            "bundleEndpointUrl": self.bundle_endpoint_url,
            "bundleEndpointProfile": self.bundle_endpoint_profile,
            "endpointSpiffeId": self.endpoint_spiffe_id,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        })
    }
}

/// What a bundle's row becomes, given the row held and how many are; `None`
/// to write nothing. It may be run again.
pub type MakeRow<'a> =
    &'a (dyn Fn(Option<&Federated>, usize) -> Option<Federated> + Sync);

/// The bundles each realm was given, in the operation's unit of work.
pub trait FederatedStore: Send + Sync {
    fn read(
        &self,
        realm: &str,
        trust_domain: &str,
    ) -> Result<Option<Federated>, String>;
    fn all(&self, realm: &str) -> Result<Vec<Federated>, String>;
    /// One atomic look and write: `None` where nothing was written,
    /// otherwise whether the row is new.
    fn put(
        &self,
        realm: &str,
        trust_domain: &str,
        make: MakeRow<'_>,
    ) -> Result<Option<bool>, String>;
    /// Whether there was one.
    fn remove(&self, realm: &str, trust_domain: &str) -> Result<bool, String>;
}

/// What the realm's truststores say of a foreign trust domain.
pub trait FederationTrust: Send + Sync {
    /// `trustsSpiffeDomain('spiffe-jwt-svid', trustDomain)`.
    fn trusts(&self, realm: &str, trust_domain: &str) -> bool;
    /// `CertificateTrust.fields('spiffe-svid', x5c, { variant:
    /// 'federated-authority', fieldRole: 'anchor' })`: why an authority's
    /// certificate is refused.
    fn authority_problem(&self, realm: &str, x5c: &Json) -> Option<String>;
}

/// A bundle as it is given to a realm.
#[derive(Clone, Debug, Default)]
pub struct BundleAsk {
    /// The document, or its text.
    pub document: Json,
    /// Where it came from; '' keeps what is held.
    pub endpoint_url: String,
    /// '' keeps what is held, `https_web` at first.
    pub endpoint_profile: String,
    pub endpoint_spiffe_id: String,
}

/// Why a bundle was not taken. `code` is recorded, never sent; there is
/// none where the store could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleRefused {
    pub code: Option<ErrorCode>,
    pub reason: String,
}

fn name_of(trust_domain: &str) -> String {
    js::trim(trust_domain).to_lowercase()
}

impl SpiffeAuthority {
    /// `bundle(realmId)`: the SPIFFE trust bundle document. The caller
    /// serves it `Cache-Control: no-store`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn bundle(&self, realm: &str) -> Result<Json, String> {
        let held = self.ready(realm).await?;
        let mut keys: Vec<Json> = Vec::new();
        for anchor in self.anchors_of(realm, &held) {
            let certificate = Certificate::from_pem(&anchor.certificate_pem)
                .map_err(|e| e.to_string())?;
            let mut jwk =
                public_jwk(&der_to_pem(&certificate.spki, "PUBLIC KEY"))?;
            jwk["use"] = json!("x509-svid");
            jwk["x5c"] = json!([base64(&certificate.der)]);
            keys.push(jwk);
        }
        for authority in &held.jwt {
            let mut jwk = authority.jwk.clone();
            jwk["use"] = json!("jwt-svid");
            jwk["kid"] = json!(authority.id);
            keys.push(jwk);
        }
        let document = json!({
            "keys": keys,
            "spiffe_sequence": held.sequence_now(),
            "spiffe_refresh_hint": self.number(realm, "spiffe.refreshHint"),
        });
        let what = format!("the {} realm's SPIFFE bundle", super::named(realm));
        model::hold("bundle", &document, &what);
        Ok(document)
    }

    /// `x509BundleDer(realmId)`: the trust anchors, one after another.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn x509_bundle_der(
        &self,
        realm: &str,
    ) -> Result<Vec<u8>, String> {
        let held = self.ready(realm).await?;
        let anchors = self.anchors_of(realm, &held);
        let ders = anchors.iter().map(|a| der_of(&a.certificate_pem));
        Ok(ders.collect::<Result<Vec<_>, _>>()?.concat())
    }

    /// `checkBundleDocument(value)`: the document, read if it is text.
    #[tracing::instrument(level = "debug", skip(self, value))]
    pub fn check_bundle_document(
        &self,
        realm: &str,
        value: &Json,
    ) -> Result<Json, String> {
        let document = match value {
            Json::String(text) => serde_json::from_str(text).map_err(|e| {
                format!("A bundle is a JSON document and that is not JSON: {e}")
            })?,
            other => other.clone(),
        };
        if !document.is_object() && !document.is_array() {
            return Err("A bundle is a JSON object.".into());
        }
        let Some(keys) = document["keys"].as_array() else {
            return Err("A bundle has a `keys` member and it is an array (it \
                 may be empty — a trust domain with no authorities is a real \
                 state)."
                .into());
        };
        let uses = model::registry("bundle-key-use")?;
        for (i, key) in keys.iter().enumerate() {
            if !key.is_object() && !key.is_array() {
                return Err(format!("Key {i} is not a JWK."));
            }
            if !js::truthy(&key["kty"]) {
                return Err(format!("Key {i} has no `kty`."));
            }
            let usage = &key["use"];
            if !uses.iter().any(|u| *usage == *u) {
                let said = if js::truthy(usage) {
                    format!("\"{}\"", js::string(Some(usage)))
                } else {
                    "(absent)".into()
                };
                let (last, first) = uses.split_last().unwrap_or((&"", &[]));
                return Err(format!(
                    "Key {i} has `use` of {said}. Every JWK in a SPIFFE \
                     bundle carries `use` of {} or {last}, and a consumer \
                     MUST IGNORE one that does not — so a bundle of these \
                     would verify nothing and report no error.",
                    first.join(", ")
                ));
            }
            if usage != "x509-svid" {
                continue;
            }
            let x5c = key["x5c"].as_array().filter(|l| !l.is_empty());
            let Some(x5c) = x5c else {
                return Err(format!(
                    "Key {i} is an x509-svid key with no `x5c`; the \
                     certificate is what an X.509 authority IS."
                ));
            };
            for one in x5c {
                let problem = self.federation.authority_problem(realm, one);
                if let Some(why) = problem {
                    return Err(format!(
                        "Key {i}'s certificate is refused: {why}"
                    ));
                }
            }
        }
        Ok(document)
    }

    /// `setFederatedBundle()`: takes or replaces a foreign trust domain's
    /// bundle; answers its name and whether it is new.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub fn set_federated_bundle(
        &self,
        realm: &str,
        trust_domain: &str,
        ask: &BundleAsk,
    ) -> Result<(String, bool), BundleRefused> {
        let refused = |code, reason| BundleRefused {
            code: Some(code),
            reason,
        };
        let failed = |reason| BundleRefused { code: None, reason };
        let name = name_of(trust_domain);
        SpiffeId::parse(&trust_domain_id(&name))
            .map_err(|why| refused(codes::STS_SPIFFE_0039, why))?;
        let served = self.served_trust_domains().map_err(failed)?;
        if let Some((_, owner)) = served.iter().find(|(d, _)| *d == name) {
            let why = if owner == realm {
                format!(
                    "{name} is this realm's own trust domain. A trust domain \
                     does not federate with itself, and accepting this would \
                     give it two bundles that could disagree."
                )
            } else {
                format!(
                    "{name} is the trust domain the \"{}\" realm of this \
                     service issues in. A federated bundle is a FOREIGN trust \
                     domain's anchors, and one registered under a name this \
                     process serves would let this realm's certificates be \
                     believed as that realm's identities. Realms here are \
                     isolated; name a trust domain no realm of this service \
                     uses.",
                    super::named(owner)
                )
            };
            return Err(refused(codes::STS_SPIFFE_0040, why));
        }
        let document = self
            .check_bundle_document(realm, &ask.document)
            .map_err(|why| refused(codes::STS_SPIFFE_0041, why))?;
        let most = self.number(realm, "spiffe.maxFederatedBundles");
        let now = self.clock.now_ms();
        let make = |held: Option<&Federated>, count: usize| {
            if held.is_none() && count as i64 >= most {
                return None;
            }
            let kept = |new: &str, was: fn(&Federated) -> &String| {
                if new.is_empty() {
                    held.map(|h| was(h).clone()).unwrap_or_default()
                } else {
                    new.to_string()
                }
            };
            let profile =
                kept(&ask.endpoint_profile, |h| &h.bundle_endpoint_profile);
            Some(Federated {
                trust_domain: name.clone(),
                document: document.clone(),
                bundle_endpoint_url: kept(&ask.endpoint_url, |h| {
                    &h.bundle_endpoint_url
                }),
                bundle_endpoint_profile: if profile.is_empty() {
                    "https_web".into()
                } else {
                    profile
                },
                endpoint_spiffe_id: kept(&ask.endpoint_spiffe_id, |h| {
                    &h.endpoint_spiffe_id
                }),
                created_at: held.map_or(now, |h| h.created_at),
                updated_at: now,
            })
        };
        let written = self.federated.put(realm, &name, &make);
        let Some(created) = written.map_err(failed)? else {
            return Err(refused(
                codes::STS_SPIFFE_0042,
                format!(
                    "This realm holds its maximum of {most} federated \
                     bundle(s) (spiffe.maxFederatedBundles)."
                ),
            ));
        };
        self.federation_changed(realm).map_err(failed)?;
        Ok((name, created))
    }

    /// `deleteFederatedBundle()`: whether there was one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn delete_federated_bundle(
        &self,
        realm: &str,
        trust_domain: &str,
    ) -> Result<bool, String> {
        let name = name_of(trust_domain);
        let had = SpiffeId::parse(&trust_domain_id(&name)).is_ok()
            && self.federated.remove(realm, &name)?;
        if had {
            self.federation_changed(realm)?;
        }
        Ok(had)
    }

    // Instrumented by its callers.
    fn federation_changed(&self, realm: &str) -> Result<(), String> {
        self.store.change(realm, &mut Authorities::bump)?;
        self.observer.federation_changed(realm);
        Ok(())
    }

    /// `federatedBundle()`: a foreign bundle, never one under a name served
    /// here.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn federated_bundle(
        &self,
        realm: &str,
        trust_domain: &str,
    ) -> Result<Option<Federated>, String> {
        let name = name_of(trust_domain);
        let Some(held) = self.federated.read(realm, &name)? else {
            return Ok(None);
        };
        let served = self.served_trust_domains()?;
        Ok(served.iter().all(|(d, _)| *d != name).then_some(held))
    }

    /// `federatedBundles()`: those of a realm, by name, without one that is
    /// under a name served here.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn federated_bundles(
        &self,
        realm: &str,
    ) -> Result<Vec<Federated>, String> {
        let mut out = self.federated.all(realm)?;
        if out.is_empty() {
            return Ok(out);
        }
        let served = self.served_trust_domains()?;
        out.retain(|one| {
            let shadows = served.iter().any(|(d, _)| *d == one.trust_domain);
            if shadows && self.first_told(&one.trust_domain) {
                tracing::warn!(
                    "spiffe: a federated bundle named {} is IGNORED — that is \
                     a trust domain this service serves, and a bundle under a \
                     served name would let a foreign anchor vouch for this \
                     service's own identities. Delete it.",
                    one.trust_domain
                );
            }
            !shadows
        });
        out.sort_by(|a, b| {
            js::locale_compare(&a.trust_domain, &b.trust_domain)
        });
        Ok(out)
    }

    // One entry for each served name at most.
    fn first_told(&self, name: &str) -> bool {
        self.shadows_told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.to_string())
    }

    /// `federatedX509BundleDer()`: a foreign trust domain's anchors, one
    /// after another, by its name exactly as it is held.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn federated_x509_bundle_der(
        &self,
        realm: &str,
        trust_domain: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let held = self
            .federated_bundle(realm, trust_domain)?
            .filter(|b| b.trust_domain == trust_domain);
        Ok(held.map(|b| b.certificates().collect::<Vec<_>>().concat()))
    }

    /// `federatedX509AuthoritiesPem()`: every foreign anchor with its trust
    /// domain, for a listener to verify callers with.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn federated_x509_authorities_pem(
        &self,
        realm: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        for foreign in self.federated_bundles(realm)? {
            for der in foreign.certificates() {
                match Certificate::from_der(&der) {
                    Ok(certificate) => out.push((
                        foreign.trust_domain.clone(),
                        der_to_pem(&certificate.der, "CERTIFICATE"),
                    )),
                    Err(e) => tracing::warn!(
                        "spiffe: an x5c entry in the {} bundle would not \
                         parse, so the listeners do not trust it: {e}",
                        foreign.trust_domain
                    ),
                }
            }
        }
        Ok(out)
    }
}

fn base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
