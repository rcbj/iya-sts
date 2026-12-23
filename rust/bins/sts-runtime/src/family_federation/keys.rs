// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEYS OF A RELATIONSHIP: an encryption key issued, rotated and let go
//! of (`federation_encryption.ts`), the certificate this service presents to
//! a FAPI 1.0 Advanced partner (`federation_client_certificate.ts`), and
//! the documents a partner reads them from.
//!
//! A key is made and certified by the realm's own authority, and kept sealed
//! where keys persist. **NEITHER REPLACES ONE WRITTEN MEANWHILE BY MISTAKE**:
//! the row is changed as it stands when it is written, and of two requests
//! that both found no client certificate the second uses the first one's.

use std::sync::Arc;

use axum::http::{header, HeaderValue};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_crypto::keys::jwk_of_spki;
use sts_crypto::{jwe, random};
use sts_federation::record::Record;
use sts_federation::relying::{encryption, material, Refused};
use sts_federation::secrets::{strip_pem, Vault as _};
use sts_federation::{rules, surface};
use sts_pki::authority::catalog;
use sts_pki::authority::hierarchy::CertifySpec;
use sts_store::key_sets::KeySet;
use tokio::runtime::Handle;

use super::dial::Fetched;
use super::ports::{record_of, relationship, relationships, Keys};
use super::{failed, Federation, Step, Turn, Turns};
use crate::outbound::Identity;

/// The Issuing CA of an encryption certificate, and of a client's.
const ENCRYPTION_CA: &str = "assertions";
const CLIENT_CA: &str = "tls-client";
/// What a client certificate's key is.
const CLIENT_KEY: &str = "rsa-2048";
const URN: &str = "urn:sts:federation:";

/// Something asked of a relationship's keys that was not done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotDone {
    pub code: ErrorCode,
    pub why: String,
}

fn no(code: ErrorCode, why: impl Into<String>) -> NotDone {
    NotDone {
        code,
        why: why.into(),
    }
}

/// A certificate, and the key it is over.
struct Certified {
    record: Json,
    private_pem: String,
    public_pem: String,
}

fn text(row: &Json, name: &str) -> String {
    row[name].as_str().unwrap_or("").to_string()
}

fn chain_of(record: &Json) -> Vec<String> {
    let all = record["chainPem"].as_array().into_iter().flatten();
    all.filter_map(Json::as_str).map(strip_pem).collect()
}

fn der_of(pem: &str) -> Result<Vec<u8>, String> {
    STANDARD.decode(strip_pem(pem)).map_err(|e| e.to_string())
}

impl Federation {
    /// This realm's own signing keys, one of `algorithm` among them.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub(super) fn signing_keys(
        &self,
        rt: &Handle,
        algorithm: &str,
    ) -> Result<KeySet, String> {
        let later = sts_store::key_sets::is_pq_alg(algorithm);
        let certifier = &self.shared.deps.certifier;
        rt.block_on(certifier.set(&realm::current_id(), later))
    }

    // On a crypto thread, in this realm: a key is made there.
    fn made<T: Send + 'static>(
        self: &Arc<Self>,
        rt: &Handle,
        work: impl FnOnce(&Federation) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (me, one) = (self.clone(), realm::current());
        let pool = &self.shared.deps.threads.crypto;
        rt.block_on(pool.run(move || realm::run_sync(one, || work(&me))))
            .map_err(|e| e.to_string())
    }

    // A key pair of `alg`, certified under a use case of this realm.
    fn certified(
        &self,
        id: &str,
        use_case: &str,
        alg: &str,
        profile: &str,
        name: &str,
    ) -> Result<Certified, String> {
        let authority = self
            .pki
            .get()
            .ok_or("the certificate authority has not started")?;
        let alg = catalog::key_alg(alg)
            .ok_or_else(|| format!("\"{alg}\" is not a key type"))?;
        let scope = realm::current_id();
        let refused =
            |r: sts_pki::authority::hierarchy::Refusal| r.errors.join(" ");
        authority.ensure_scope(&scope).map_err(refused)?;
        let (private_pem, public_pem) =
            alg.generate().map_err(|e| e.to_string())?;
        let rsa = alg.bits > 0;
        let client = use_case == CLIENT_CA;
        let usage: &[&str] = match (client, rsa) {
            (true, true) => &["digitalSignature", "keyEncipherment"],
            (true, false) => &["digitalSignature"],
            (false, true) => &["keyEncipherment"],
            (false, false) => &["keyAgreement"],
        };
        let mut extensions = json!({
            "subjectAltName": { "present": true, "critical": false,
                "names": [{ "kind": "uri", "value": format!("{URN}{id}") }] },
        });
        if client {
            extensions["extKeyUsage"] = json!({
                "present": true, "critical": false, "usages": ["clientAuth"],
            });
        }
        let once = random::random_bytes(6).map_err(|e| e.to_string())?;
        let once: String = once.iter().map(|b| format!("{b:02x}")).collect();
        let kind = if client { "" } else { "encryption:" };
        let spec = CertifySpec {
            slot: format!("federation:{kind}{id}:{once}"),
            label: Some(format!("Federation {name} certificate ({id})")),
            common_name: Some(format!("federation {id} {name}")),
            public_key_pem: public_pem.clone(),
            key_alg: alg.id.clone(),
            profile: Some(profile.to_string()),
            key_usage: Some(usage.iter().map(ToString::to_string).collect()),
            extensions: Some(extensions),
            ..CertifySpec::default()
        };
        let record = authority
            .certify(&scope, use_case, &spec)
            .map_err(refused)?;
        Ok(Certified {
            record,
            private_pem,
            public_pem,
        })
    }

    // A private key as it is kept: sealed where keys persist, or not at all.
    fn kept(
        &self,
        private: String,
        label: &str,
    ) -> Result<(String, bool), String> {
        let keys = Keys(&self.shared.deps);
        if !keys.persists() {
            return Ok((private, false));
        }
        let sealed = keys.seal(&private, label).ok_or(
            "it could not be sealed under the key-encryption key, and a \
             private key is never written in clear where keys persist.",
        )?;
        Ok((sealed, true))
    }

    // An encryption key of the relationship's kind, as a row of its entry.
    fn encryption_row(&self, record: &Record) -> Result<Json, String> {
        let policy = rules::encryption_policy(record);
        let said = |e: sts_crypto::CryptoError| e.to_string();
        if policy.key_type.starts_with("ml-kem") {
            let (mut public, mut private) =
                jwe::generate_kem_key_pair(&policy.management, None)
                    .map_err(said)?;
            let kid = format!(
                "fed-{}-{}",
                policy.key_type,
                material::short_thumbprint(&public).map_err(said)?
            );
            public["kid"] = json!(kid);
            private["kid"] = json!(kid);
            let (kept, sealed) =
                self.kept(private.to_string(), encryption::SEAL_LABEL)?;
            return Ok(json!({
                "kid": kid, "keyType": policy.key_type, "notAfter": null,
                "certificate": "", "chain": [], "publicJwk": public,
                "sealed": sealed, "privateKey": kept,
                "kem": policy.management,
            }));
        }
        let made = self.certified(
            record.id(),
            ENCRYPTION_CA,
            &policy.key_type,
            "key-encipherment",
            "encryption",
        )?;
        let der = der_of(&made.public_pem)?;
        let mut jwk = jwk_of_spki(&der).map_err(said)?;
        let kid = format!(
            "fedenc-{}",
            material::short_thumbprint(&jwk).map_err(said)?
        );
        jwk["kid"] = json!(kid);
        jwk["use"] = json!("enc");
        let certificate = text(&made.record, "certificatePem");
        let chain = chain_of(&made.record);
        let mut x5c = vec![strip_pem(&certificate)];
        x5c.extend(chain.iter().cloned());
        jwk["x5c"] = json!(x5c);
        let (kept, sealed) =
            self.kept(made.private_pem, encryption::SEAL_LABEL)?;
        Ok(json!({
            "kid": kid, "keyType": policy.key_type,
            "notAfter": made.record["notAfter"],
            "certificate": strip_pem(&certificate), "chain": chain,
            "publicJwk": jwk, "sealed": sealed, "privateKey": kept,
        }))
    }

    // What was done to a relationship's keys, on the audit log.
    fn key_changed(&self, action: &str, id: &str, why: &str, detail: Json) {
        let found = relationship(&self.shared, id);
        let family = found.as_ref().map_or("", |r| r.protocol());
        self.shared.deps.audit.audit(&json!({
            "action": action, "actor": "",
            "protocol": surface::family_of(family),
            "channel": "internal", "target": id,
            "summary": format!("{why} on the federation relationship {id}"),
            "detail": detail,
        }));
    }

    /// `rotate(id, why)`: a new encryption key, current from now on. The one
    /// it replaces decrypts for `federation.encryptionKeyGraceS` more. An
    /// act of an administrator's, who has the registers' turn. Answers the
    /// new key's id.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub fn rotate_key(
        self: &Arc<Self>,
        rt: &Handle,
        id: &str,
        why: &str,
    ) -> Result<String, NotDone> {
        let found = relationship(&self.shared, id);
        if let Some(why) = material::decrypts_nothing(id, found.as_ref()) {
            return Err(no(codes::STS_FED_0144, why));
        }
        let not_issued = |why: String| {
            tracing::error!(
                "{}federation: no encryption key could be issued for {id}: \
                 {why}",
                tag(codes::STS_FED_0142)
            );
            no(
                codes::STS_FED_0142,
                format!(
                    "No encryption key could be issued for \"{id}\": {why}"
                ),
            )
        };
        let Some(record) = found else {
            return Err(not_issued("it is gone".to_string()));
        };
        let row = self
            .made(rt, move |me| me.encryption_row(&record))
            .and_then(|made| made)
            .map_err(not_issued)?;
        let kid = text(&row, "kid");
        let settings = &self.shared.deps.settings;
        let grace = settings.value_of("federation.encryptionKeyGraceS");
        let grace_ms = grace.as_int() as f64 * 1000.0;
        let rows = self.change(Turns::Held, id, |record, _| {
            let now = now_ms_f64();
            let rows = material::rotated(record, row.clone(), now, grace_ms);
            material::write_keys(record, &rows);
            Some(rows)
        });
        let rows = match rows {
            Ok(Some(rows)) => rows,
            Ok(None) => return Err(not_issued("it is gone".to_string())),
            Err(why) => return Err(not_issued(why)),
        };
        self.key_changed(
            "federation.encryption-key",
            id,
            why,
            json!({ "keys": named(&rows) }),
        );
        Ok(kid)
    }

    /// `retireDue()`: the encryption keys whose grace is over, let go of in
    /// this realm. Answers how many.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn retire_keys(&self) -> usize {
        let now = now_ms_f64();
        let mut gone = 0;
        for entry in relationships(&self.shared).iter() {
            let record = record_of(entry);
            if !record.is_relying() || material::retired(&record, now).is_none()
            {
                continue;
            }
            let kept = self.change(Turns::Taken, record.id(), |record, _| {
                let before = rules::encryption_keys(record).len();
                let rows = material::retired(record, now)?;
                material::write_keys(record, &rows);
                Some((before - rows.len(), rows))
            });
            match kept {
                Ok(Some((count, rows))) => {
                    gone += count;
                    self.key_changed(
                        "federation.encryption-key",
                        record.id(),
                        "the encryption key its grace period covered was \
                         retired",
                        json!({ "keys": named(&rows) }),
                    );
                }
                Ok(None) => {}
                Err(why) => tracing::error!(
                    "{}federation: the retired encryption key of {} could \
                     not be removed; it decrypts nothing already, and the \
                     next run tries again: {why}",
                    tag(codes::STS_FED_0145),
                    record.id()
                ),
            }
        }
        gone
    }

    // A client certificate, as a row of the relationship's entry.
    fn client_row(&self, id: &str, caller: &str) -> Result<Json, String> {
        let made =
            self.certified(id, CLIENT_CA, CLIENT_KEY, "tls-client", "client")?;
        let certificate = text(&made.record, "certificatePem");
        let der = der_of(&certificate)?;
        let facts = sts_pki::fields::certificate_facts(&der)?;
        let (kept, sealed) =
            self.kept(made.private_pem, material::CLIENT_SEAL_LABEL)?;
        Ok(json!({
            "v": 1,
            "certificate": strip_pem(&certificate),
            "chain": chain_of(&made.record),
            "x5tS256": sts_oauth::mtls::certificate_thumbprint(&der),
            "serialHex": made.record["serialHex"],
            "subject": facts.subject,
            "issuer": facts.issuer,
            "keyAlg": CLIENT_KEY,
            "notBefore": made.record["notBefore"],
            "notAfter": made.record["notAfter"],
            "createdAt": now_ms_f64() as i64,
            "sealed": sealed,
            "privateKey": kept,
            "issuedIn": {
                "realm": realm::current_id(), "relationship": id,
                "caller": caller, "pid": std::process::id(),
                "at": sts_core::time::iso_now(),
            },
        }))
    }

    /// `issue(id, why, caller)`: a new client certificate. With `replaces`
    /// false, one that somebody else wrote meanwhile is answered instead.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub fn issue_client_certificate(
        self: &Arc<Self>,
        rt: &Handle,
        id: &str,
        why: &str,
        caller: &str,
        turns: Turns,
        replaces: bool,
    ) -> Result<Json, NotDone> {
        let not_issued = |why: String| {
            tracing::error!(
                "{}federation: no client certificate could be issued for \
                 {id}: {why}",
                tag(codes::STS_FED_0252)
            );
            no(
                codes::STS_FED_0252,
                format!(
                    "No client certificate could be issued for \"{id}\": \
                     {why}"
                ),
            )
        };
        match relationship(&self.shared, id) {
            None => {
                return Err(no(
                    codes::STS_FED_0252,
                    format!(
                        "There is no federation relationship called \"{id}\"."
                    ),
                ))
            }
            Some(one) if !material::presents_certificate(&one) => {
                return Err(no(
                    codes::STS_FED_0252,
                    format!(
                        "\"{id}\" is not an OpenID Connect relationship held \
                         to fedFapi 1-advanced, the one kind that presents a \
                         client certificate."
                    ),
                ))
            }
            Some(_) => {}
        }
        let (named, by) = (id.to_string(), caller.to_string());
        let row = self
            .made(rt, move |me| me.client_row(&named, &by))
            .and_then(|made| made)
            .map_err(not_issued)?;
        let mut others = None;
        let written = self.change(turns, id, |record, _| {
            others = material::usable_certificate(record, now_ms_f64())
                .filter(|_| !replaces);
            if others.is_some() {
                return None;
            }
            record.set(material::CLIENT_CERTIFICATE, row.to_string());
            Some(())
        });
        if let Some(theirs) = others {
            return Ok(theirs);
        }
        match written {
            Ok(Some(())) => {}
            Ok(None) => return Err(not_issued("it is gone".to_string())),
            Err(why) => return Err(not_issued(why)),
        }
        tracing::info!(
            "federation: {id} has a new TLS client certificate, serial {}, \
             x5t#S256 {}, until {}.",
            text(&row, "serialHex"),
            text(&row, "x5tS256"),
            text(&row, "notAfter")
        );
        self.key_changed(
            "federation.client-certificate",
            id,
            why,
            json!({ "serial": row["serialHex"], "notAfter": row["notAfter"] }),
        );
        Ok(row)
    }

    /// `renewDue()`: a certificate for every relationship of this realm
    /// that needs one and has none, or whose own ends soon. Answers how
    /// many were issued, and how many could not be.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn renew_certificates(self: &Arc<Self>, rt: &Handle) -> (usize, usize) {
        let days = self
            .shared
            .deps
            .settings
            .value_of("federation.clientCertificateRenewDays")
            .as_int() as f64;
        let now = now_ms_f64();
        let (mut issued, mut unissued) = (0, 0);
        for entry in relationships(&self.shared).iter() {
            let record = record_of(entry);
            if !material::presents_certificate(&record)
                || !material::certificate_is_due(&record, now, days)
            {
                continue;
            }
            let held = material::usable_certificate(&record, now).is_some();
            let why = if held {
                "the client certificate was renewed before it expires"
            } else {
                "a client certificate was issued by the scheduler"
            };
            let made = self.issue_client_certificate(
                rt,
                record.id(),
                why,
                "the scheduler job federation.client-certificate-renew",
                Turns::Taken,
                held,
            );
            match made {
                Ok(_) => issued += 1,
                Err(_) => unissued += 1,
            }
        }
        (issued, unissued)
    }

    /// `materialFor(record)`: what is presented to the partner, issued first
    /// where there is none to use.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn client_identity(
        self: &Arc<Self>,
        rt: &Handle,
        record: &Record,
    ) -> Result<(Identity, Json), String> {
        let id = record.id();
        let now = now_ms_f64();
        let held = relationship(&self.shared, id)
            .and_then(|one| material::usable_certificate(&one, now));
        let row = match held {
            Some(row) => row,
            None => self
                .issue_client_certificate(
                    rt,
                    id,
                    "a client certificate was issued at the first sign-in \
                     that needed one",
                    "a request that found no usable certificate",
                    Turns::Taken,
                    false,
                )
                .map_err(|no| no.why)?,
        };
        let from = &row["issuedIn"];
        if from.is_object()
            && (from["realm"] != realm::current_id().as_str()
                || from["relationship"] != id)
        {
            tracing::warn!(
                "{}federation: {id} presents the TLS client certificate {}, \
                 which was issued for another realm or relationship, so it \
                 was copied.",
                tag(codes::STS_FED_0258),
                text(&row, "serialHex")
            );
        }
        let kept = text(&row, "privateKey");
        let key_pem = if row["sealed"] == true {
            Keys(&self.shared.deps)
                .open(&kept, material::CLIENT_SEAL_LABEL)
                .ok_or("the client certificate's private key will not open")?
        } else {
            kept
        };
        let identity = Identity {
            certificate_pem: material::certificate_pems(&row).concat(),
            key_pem,
        };
        Ok((identity, row))
    }
}

fn named(rows: &[Json]) -> String {
    let one =
        |row: &Json| format!("{}:{}", text(row, "kid"), text(row, "state"));
    rows.iter().map(one).collect::<Vec<_>>().join(", ")
}

impl Turn<'_> {
    /// Asks with this relationship's client certificate, or says why there
    /// is none to present.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn presenting(
        &self,
        record: &Record,
        name: &str,
        ask: impl FnOnce(Identity) -> Fetched,
    ) -> Fetched {
        match self.fed.client_identity(self.rt, record) {
            Ok((identity, _)) => ask(identity),
            Err(why) => {
                let url = record.text(name);
                Fetched::failed(url, codes::STS_FED_0252, why)
            }
        }
    }

    fn published(&self, kind: &'static str, body: String) -> Response {
        let mut out = sts_http::typed_text(kind, body);
        out.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        out
    }

    /// `metadataEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn metadata(&mut self) -> Step<Response> {
        let id = self.arrived.last_segment();
        let Some(record) =
            relationship(&self.fed.shared, &id).filter(material::has_metadata)
        else {
            let why = format!(
                "There is no SAML or WS-Federation service-provider-side \
                 relationship called \"{id}\". An OpenID Connect \
                 relationship publishes its encryption key at {}/{{id}} \
                 instead, and a plain OAuth 2.0 one publishes nothing.",
                surface::path("jwks")
            );
            self.named = id;
            return Err(Refused::new(
                404,
                codes::STS_FED_0003,
                "No such metadata",
                why,
            ));
        };
        let deps = self.deps();
        let signing = if record.protocol() == "wsfed" {
            String::new()
        } else {
            let root = self.fed.pki.get().and_then(|pki| pki.service_root());
            let root = root.map(|row| text(&row, "certificatePem"));
            let signer = crate::saml::xml_signer(
                &deps.persistence,
                &deps.certifier,
                &deps.settings,
                &deps.mode,
                root.as_deref().filter(|pem| !pem.is_empty()),
            )
            .ok_or_else(|| failed("this realm has no key to sign XML with"))?;
            sts_saml::assertion::x509_data_xml(
                &signer.cert_pem,
                &signer.chain_pem,
            )
        };
        let format = deps.settings.value_of("federation.spNameIdFormat");
        let xml = material::metadata(
            &self.arrived.base,
            &record,
            &signing,
            format.as_str(),
        );
        Ok(self.published("application/samlmetadata+xml", xml))
    }

    /// `jwksEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jwks(&mut self) -> Step<Response> {
        let id = self.arrived.last_segment();
        let ours = |r: &Record| r.is_relying() && r.protocol() == "oidc";
        let Some(record) = relationship(&self.fed.shared, &id).filter(ours)
        else {
            let why = format!(
                "There is no OpenID Connect service-provider-side \
                 relationship called \"{id}\". A SAML 2.0 or WS-Federation \
                 relationship publishes its encryption key in its metadata \
                 at {}/{{id}}.",
                surface::path("metadata")
            );
            self.named = id;
            return Err(Refused::new(
                404,
                codes::STS_FED_0146,
                "No such key set",
                why,
            ));
        };
        let keys: Vec<Json> =
            material::public_jwk(&record).into_iter().collect();
        let body = json!({ "keys": keys }).to_string();
        Ok(self.published("application/jwk-set+json; charset=utf-8", body))
    }
}
