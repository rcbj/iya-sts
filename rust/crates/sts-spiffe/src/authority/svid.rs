// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SVIDs a realm's authorities sign, and the validation of a JWT-SVID.
//!
//! What a certificate says is decided here and never by a certificate
//! signing request: only its public key is read. An SVID names a SPIFFE ID
//! of the realm's own trust domain or is not minted, and no certificate
//! outlives the authority that signed it.
//!
//! **Nothing minted is kept.** The caller records what it needs from the
//! answer, a certificate by its digest.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::jws::{
    decode_jws, sign_jws, verify_jws, ClaimChecks, SignOptions,
};
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_pki::authority::hierarchy::{ms_of, LeafSpec};
use sts_pki::der;
use sts_pki::fields::certificate_facts;
use sts_pki::x509::issue::issue_certificate;
use sts_pki::x509::keys::der_to_pem;

use super::{
    ca_extensions, ca_subject, der_of, generate, iso, key_type,
    known_key_types, later, named, ActiveAuthority, Authorities,
    SpiffeAuthority, KEY_TYPES, USE_CASE,
};
use crate::id::{trust_domain_id, SpiffeId};
use crate::{js, model};

/// What a caller says of an SVID beside its id.
#[derive(Clone, Debug, Default)]
pub struct SvidAsk {
    /// Seconds; the setting's where it is not positive.
    pub ttl: i64,
    /// The certificate's subject; `spiffe.svidSubject` for ''.
    pub subject: String,
    pub dns_names: Vec<String>,
    /// `spiffe.x509KeyType` for ''; read where the key is made here.
    pub key_type: String,
    pub hint: String,
}

/// The facts the directory files an identity by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateNote {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub valid_from: String,
    pub valid_to: String,
    pub fingerprint256: String,
}

/// A private key made here, handed to its owner and kept nowhere.
#[derive(Clone, PartialEq, Eq)]
pub struct SvidKey {
    pub key_type: &'static str,
    pub pem: String,
    /// PKCS#8.
    pub der: Vec<u8>,
}

/// An X509-SVID.
#[derive(Clone)]
pub struct X509Svid {
    pub spiffe_id: String,
    /// Leaf first; the trust anchor is never in it.
    pub chain_pem: Vec<String>,
    pub chain_der: Vec<Vec<u8>>,
    /// `None` where the caller brought its own.
    pub key: Option<SvidKey>,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    /// Seconds since the epoch.
    pub expires_at: i64,
    pub hint: String,
    /// `None` where the certificate could not be read back.
    pub certificate: Option<CertificateNote>,
}

/// A certificate authority for a downstream server (`downstreamCa()`).
#[derive(Clone)]
pub struct DownstreamCa {
    pub chain_pem: Vec<String>,
    pub chain_der: Vec<Vec<u8>>,
    pub private_key_pem: String,
    pub not_after: String,
    pub expires_at: i64,
}

/// A JWT-SVID.
#[derive(Clone)]
pub struct JwtSvid {
    pub spiffe_id: String,
    pub token: String,
    pub audiences: Vec<String>,
    pub expires_at: i64,
    pub issued_at: i64,
    pub jti: String,
    pub kid: String,
    pub alg: String,
    pub hint: String,
}

/// A JWT-SVID that verified.
#[derive(Clone, Debug, PartialEq)]
pub struct Validated {
    pub spiffe_id: String,
    pub trust_domain: String,
    pub claims: Json,
}

/// One that did not. `code` is recorded, never sent; there is none where
/// the realm could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: Option<ErrorCode>,
    pub reason: String,
}

fn refused(code: ErrorCode, reason: impl Into<String>) -> Refused {
    Refused {
        code: Some(code),
        reason: reason.into(),
    }
}

/// A key of a trust domain's bundle and what may be signed with it.
struct Verifier {
    kid: String,
    key: JwsKey,
    algorithms: Vec<String>,
}

/// What [`SpiffeAuthority::issue`] is told.
struct CertificateSpec {
    subject: String,
    public_key_pem: String,
    ttl: i64,
    extensions: Json,
}

struct Certificate {
    pem: String,
    der: Vec<u8>,
    serial_hex: String,
    not_before: String,
    not_after: String,
    issuers: Vec<String>,
}

/// `algorithmsFor(jwk)`: the key's own `alg`, or what its type signs with.
fn algorithms_for(jwk: &Json) -> Vec<String> {
    let own = js::text_or_empty(&jwk["alg"]);
    if !own.is_empty() {
        return vec![own];
    }
    let list: &[&str] = match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
        (Some("RSA"), _) => &["RS256", "RS384", "RS512", "PS256"],
        (Some("EC"), Some("P-384")) => &["ES384"],
        (Some("EC"), Some("P-521")) => &["ES512"],
        (Some("EC"), _) => &["ES256"],
        _ => &["EdDSA"],
    };
    list.iter().map(|a| a.to_string()).collect()
}

/// The SubjectPublicKeyInfo of a certificate signing request, as PEM.
fn csr_public_key(csr: &[u8]) -> Result<String, String> {
    let read = || {
        let outer = der::read(csr).filter(|e| e.tag == der::SEQUENCE)?;
        let parts = der::children(outer.content)?;
        let info = parts.first().filter(|e| e.tag == der::SEQUENCE)?;
        let fields = der::children(info.content)?;
        let [version, subject, key, ..] = fields.as_slice() else {
            return None;
        };
        (parts.len() == 3
            && version.tag == der::INTEGER
            && subject.tag == der::SEQUENCE
            && key.tag == der::SEQUENCE)
            .then(|| der_to_pem(key.raw, "PUBLIC KEY"))
    };
    read().ok_or_else(|| {
        "The certificate signing request could not be read: it is not a \
         PKCS#10 request"
            .to_string()
    })
}

/// `spiffeIdFromCsr(csr)`: the first SPIFFE ID among the URI
/// subjectAltNames a certificate signing request asks for, `None` where it
/// asks for none or cannot be read.
#[tracing::instrument(level = "debug", skip_all)]
pub fn spiffe_id_from_csr(csr: &[u8]) -> Option<String> {
    let (requests, alt_name) = (
        der::oid("1.2.840.113549.1.9.14").ok()?,
        der::oid("2.5.29.17").ok()?,
    );
    let outer = der::read(csr).filter(|e| e.tag == der::SEQUENCE)?;
    let parts = der::children(outer.content)?;
    let info = der::children(parts.first()?.content)?;
    let attributes = info.get(3).filter(|e| e.tag == 0xa0)?;
    for attribute in der::children(attributes.content)? {
        let fields = der::children(attribute.content)?;
        let [kind, values, ..] = fields.as_slice() else {
            return None;
        };
        if kind.raw != requests {
            continue;
        }
        for value in der::children(values.content)? {
            for extension in der::children(value.content)? {
                let fields = der::children(extension.content)?;
                let (Some(kind), Some(held)) = (fields.first(), fields.last())
                else {
                    return None;
                };
                if kind.raw != alt_name {
                    continue;
                }
                let names = der::read(held.content)?;
                let found = der::children(names.content)?
                    .iter()
                    .filter(|name| name.tag == 0x86)
                    .map(|n| String::from_utf8_lossy(n.content).into_owned())
                    .find(|id| SpiffeId::parse(id).is_ok());
                if found.is_some() {
                    return found;
                }
            }
        }
    }
    None
}

impl SpiffeAuthority {
    /// Every check of an SVID that comes before anything is signed: the id
    /// is one, of the trust domain this realm issues in
    /// (`refuseForeignDomain()`), and the realm is not being removed
    /// (`refuseRetiring()`).
    fn mintable(
        &self,
        realm: &str,
        held: &Authorities,
        id: &str,
        what: &str,
    ) -> Result<String, String> {
        let parsed = SpiffeId::parse(id)
            .map_err(|why| format!("Cannot mint {what} for {id}: {why}"))?;
        let mine = self.domain_of(realm, held);
        if parsed.trust_domain != mine {
            return Err(format!(
                "Cannot mint {what} for {}: this authority issues in the \
                 trust domain {} — the \"{}\" realm's — and {} is not it. An \
                 SVID naming a domain this authority does not own is one no \
                 bundle anywhere verifies.",
                parsed.id,
                trust_domain_id(&mine),
                named(realm),
                trust_domain_id(&parsed.trust_domain)
            ));
        }
        if let Some(why) = self.realms.retiring(realm) {
            tracing::info!(
                "{}spiffe: {what} was refused. {why}",
                tag(codes::STS_CORE_0121)
            );
            return Err(format!("Cannot mint {what}: {why}"));
        }
        Ok(parsed.id)
    }

    // Instrumented by its callers.
    fn active_for(
        &self,
        realm: &str,
        held: &Authorities,
    ) -> Result<ActiveAuthority, String> {
        self.active_of(realm, held).ok_or_else(|| {
            format!(
                "This trust domain has no X.509 authority in the \"{}\" realm.",
                named(realm)
            )
        })
    }

    /// `issueFromAuthority()`: one certificate from the authority in force,
    /// never outliving it.
    fn issue(
        &self,
        realm: &str,
        held: &Authorities,
        active: &ActiveAuthority,
        spec: CertificateSpec,
    ) -> Result<Certificate, String> {
        let now = self.clock.now_ms();
        let ends = ms_of(&active.not_after).ok_or_else(|| {
            "the X.509 authority does not say when it ends".to_string()
        })?;
        let until = later(now, spec.ttl).min(ends);
        if active.source == "pki" {
            let made = self
                .pki
                .issue_under(
                    realm,
                    USE_CASE,
                    &LeafSpec {
                        subject: Json::from(spec.subject),
                        public_key_pem: spec.public_key_pem,
                        profile: None,
                        not_before_ms: Some(now),
                        not_after_ms: until,
                        extensions: Some(spec.extensions),
                    },
                )
                .map_err(|refusal| refusal.errors.join(" "))?;
            return Ok(Certificate {
                pem: made.certificate_pem,
                der: made.certificate_der,
                serial_hex: made.serial_hex,
                not_before: made.not_before,
                not_after: made.not_after,
                issuers: made.issuer_chain_pem,
            });
        }
        let own = held
            .x509
            .first()
            .ok_or_else(|| "the realm holds no X.509 authority".to_string())?;
        let kind = key_type(&own.key_type).unwrap_or(&KEY_TYPES[0]);
        let made = issue_certificate(&json!({
            "subject": spec.subject,
            "subjectPublicKey": spec.public_key_pem,
            "signatureAlg": kind.sig_alg,
            "issuer": { "certificatePem": own.certificate_pem,
                        "privateKeyPem": own.private_key_pem,
                        "keyAlg": own.key_type },
            "notBefore": iso(now)?,
            "notAfter": iso(until)?,
            "extensions": spec.extensions,
        }))
        .map_err(|e| e.to_string())?;
        Ok(Certificate {
            pem: made.pem,
            der: made.der,
            serial_hex: made.serial_hex,
            not_before: made.not_before,
            not_after: made.not_after,
            issuers: Vec::new(),
        })
    }

    /// `issueLeaf()`.
    fn leaf(
        &self,
        realm: &str,
        held: &Authorities,
        id: String,
        public_key_pem: String,
        ask: &SvidAsk,
    ) -> Result<X509Svid, String> {
        let active = self.active_for(realm, held)?;
        let mut names = vec![json!({ "kind": "uri", "value": id })];
        let dns = ask.dns_names.iter().map(|n| js::trim(n));
        names.extend(
            dns.filter(|n| !n.is_empty())
                .map(|n| json!({ "kind": "dns", "value": n })),
        );
        let subject = if ask.subject.is_empty() {
            self.text(realm, "spiffe.svidSubject")
        } else {
            ask.subject.clone()
        };
        let made = self.issue(
            realm,
            held,
            &active,
            CertificateSpec {
                subject,
                public_key_pem,
                ttl: self.ttl(realm, ask.ttl, "spiffe.svidTtl"),
                extensions: json!({
                    "basicConstraints": { "present": true, "critical": true,
                                          "ca": false },
                    "keyUsage": { "present": true, "critical": true,
                                  "usages": ["digitalSignature"] },
                    "extKeyUsage": { "present": true,
                                     "usages": ["serverAuth", "clientAuth"] },
                    "subjectAltName": { "present": true, "critical": false,
                                        "names": names },
                    "subjectKeyIdentifier": { "present": true },
                    "authorityKeyIdentifier": { "present": true },
                }),
            },
        )?;
        let expires_at = seconds_of(&made.not_after)?;
        let certificate = note_of(&made.der);
        let mut chain_der = vec![made.der];
        for pem in &made.issuers {
            chain_der.push(der_of(pem)?);
        }
        let mut chain_pem = vec![made.pem];
        chain_pem.extend(made.issuers);
        Ok(X509Svid {
            spiffe_id: id,
            chain_pem,
            chain_der,
            key: None,
            serial_hex: made.serial_hex,
            not_before: made.not_before,
            not_after: made.not_after,
            expires_at,
            hint: ask.hint.clone(),
            certificate,
        })
    }

    // Instrumented by its callers.
    fn ttl(&self, realm: &str, asked: i64, key: &str) -> i64 {
        if asked > 0 {
            asked
        } else {
            self.number(realm, key)
        }
    }

    /// `mintX509Svid()`: an SVID over a key made here. CPU work.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub async fn mint_x509(
        &self,
        realm: &str,
        id: &str,
        ask: &SvidAsk,
    ) -> Result<X509Svid, String> {
        let held = self.ready(realm).await?;
        let id = self.mintable(realm, &held, id, "an X509-SVID")?;
        let wanted = if ask.key_type.is_empty() {
            self.text(realm, "spiffe.x509KeyType")
        } else {
            ask.key_type.clone()
        };
        let kind = key_type(&wanted).ok_or_else(|| {
            format!(
                "Cannot mint an X509-SVID for {id}: the key type {wanted} is \
                 not one of {} (spiffe.x509KeyType).",
                known_key_types()
            )
        })?;
        let (pem, public_pem) = generate(kind)?;
        let mut svid = self.leaf(realm, &held, id, public_pem, ask)?;
        svid.key = Some(SvidKey {
            key_type: kind.id,
            der: der_of(&pem)?,
            pem,
        });
        Ok(svid)
    }

    /// `signCsr()`: an SVID over the public key of a request. **Only that
    /// key is read**: not the subject, not the names, not an extension, and
    /// the request's own signature is not asked, as Node does not ask it —
    /// whoever holds no such key can do nothing with the certificate. CPU
    /// work.
    #[tracing::instrument(level = "debug", skip(self, csr, ask))]
    pub async fn sign_csr(
        &self,
        realm: &str,
        csr: &[u8],
        id: &str,
        ask: &SvidAsk,
    ) -> Result<X509Svid, String> {
        let held = self.ready(realm).await?;
        SpiffeId::parse(id)
            .map_err(|why| format!("Cannot sign a CSR for {id}: {why}"))?;
        let id = self.mintable(realm, &held, id, "an X509-SVID")?;
        let public_pem = csr_public_key(csr)?;
        self.leaf(realm, &held, id, public_pem, ask)
    }

    /// `downstreamCa()`: a CA that may sign leaves and no further CA. CPU
    /// work.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn downstream_ca(
        &self,
        realm: &str,
        ttl: i64,
    ) -> Result<DownstreamCa, String> {
        let held = self.ready(realm).await?;
        let active = self.active_for(realm, &held)?;
        let kind = key_type(&active.key_type).unwrap_or(&KEY_TYPES[0]);
        let (private_key_pem, public_key_pem) = generate(kind)?;
        let domain = self.domain_of(realm, &held);
        let template = self.text(realm, "spiffe.caSubject");
        let made = self.issue(
            realm,
            &held,
            &active,
            CertificateSpec {
                subject: ca_subject(&template, "downstream CA", &domain)?,
                public_key_pem,
                ttl: self.ttl(realm, ttl, "spiffe.caTtl"),
                extensions: ca_extensions(0, &domain, true),
            },
        )?;
        let issuers = if made.issuers.is_empty() {
            vec![active.certificate_pem]
        } else {
            made.issuers
        };
        let mut chain_der = vec![made.der];
        for pem in &issuers {
            chain_der.push(der_of(pem)?);
        }
        let mut chain_pem = vec![made.pem];
        chain_pem.extend(issuers);
        Ok(DownstreamCa {
            chain_pem,
            chain_der,
            private_key_pem,
            expires_at: seconds_of(&made.not_after)?,
            not_after: made.not_after,
        })
    }

    /// `mintJwtSvid()`. CPU work.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub async fn mint_jwt(
        &self,
        realm: &str,
        id: &str,
        audiences: &[String],
        ask: &SvidAsk,
    ) -> Result<JwtSvid, String> {
        let held = self.ready(realm).await?;
        let id = self.mintable(realm, &held, id, "a JWT-SVID")?;
        let audiences: Vec<String> = audiences
            .iter()
            .map(|a| js::trim(a).to_string())
            .filter(|a| !a.is_empty())
            .collect();
        let aud = match audiences.as_slice() {
            [] => {
                return Err("A JWT-SVID must name at least one audience.".into())
            }
            [one] => Json::from(one.as_str()),
            many => json!(many),
        };
        let authority = held.jwt.first().ok_or_else(|| {
            format!("The \"{}\" realm has no JWT authority.", named(realm))
        })?;
        let issued_at = self.clock.now_ms().div_euclid(1000);
        let ttl = self.ttl(realm, ask.ttl, "spiffe.jwtSvidTtl");
        let expires_at = issued_at.saturating_add(ttl);
        let jti = sts_crypto::b64::encode(&self.random.bytes(12)?);
        let mut claims = Map::new();
        claims.insert("sub".into(), Json::from(id.as_str()));
        claims.insert("aud".into(), aud);
        claims.insert("exp".into(), Json::from(expires_at));
        claims.insert("iat".into(), Json::from(issued_at));
        claims.insert("jti".into(), Json::from(jti.as_str()));
        let typ = model::registry("jwt-svid-typ")?
            .first()
            .copied()
            .ok_or_else(|| "the model names no JWT-SVID typ".to_string())?;
        let mut header = Map::new();
        header.insert("typ".into(), Json::from(typ));
        let token = JwsKey::from_pem(&authority.private_key_pem)
            .and_then(|key| {
                sign_jws(
                    &claims,
                    &key,
                    &SignOptions {
                        algorithm: Some(authority.alg.clone()),
                        header,
                        keyid: Some(authority.id.clone()),
                        now: Some(issued_at),
                        ..SignOptions::default()
                    },
                )
            })
            .map_err(|e| e.to_string())?;
        model::hold(
            "jwt-svid-claims",
            &Json::Object(claims),
            "a minted JWT-SVID's claims",
        );
        model::hold(
            "jwt-svid-header",
            &json!({ "alg": authority.alg, "kid": authority.id, "typ": typ }),
            "a minted JWT-SVID's header",
        );
        Ok(JwtSvid {
            spiffe_id: id,
            token,
            audiences,
            expires_at,
            issued_at,
            jti,
            kid: authority.id.clone(),
            alg: authority.alg.clone(),
            hint: ask.hint.clone(),
        })
    }

    /// `validateJwtSvid()`: signed by a key of the trust domain its `sub`
    /// names, in its time with no allowance, and for this audience. A
    /// foreign trust domain is one whose bundle this realm federated, was
    /// not told to stop trusting, and does not serve itself.
    #[tracing::instrument(level = "debug", skip(self, token))]
    pub async fn validate_jwt(
        &self,
        realm: &str,
        token: &str,
        audience: &str,
    ) -> Result<Validated, Refused> {
        let unknown = |reason| Refused { code: None, reason };
        let held = self.ready(realm).await.map_err(unknown)?;
        let (text, wanted) = (js::trim(token), js::trim(audience));
        for (value, field) in [(text, "svid"), (wanted, "audience")] {
            if value.is_empty() {
                let none = model::refusal(
                    "ValidateJWTSVIDRequest",
                    field,
                    "empty",
                    None,
                    "",
                )
                .map_err(unknown)?;
                return Err(refused(none.code, none.message));
            }
        }
        let unverified =
            decode_jws(text).filter(|read| js::truthy(&read.payload));
        let Some(unverified) = unverified else {
            return Err(refused(codes::STS_SPIFFE_0033, "That is not a JWT."));
        };
        let sub = js::text_or_empty(&unverified.payload["sub"]);
        let subject = SpiffeId::parse(&sub).map_err(|why| {
            refused(
                codes::STS_SPIFFE_0034,
                format!(
                    "The sub claim of a JWT-SVID is a SPIFFE ID; this one is \
                     not: {why}"
                ),
            )
        })?;
        let domain = &subject.trust_domain;
        let mine = self.domain_of(realm, &held);
        let own = *domain == mine;
        let candidates = if own {
            Some(own_verifiers(&held))
        } else {
            self.foreign_verifiers(realm, domain).map_err(unknown)?
        };
        let Some(candidates) = candidates else {
            return Err(refused(
                codes::STS_SPIFFE_0035,
                format!(
                    "This service holds no JWT bundle for the trust domain \
                     {domain}, so nothing here can verify that SVID. Its own \
                     trust domain is {mine}; a foreign one has to be \
                     federated first."
                ),
            ));
        };
        let kid = &unverified.header["kid"];
        let usable: Vec<&Verifier> = candidates
            .iter()
            .filter(|v| !js::truthy(kid) || *kid == v.kid.as_str())
            .collect();
        if usable.is_empty() {
            return Err(refused(
                codes::STS_SPIFFE_0036,
                format!(
                    "No key in the {domain} bundle has the kid {}.",
                    js::text_or_empty(kid)
                ),
            ));
        }
        let now = self.clock.now_ms().div_euclid(1000);
        let checks = ClaimChecks {
            issuer: None,
            audience: vec![wanted.to_string()],
            clock_tolerance: 0,
            now: Some(now),
        };
        let mut last = "The SVID did not verify.".to_string();
        let mut verified = None;
        for one in usable {
            let algorithms: Vec<&str> =
                one.algorithms.iter().map(String::as_str).collect();
            let key = if own {
                one.key.clone().held_to_rfc_floor()
            } else {
                one.key.clone()
            };
            match verify_jws(
                text,
                &key,
                Some(&algorithms),
                &checks,
                KeyPolicy::STRICT,
            ) {
                // At its very second it has expired (RFC 7519, 4.1.4).
                Ok(c) if c["exp"].as_f64().is_some_and(|e| now as f64 >= e) => {
                    last = "jwt expired".into();
                }
                Ok(claims) => {
                    verified = Some(claims);
                    break;
                }
                Err(e) => last = e.to_string(),
            }
        }
        let Some(claims) = verified else {
            return Err(refused(codes::STS_SPIFFE_0037, last));
        };
        if js::text_or_empty(&claims["sub"]) != subject.id {
            return Err(refused(
                codes::STS_SPIFFE_0038,
                "The verified sub is not the one presented.",
            ));
        }
        Ok(Validated {
            spiffe_id: subject.id,
            trust_domain: subject.trust_domain,
            claims,
        })
    }

    /// The JWT keys of a federated bundle, `None` where there is no bundle
    /// this realm may verify with.
    fn foreign_verifiers(
        &self,
        realm: &str,
        domain: &str,
    ) -> Result<Option<Vec<Verifier>>, String> {
        if !self.federation.trusts(realm, domain) {
            return Ok(None);
        }
        let Some(foreign) = self.federated_bundle(realm, domain)? else {
            return Ok(None);
        };
        let keys = foreign.keys("jwt-svid").filter_map(|jwk| {
            // A bundle's `use` is this format's own and was asked above; the
            // JOSE reader would take it for a key that may not verify.
            let mut plain = jwk.clone();
            if let Some(members) = plain.as_object_mut() {
                members.remove("use");
                members.remove("key_ops");
            }
            // A shared secret is not a key anybody may publish, and one read
            // out of a bundle would let every reader sign.
            let key = JwsKey::from_jwk(&plain)
                .and_then(|key| key.public_key().map(|_| key));
            match key {
                Ok(key) => Some(Verifier {
                    kid: js::text_or_empty(&jwk["kid"]),
                    key,
                    algorithms: algorithms_for(jwk),
                }),
                Err(e) => {
                    tracing::warn!(
                        "spiffe: a JWT key in the {domain} bundle could not \
                         be read and was skipped: {e}"
                    );
                    None
                }
            }
        });
        Ok(Some(keys.collect()))
    }
}

fn own_verifiers(held: &Authorities) -> Vec<Verifier> {
    let read = |a: &super::JwtAuthority| {
        let key = JwsKey::from_pem(&a.public_key_pem).ok()?;
        Some(Verifier {
            kid: a.id.clone(),
            key,
            algorithms: vec![a.alg.clone()],
        })
    };
    held.jwt.iter().filter_map(read).collect()
}

fn seconds_of(iso: &str) -> Result<i64, String> {
    ms_of(iso)
        .map(|ms| ms.div_euclid(1000))
        .ok_or_else(|| format!("{iso} is not a time"))
}

/// `certificateFacts()`.
fn note_of(der: &[u8]) -> Option<CertificateNote> {
    match certificate_facts(der) {
        Ok(facts) => Some(CertificateNote {
            subject: facts.subject,
            issuer: facts.issuer,
            serial_number: facts.serial_hex.to_uppercase(),
            valid_from: facts.valid_from,
            valid_to: facts.valid_to,
            fingerprint256: facts.fingerprint256,
        }),
        Err(e) => {
            tracing::error!(
                "{}spiffe: the certificate just issued could not be read \
                 back for the directory, and the SVID is unaffected: {e}",
                tag(codes::STS_SPIFFE_0044)
            );
            None
        }
    }
}
