// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SD-JWT VC (`dc+sd-jwt`, RFC 9901): `vc_issuer.ts`'s `buildSdJwtVc()` and
//! `vc_verifier.ts`'s `verifyPresentation()`.
//!
//! WHO THE ISSUER IS, AND WHETHER IT IS TRUSTED, is behind
//! [`IssuerSignatures`]; what is here is that the issuer signed every
//! Disclosure presented and that the holder's key signed exactly these
//! bytes for this request.

use async_trait::async_trait;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_crypto::algorithms::{Registry, SignaturePolicy};
use sts_crypto::jws::{verify_compact_under, VerifyOptions};
use sts_crypto::jws_alg::Hash;
use sts_crypto::keys::{JwsKey, KeyPolicy};
use sts_oauth::js::{node_segment_json, truthy};

use crate::algorithms::{alg_of, Algorithms};
use crate::checks::Checks;
use crate::jose_cose::{disclosure, disclosure_digest};
use crate::js;
use crate::jws::sign_compact;
use crate::multikey::resolve_verification_method;
use crate::ports::{HeldKey, Randomness};
use crate::status_codec::Reference;
use crate::{VcError, VcResult};

pub const MEDIA_TYPE: &str = "dc+sd-jwt";

/// The key a credential is bound to, which a proof of possession showed.
#[derive(Debug, Clone, Copy)]
pub enum Holder<'a> {
    Jwk(&'a Json),
    /// A DID URL the proof was signed as.
    Kid(&'a str),
}

/// A credential to be issued.
pub struct NewSdJwtVc<'a> {
    pub issuer: &'a str,
    pub vct: &'a str,
    /// The person, whose `sub` is always in the clear. Every other claim is
    /// behind a Disclosure of its own.
    pub sub: &'a str,
    pub claims: &'a Map<String, Json>,
    pub holder: Holder<'a>,
    /// Rounded, so that they name no one credential (`unlinkableTimes()`).
    pub nbf: i64,
    pub exp: i64,
    pub status: Option<&'a Reference>,
    /// The certificate members of the header (`x5c`, `x5t#S256`), or none.
    pub certificate_header: Map<String, Json>,
}

/// An issued credential. Its Disclosures hold the claims in the clear: the
/// text goes to the wallet, and only a digest of `issuer_jwt` is recorded.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuedSdJwtVc {
    pub credential: String,
    pub issuer_jwt: String,
    pub payload: Json,
    pub disclosures: usize,
}

/// `buildSdJwtVc()`, with one decoy digest, so that their number does not
/// say how many claims there are. The signature is awaited CPU work.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn issue(
    new: NewSdJwtVc<'_>,
    key: &dyn HeldKey,
    random: &dyn Randomness,
) -> VcResult<IssuedSdJwtVc> {
    let mut disclosures = Vec::new();
    for (name, value) in js::members(new.claims) {
        if name != "sub" {
            disclosures.push(disclosure(&random.bytes(16)?, Some(name), value));
        }
    }
    let decoy = sts_crypto::b64::encode(&random.bytes(16)?);
    let mut digests: Vec<String> = disclosures
        .iter()
        .chain([&decoy])
        .map(|one| disclosure_digest(one))
        .collect();
    digests.sort();
    let mut payload = json!({
        "iss": new.issuer,
        "iat": new.nbf,
        "nbf": new.nbf,
        "exp": new.exp,
        "vct": new.vct,
        "sub": new.sub,
        "cnf": match new.holder {
            Holder::Jwk(jwk) => json!({ "jwk": jwk }),
            Holder::Kid(kid) => json!({ "kid": kid }),
        },
        "_sd_alg": "sha-256",
        "_sd": digests,
    });
    if let Some(status) = new.status {
        payload["status"] = status.to_json();
    }
    let mut header = Map::new();
    header.insert("typ".to_string(), Json::from(MEDIA_TYPE));
    header.extend(new.certificate_header);
    for (name, value) in
        [("alg", key.alg()), ("typ", MEDIA_TYPE), ("kid", key.kid())]
    {
        header.insert(name.to_string(), Json::from(value));
    }
    let issuer_jwt = sign_compact(header, &payload, key).await?;
    let mut parts = vec![issuer_jwt.as_str()];
    parts.extend(disclosures.iter().map(String::as_str));
    Ok(IssuedSdJwtVc {
        credential: format!("{}~", parts.join("~")),
        disclosures: disclosures.len(),
        payload,
        issuer_jwt,
    })
}

/// The issuer of a credential: whose signature is accepted.
#[async_trait]
pub trait IssuerSignatures: Send + Sync {
    /// Verifies an issuer-signed JWT with a key of an issuer this realm
    /// trusts, and answers the certificate that key came with, if any. It
    /// asks the realm's accept lists, and is CPU work.
    async fn verify(&self, issuer_jwt: &str) -> VcResult<Option<String>>;
    /// The key of a version of a did:web this realm publishes, for a holder
    /// bound by one (`hostedKey(kid)`).
    fn hosted_key(&self, kid: &str) -> Option<Json>;
}

/// `VcVerifier.claimText()`: a claim that is text, a number or a boolean.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claim_text(value: Option<&Json>) -> String {
    match value {
        Some(Json::String(_) | Json::Number(_) | Json::Bool(_)) => {
            js::text(value)
        }
        _ => String::new(),
    }
}

/// `^did:web:[^?#]+\?versionId=[1-9][0-9]*#.+$`.
fn versioned_did_web(kid: &str) -> bool {
    let split = kid
        .strip_prefix("did:web:")
        .and_then(|rest| rest.split_once("?versionId="))
        .and_then(|(did, rest)| Some((did, rest.split_once('#')?)));
    split.is_some_and(|(did, (version, fragment))| {
        !did.is_empty()
            && !did.contains(['?', '#'])
            && version.starts_with(|c| matches!(c, '1'..='9'))
            && version.bytes().all(|b| b.is_ascii_digit())
            && !fragment.is_empty()
            && !fragment.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
    })
}

/// `cnfKeyOf()`: the holder's key a credential names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn holder_key(
    cnf: Option<&Json>,
    issuers: &dyn IssuerSignatures,
) -> Option<Json> {
    let cnf = cnf?;
    if let Some(jwk) = cnf.get("jwk").filter(|jwk| truthy(Some(jwk))) {
        return Some(jwk.clone());
    }
    let kid = cnf.get("kid")?.as_str()?;
    if versioned_did_web(kid) {
        return issuers.hosted_key(kid);
    }
    let named = kid
        .strip_prefix("did:jwk:")
        .or_else(|| kid.strip_prefix("did:key:"))
        .and_then(|rest| rest.split_once('#'))
        .is_some_and(|(id, fragment)| !id.is_empty() && !fragment.is_empty());
    if !named {
        return None;
    }
    resolve_verification_method(kid).ok().map(|found| found.jwk)
}

/// `sdHashOf()`, or `None` for a digest that is not read here.
fn digest_of(alg: &str, text: &str) -> Option<String> {
    let hash = match alg.to_lowercase().as_str() {
        "sha-256" => Hash::Sha256,
        "sha-384" => Hash::Sha384,
        "sha-512" => Hash::Sha512,
        _ => return None,
    };
    Some(sts_crypto::b64::encode(&hash.digest(text.as_bytes())))
}

/// What a presentation is checked against.
pub struct Request<'a> {
    pub nonce: &'a str,
    /// The Verifier's Client Identifier, or the origin.
    pub audience: &'a str,
    /// Whether that is the origin of a Digital Credentials API request.
    pub by_origin: bool,
    pub vct: &'a str,
    /// Whether a sign-in chose the type, and not `oid4vp.expectedVct`.
    pub own_vct: bool,
    /// The claims the DCQL query asked for.
    pub requested: &'a [String],
    /// `oid4vp.kbMaxAgeS`.
    pub binding_max_age_s: i64,
    pub now_s: i64,
}

/// What a presentation held.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SdJwtContents {
    pub vct: String,
    pub sub: String,
    /// The issuer-signed JWT, for the digest a record keeps of it. Never
    /// stored itself.
    pub issuer_jwt: String,
    pub credential_claims: Json,
    pub issuer_certificate_pem: Option<String>,
    pub claims: Map<String, Json>,
    /// The names of the claims that were behind a Disclosure.
    pub disclosed: Vec<String>,
    pub extra_disclosed: Vec<String>,
    /// The key the credential names. The presenter holds it only where the
    /// presentation verified.
    pub holder_jwk: Option<Json>,
}

/// A presentation as it was read, and what each check of it answered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SdJwtReport {
    pub checks: Checks,
    pub contents: SdJwtContents,
}

/// A presentation every check of which passed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedSdJwt {
    contents: SdJwtContents,
}

impl VerifiedSdJwt {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn contents(&self) -> &SdJwtContents {
        &self.contents
    }
}

impl SdJwtReport {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        self.checks.ok()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(self) -> Option<VerifiedSdJwt> {
        self.ok().then_some(VerifiedSdJwt {
            contents: self.contents,
        })
    }
}

/// Every digest the issuer signed, wherever it is in the payload.
fn signed_digests<'a>(node: &'a Json, out: &mut Vec<&'a str>) {
    match node {
        Json::Array(list) => {
            for item in list {
                match item.get("...").and_then(Json::as_str) {
                    Some(digest) => out.push(digest),
                    None => signed_digests(item, out),
                }
            }
        }
        Json::Object(map) => {
            for (name, value) in map {
                match value {
                    Json::Array(list) if name == "_sd" => {
                        out.extend(list.iter().filter_map(Json::as_str));
                    }
                    other => signed_digests(other, out),
                }
            }
        }
        _ => {}
    }
}

#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn segments(jws: &str) -> VcResult<(Json, Json)> {
    let mut parts = jws.split('.');
    let mut next = || {
        node_segment_json(parts.next().unwrap_or(""))
            .map_err(|e| VcError::new(e.to_string()))
    };
    let (header, payload) = (next()?, next()?);
    if header.is_null() || payload.is_null() {
        return Err(VcError::new("a segment of it is null."));
    }
    Ok((header, payload))
}

/// Verifies presentations for the ambient realm.
pub struct SdJwtVerifier<'a> {
    pub algorithms: &'a Algorithms,
    /// The realm's accept lists.
    pub policy: &'a dyn SignaturePolicy,
    pub key_policy: KeyPolicy,
    pub issuers: &'a dyn IssuerSignatures,
}

impl SdJwtVerifier<'_> {
    /// `verifyPresentation()`: `<Issuer-signed JWT>~<Disclosure>*~<KB-JWT>`.
    /// CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify(
        &self,
        presentation: &str,
        asked: &Request<'_>,
    ) -> SdJwtReport {
        let mut report = SdJwtReport::default();
        let checks = &mut report.checks;
        let contents = &mut report.contents;
        let Some((unbound, binding)) = presentation.rsplit_once('~') else {
            checks.add(
                "Format",
                false,
                "a presentation is <Issuer-signed \
                 JWT>~<Disclosure>*~<KB-JWT>; this has 1 part(s).",
            );
            return report;
        };
        let mut parts = unbound.split('~');
        let issuer_jwt = parts.next().unwrap_or("");
        let disclosures: Vec<&str> =
            parts.filter(|one| !one.is_empty()).collect();
        checks.add(
            "Format",
            true,
            format!(
                "SD-JWT+KB with {} Disclosure(s) and a Key Binding JWT.",
                disclosures.len()
            ),
        );
        let (header, payload) = match segments(issuer_jwt) {
            Ok(read) => read,
            Err(e) => {
                let detail = format!("cannot be decoded: {}", e);
                checks.add("Issuer-signed JWT", false, detail);
                return report;
            }
        };
        contents.vct = claim_text(payload.get("vct"));
        contents.sub = claim_text(payload.get("sub"));
        contents.issuer_jwt = issuer_jwt.to_string();
        let typ = js::text(header.get("typ"));
        checks.add(
            "Media type (typ)",
            [MEDIA_TYPE, "vc+sd-jwt"].contains(&typ.as_str()),
            format!("typ is \"{}\".", typ),
        );
        match self.issuers.verify(issuer_jwt).await {
            Ok(certificate) => {
                contents.issuer_certificate_pem = certificate;
                checks.add(
                    "Issuer signature",
                    true,
                    format!(
                        "verifies against the issuer's key (alg {}).",
                        js::text(header.get("alg"))
                    ),
                );
            }
            Err(e) => {
                let detail = format!("does not verify: {}", e);
                checks.add("Issuer signature", false, detail);
            }
        }
        check_window(&payload, asked.now_s, checks);
        checks.add(
            "Credential type (vct)",
            payload["vct"] == asked.vct,
            format!(
                "vct is \"{}\"; this Verifier asked for \"{}\"{}",
                js::text(payload.get("vct")),
                asked.vct,
                if asked.own_vct {
                    " (this issuer's own type, which a sign-in always asks \
                     for)."
                } else {
                    " (oid4vp.expectedVct)."
                }
            ),
        );
        let sd_alg = match payload.get("_sd_alg") {
            alg if truthy(alg) => js::text(alg),
            _ => "sha-256".to_string(),
        };
        check_disclosures(&payload, &sd_alg, &disclosures, contents, checks);
        for (name, value) in payload.as_object().into_iter().flatten() {
            let kept = !["_sd", "_sd_alg", "cnf"].contains(&name.as_str());
            if kept && !contents.claims.contains_key(name) {
                contents.claims.insert(name.clone(), value.clone());
            }
        }
        contents.credential_claims = payload;
        let read = segments(binding)
            .ok()
            .filter(|_| binding.split('.').count() == 3);
        let Some((kb_header, kb)) = read else {
            checks.add(
                "Key Binding JWT",
                false,
                "the last element is not a readable three-part JWS, so the \
                 presentation has no holder proof at all.",
            );
            return report;
        };
        check_binding(&kb_header, &kb, asked, checks);
        let expected = digest_of(&sd_alg, &format!("{}~", unbound));
        let said = kb.get("sd_hash");
        let same = expected.is_some()
            && said.and_then(Json::as_str) == expected.as_deref();
        checks.add(
            "KB-JWT sd_hash",
            same,
            if same {
                "is the hash of exactly the bytes presented, so no \
                 Disclosure was added or removed after it was signed."
                    .to_string()
            } else {
                format!(
                    "is \"{}\" but these bytes hash to \"{}\" — the \
                     presentation was altered after the holder signed it.",
                    js::text(said),
                    expected.as_deref().unwrap_or("null")
                )
            },
        );
        self.check_holder(binding, contents, checks);
        check_requested(asked.requested, contents, checks);
        report
    }

    /// Whether a JWS is signed by the key a credential names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn signed_by(
        &self,
        jws: &str,
        jwk: &Json,
        what: &str,
    ) -> VcResult<()> {
        let refused = self.algorithms.acceptance_refusal(&alg_of(jws), what);
        if let Some(refused) = refused {
            return Err(refused);
        }
        let algorithms = Registry::get().asymmetric_jose_names();
        let algorithms: Vec<&str> =
            algorithms.iter().map(String::as_str).collect();
        verify_compact_under(
            jws,
            &JwsKey::from_jwk(jwk)?,
            &VerifyOptions {
                algorithms: &algorithms,
                empty_payload: false,
                policy: self.key_policy,
            },
            self.policy,
        )?;
        Ok(())
    }

    /// The KB-JWT's signature, by the key the issuer bound the credential
    /// to.
    fn check_holder(
        &self,
        binding: &str,
        contents: &mut SdJwtContents,
        checks: &mut Checks,
    ) {
        let cnf = contents.credential_claims.get("cnf");
        contents.holder_jwk = holder_key(cnf, self.issuers);
        let Some(jwk) = &contents.holder_jwk else {
            checks.add(
                "KB-JWT signature",
                false,
                "the credential carries no cnf.jwk (nor a cnf.kid naming a \
                 did:jwk or did:key), so there is no key this presentation \
                 could be bound to.",
            );
            return;
        };
        match self.signed_by(binding, jwk, "the KB-JWT") {
            Ok(()) => checks.add(
                "KB-JWT signature",
                true,
                format!(
                    "verifies against the cnf key in the credential ({} {}).",
                    js::text(jwk.get("kty")),
                    js::or_empty(jwk.get("crv"))
                ),
            ),
            Err(e) => checks.add(
                "KB-JWT signature",
                false,
                format!(
                    "does NOT verify against the cnf key in the credential: \
                     {}",
                    e
                ),
            ),
        };
    }
}

#[tracing::instrument(level = "trace", skip_all)]
pub(crate) fn check_window(payload: &Json, now: i64, checks: &mut Checks) {
    let at = |name: &str| payload.get(name).filter(|one| truthy(Some(one)));
    let said = |name: &str| {
        at(name).map_or("—".to_string(), |one| js::text(Some(one)))
    };
    // A date that is not a number is no date, and holds nothing.
    let holds = |name: &str, test: &dyn Fn(f64) -> bool| {
        at(name).is_none_or(|one| one.as_f64().is_some_and(test))
    };
    let now_f = now as f64;
    checks.add(
        "Validity window",
        holds("exp", &|exp| exp > now_f) && holds("nbf", &|nbf| nbf <= now_f),
        format!("nbf {}, exp {}, now {}.", said("nbf"), said("exp"), now),
    );
}

fn check_disclosures(
    payload: &Json,
    sd_alg: &str,
    disclosures: &[&str],
    contents: &mut SdJwtContents,
    checks: &mut Checks,
) {
    let mut signed = Vec::new();
    signed_digests(payload, &mut signed);
    let mut unmatched = 0;
    for encoded in disclosures {
        let read = match node_segment_json(encoded) {
            Ok(read) => read,
            Err(e) => {
                unmatched += 1;
                tracing::error!(
                    "{}a presented Disclosure is not base64url JSON: {}",
                    tag(codes::STS_VC_0039),
                    e
                );
                continue;
            }
        };
        let digest = digest_of(sd_alg, encoded);
        if !digest.as_deref().is_some_and(|one| signed.contains(&one)) {
            unmatched += 1;
            tracing::error!(
                "{}a presented Disclosure hashes to a digest the issuer \
                 never signed: {}",
                tag(codes::STS_VC_0040),
                digest.unwrap_or_default()
            );
            continue;
        }
        if let Some([_, Json::String(name), value]) =
            read.as_array().map(Vec::as_slice)
        {
            contents.claims.insert(name.clone(), value.clone());
            contents.disclosed.push(name.clone());
        }
    }
    let detail = if unmatched == 0 {
        format!(
            "all {} presented Disclosure(s) hash to a digest in _sd.",
            disclosures.len()
        )
    } else {
        format!(
            "{} presented Disclosure(s) were not signed by the issuer.",
            unmatched
        )
    };
    checks.add("Disclosure digests", unmatched == 0, detail);
}

fn check_binding(
    header: &Json,
    kb: &Json,
    asked: &Request,
    checks: &mut Checks,
) {
    let typ = js::text(header.get("typ"));
    checks.add(
        "KB-JWT media type",
        typ == "kb+jwt",
        format!("typ is \"{}\"; RFC 9901 section 4.3 requires kb+jwt.", typ),
    );
    let alg = header.get("alg");
    checks.add(
        "KB-JWT algorithm",
        truthy(alg) && alg != Some(&json!("none")),
        format!("alg is {}.", js::text(alg)),
    );
    let same = kb["nonce"] == asked.nonce;
    checks.add(
        "KB-JWT nonce",
        same,
        if same {
            "matches the nonce in this Authorization Request.".to_string()
        } else {
            format!(
                "is \"{}\", but this request's nonce is \"{}\" — a \
                 presentation made for another request, or replayed.",
                js::text(kb.get("nonce")),
                asked.nonce
            )
        },
    );
    let same = kb["aud"] == asked.audience;
    checks.add(
        "KB-JWT audience",
        same,
        if !same {
            format!(
                "is \"{}\", not \"{}\" — this presentation was made for \
                 someone else.",
                js::text(kb.get("aud")),
                asked.audience
            )
        } else if asked.by_origin {
            "is this origin, as the Digital Credentials API requires."
                .to_string()
        } else {
            "is this Verifier's Client Identifier.".to_string()
        },
    );
    let iat = kb.get("iat").filter(|iat| truthy(Some(iat)));
    let age = iat.map(|iat| asked.now_s as f64 - js::to_number(Some(iat)));
    let max = asked.binding_max_age_s;
    checks.add(
        "KB-JWT freshness",
        age.is_some_and(|age| age.abs() <= max as f64),
        format!(
            "iat is {} ({}); at most {}s is accepted.",
            js::text(kb.get("iat")),
            age.map_or("absent".to_string(), |age| format!(
                "{}s ago",
                js::js_number(age)
            )),
            max
        ),
    );
}

fn check_requested(
    requested: &[String],
    contents: &mut SdJwtContents,
    checks: &mut Checks,
) {
    let missing: Vec<&str> = requested
        .iter()
        .map(String::as_str)
        .filter(|name| !contents.claims.contains_key(*name))
        .collect();
    let detail = if !missing.is_empty() {
        format!("missing: {}.", missing.join(", "))
    } else if requested.is_empty() {
        "this request named no claims at all, so there was nothing to be \
         missing — an absent DCQL claims member asks for the whole \
         credential."
            .to_string()
    } else {
        format!(
            "every claim the DCQL query asked for is present ({}).",
            requested.join(", ")
        )
    };
    checks.add("Requested claims", missing.is_empty(), detail);
    if !requested.is_empty() {
        contents.extra_disclosed = contents
            .disclosed
            .iter()
            .filter(|name| !requested.contains(name))
            .cloned()
            .collect();
    }
}
