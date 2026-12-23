// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A DEVICE KEY'S ATTESTATION PROVES (`common/device_attestation.ts`):
//! a JWK proof, with an Android Key Attestation in its header or none, an
//! Apple App Attest statement, and a TPM's key attestation in a certificate
//! request.
//!
//! A statement that is wrong is refused. One that verifies and chains to no
//! anchor is `self-asserted`, with the reason in its summary; one that
//! chains is `attested`. Which certificates are anchors and what Google's
//! status list says are the service's to answer ([`Authorities`]).

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{string, string_or, string_or_empty, trim};
use sts_credentials::webauthn::cbor::{decode_first, Cbor};
use sts_credentials::webauthn::ceremony::{
    cose_key_to_jwk, from_base64url, parse_authenticator_data,
};
use sts_crypto::jws::{verify_compact, VerifyOptions};
use sts_crypto::jws_alg::{asymmetric_algs, Hash};
use sts_crypto::keys::{self, JwsKey, KeyPolicy};
use sts_crypto::raw_sig::{
    public_key_from_spki, verify_raw_signature, EcdsaEncoding, RawFamily,
    RawHash, RawScheme, Salt,
};
use sts_crypto::secrets;
use sts_crypto::webauthn::{
    android_key_description, apple_attestation_nonce, csr_attestation_bundle,
    tcg_tpm_certify_statement, tpm_alg, tpm_name, tpm_parse_attest,
    tpm_parse_public, tpm_parse_signature, TpmSignature,
    TCG_ATTEST_TPM_CERTIFY, TPM_GENERATED_VALUE, TPM_ST_ATTEST_CERTIFY,
};
use sts_pki::foreign::attestation_certificate_facts;

use crate::model::iso;
use crate::register::{cut, Refused, World};

/// The `typ` of a device key's proof, so that no other JWS signed by the
/// key passes for one (RFC 8725 section 3.11).
pub const PROOF_TYP: &str = "device-key-proof+jwt";
/// KeyMint's `SecurityLevel`.
pub const SECURITY_LEVELS: [&str; 3] =
    ["software", "trusted-environment", "strongbox"];
const OID_ANDROID_KEY: &str = "1.3.6.1.4.1.11129.2.1.17";
const OID_APPLE_NONCE: &str = "1.2.840.113635.100.8.2";
const APP_ATTEST_PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
const APP_ATTEST_DEVELOPMENT: &[u8; 16] = b"appattestdevelop";

/// tcg-kp-AIKCertificate, which a TPM's attestation key is certified for.
const OID_TCG_AIK: &str = "2.23.133.8.3";
// objectAttributes of a key made in the TPM that cannot leave it.
const TPMA_FIXED_TPM: u32 = 0x2;
const TPMA_FIXED_PARENT: u32 = 0x10;
const TPMA_SENSITIVE_DATA_ORIGIN: u32 = 0x20;

/// Whose statement a chain is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    Android,
    Apple,
    /// A TPM's maker, whose attestation keys are certified.
    Tpm,
}

/// A path to an anchor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Anchored {
    /// The anchor's name, and where it comes from.
    pub anchor: String,
    /// The path that verified, leaf first, as DER.
    pub chain: Vec<Vec<u8>>,
}

/// What Google's status list says of a chain.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listed {
    pub untrusted: bool,
    pub unchecked: bool,
    pub said: String,
    pub serials: Vec<String>,
    /// The verdict as a key keeps it, for the recheck.
    pub record: Json,
}

/// The trust an attestation is held to.
pub trait Authorities {
    /// `mode.usesBrokenAlgorithms()`: SHA-1 and small keys are taken.
    fn uses_broken_algorithms(&self) -> bool;
    /// `chainOf()`: `Err` is why there is no path.
    fn path(
        &self,
        vendor: Vendor,
        leaf: &[u8],
        rest: &[Vec<u8>],
    ) -> Result<Anchored, String>;
    /// `attestation_revocation.consult()`, of the path that verified.
    fn listed(&self, chain: &[Vec<u8>]) -> Listed;
}

/// A key proven.
#[derive(Clone, Debug, PartialEq)]
pub struct Proven {
    pub jwk: Json,
    pub alg: String,
    pub attestation: Json,
}

fn refused<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Refused> {
    let why = why.into();
    Err(Refused { code, why })
}

// The record a key carries.
fn record(world: &dyn World, level: &str, format: &str, said: &str) -> Json {
    let at = if level == "attested" {
        iso(world.now_ms())
    } else {
        String::new()
    };
    json!({ "level": level, "format": format, "summary": cut(said, 500),
            "verifiedAt": at })
}

fn header_of(token: &str) -> Option<Json> {
    let segments: Vec<&str> = token.split('.').collect();
    let bytes = from_base64url(segments.first()?);
    let header: Json = serde_json::from_slice(&bytes)
        .inspect_err(|e| tracing::debug!("devices: a proof's header: {e}"))
        .ok()?;
    (segments.len() == 3 && (header.is_object() || header.is_array()))
        .then_some(header)
}

/// `verifyJwkProof()`: a compact JWS over `{ nonce, aud, iat }` with the
/// key it proves in its header.
#[tracing::instrument(level = "debug", skip_all)]
pub fn jwk_proof(
    world: &dyn World,
    trust: &dyn Authorities,
    token: &str,
    nonce: &str,
    audience: &str,
) -> Result<Proven, Refused> {
    let code = codes::STS_DEVICE_0017;
    let token = trim(token);
    let Some(header) = header_of(token) else {
        return refused(code, "The key proof is not a compact JWS.");
    };
    if header["typ"] != PROOF_TYP {
        let said = string_or(header.get("typ"), "");
        let said = if said.is_empty() {
            "has none".to_string()
        } else {
            format!("says \"{}\"", cut(&said, 60))
        };
        return refused(
            code,
            format!(
                "A device key proof carries \"typ\": \"{PROOF_TYP}\", and \
                 this one {said}."
            ),
        );
    }
    let jwk = &header["jwk"];
    let kty = string_or(jwk.get("kty"), "");
    if !jwk.is_object() || kty.is_empty() || kty == "oct" {
        return refused(
            code,
            "A device key proof carries the public key it proves in its \
             header's \"jwk\".",
        );
    }
    let verified = JwsKey::from_jwk(jwk).and_then(|key| {
        verify_compact(
            token,
            &key,
            &VerifyOptions {
                algorithms: &asymmetric_algs(),
                empty_payload: false,
                policy: if trust.uses_broken_algorithms() {
                    KeyPolicy::LENIENT
                } else {
                    KeyPolicy::STRICT
                },
            },
        )
    });
    let verified = match verified {
        Ok(verified) => verified,
        Err(e) => {
            return refused(
                code,
                format!(
                    "The key proof does not verify under the key in its own \
                     header: {e}"
                ),
            )
        }
    };
    let claims = verified.claims.unwrap_or_default();
    if let Some(why) = claims_problem(world, &claims, nonce, audience) {
        return refused(code, format!("The key proof verifies, and {why}."));
    }
    let alg = string(&header["alg"]);
    let attestation = match header.get("x5c") {
        Some(x5c) => android(world, trust, x5c, jwk, nonce)?,
        None => record(
            world,
            "self-asserted",
            "none",
            &format!(
                "A {alg} key proven by a signature over the enrolment \
                 challenge; no attestation statement said where it lives."
            ),
        ),
    };
    Ok(Proven {
        jwk: jwk.clone(),
        alg,
        attestation,
    })
}

fn claims_problem(
    world: &dyn World,
    claims: &Json,
    nonce: &str,
    audience: &str,
) -> Option<String> {
    let now = world.now_ms().div_euclid(1000) as f64;
    let window = sts_credentials::js::number(
        &world.setting("devices.challengeTtlSeconds"),
    );
    let of_audience = match &claims["aud"] {
        Json::Array(all) => all.iter().any(|one| one == audience),
        one => one == audience,
    };
    if nonce.is_empty() || claims["nonce"] != nonce {
        return Some(
            "its \"nonce\" is not the challenge this page issued".into(),
        );
    }
    if !audience.is_empty() && !of_audience {
        return Some(format!("its \"aud\" is not {audience}"));
    }
    let fits = |at: f64| at <= now + 60.0 && at >= now - window;
    if !claims["iat"].as_f64().is_some_and(fits) {
        return Some(
            "its \"iat\" is not a time within the challenge's lifetime".into(),
        );
    }
    None
}

fn same_key(a: &Json, b: &Json) -> bool {
    let of = |jwk| keys::jwk_thumbprint(jwk).unwrap_or_default();
    of(a) == of(b)
}

fn extension(facts: &Json, oid: &str) -> Option<Vec<u8>> {
    let value = facts["extensions"][oid]["value"].as_str()?;
    Some(secrets::node_base64(value))
}

fn is_base64(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c))
}

/// `android()`: the attestation of the key that signed a proof, by its
/// header's `x5c`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn android(
    world: &dyn World,
    trust: &dyn Authorities,
    x5c: &Json,
    jwk: &Json,
    nonce: &str,
) -> Result<Json, Refused> {
    let code = codes::STS_DEVICE_0018;
    let ders: Option<Vec<Vec<u8>>> = x5c.as_array().and_then(|all| {
        all.iter()
            .map(|one| one.as_str().filter(|text| is_base64(text)))
            .map(|text| text.map(secrets::node_base64))
            .collect()
    });
    let Some((leaf, rest)) = ders.as_ref().and_then(|all| all.split_first())
    else {
        return refused(
            code,
            "An Android Key Attestation's \"x5c\" is a list of base64 DER \
             certificates, leaf first.",
        );
    };
    let facts = attestation_certificate_facts(leaf).unwrap_or_default();
    if !facts["publicKeyJwk"].is_object()
        || !same_key(&facts["publicKeyJwk"], jwk)
    {
        return refused(
            code,
            "The attestation certificate does not certify the key that \
             signed the proof.",
        );
    }
    let described = extension(&facts, OID_ANDROID_KEY)
        .and_then(|value| android_key_description(&value).ok());
    let Some(described) = described else {
        return refused(
            code,
            format!(
                "The attestation certificate carries no readable key \
                 attestation extension ({OID_ANDROID_KEY})."
            ),
        );
    };
    if described.attestation_challenge != nonce.as_bytes() {
        return refused(
            code,
            "The key attestation's attestationChallenge is not the \
             enrolment challenge.",
        );
    }
    let at = described
        .attestation_security_level
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n < SECURITY_LEVELS.len());
    let level = at.map_or("unknown", |n| SECURITY_LEVELS[n]);
    let least = string(&world.setting("devices.androidMinimumSecurityLevel"));
    let floor = SECURITY_LEVELS.iter().position(|one| *one == least);
    if at.is_none_or(|at| at < 1 || floor.is_some_and(|floor| at < floor)) {
        return refused(
            code,
            format!(
                "The key is attested at security level \"{level}\", and \
                 this realm registers {least} or better \
                 (devices.androidMinimumSecurityLevel). A software key is \
                 never attested."
            ),
        );
    }
    let version = described
        .attestation_version
        .map_or("undefined".to_string(), |n| n.to_string());
    let format = "android-key-attestation";
    let said = format!(
        "Android Key Attestation, version {version}, security level {level}"
    );
    let path = match trust.path(Vendor::Android, leaf, rest) {
        Ok(path) => path,
        Err(why) => {
            let said = format!(
                "{said}, which verified and does NOT chain to a trusted \
                 root: {why}."
            );
            return Ok(record(world, "self-asserted", format, &said));
        }
    };
    // The path that verified is asked about, not the chain as it was sent.
    let listed = trust.listed(&path.chain);
    if listed.untrusted {
        let code = if listed.unchecked {
            codes::STS_DEVICE_0048
        } else {
            codes::STS_DEVICE_0047
        };
        tracing::info!(
            "{}devices: an Android Key Attestation chained to {} and is NOT \
             attested: {}.",
            sts_core::log::tag(code),
            path.anchor,
            listed.said
        );
    }
    let level = if listed.untrusted {
        "self-asserted"
    } else {
        "attested"
    };
    let said = format!("{said}, chained to {}; {}.", path.anchor, listed.said);
    let mut out = record(world, level, format, &said);
    out["chainSerials"] = json!(listed.serials);
    out["revocation"] = listed.record;
    Ok(out)
}

fn app_ids(world: &dyn World) -> Vec<String> {
    let listed = match world.setting("devices.appleAppAttestAppIds") {
        Json::Array(all) => all.iter().map(string).collect(),
        one => string_or_empty(Some(&one))
            .split(',')
            .map(str::to_string)
            .collect::<Vec<String>>(),
    };
    listed
        .iter()
        .map(|one| trim(one).to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

fn falsified<T>(why: &str) -> Result<T, Refused> {
    refused(
        codes::STS_DEVICE_0019,
        format!("The App Attest statement does not verify: {why}."),
    )
}

// The statement's certificates and its authenticator data.
fn app_attest_parts(attestation: &str) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
    let object = decode_first(&secrets::node_base64(attestation), 0)
        .inspect_err(|e| tracing::debug!("devices: an App Attest object: {e}"))
        .ok()?
        .0;
    let is_ours = matches!(object.get_text("fmt"),
                           Some(Cbor::Text(fmt)) if fmt == "apple-appattest");
    let Some(Cbor::Array(x5c)) = object.get_text("attStmt")?.get_text("x5c")
    else {
        return None;
    };
    let x5c: Option<Vec<Vec<u8>>> = x5c
        .iter()
        .map(|one| one.bytes().map(<[u8]>::to_vec))
        .collect();
    let data = object.get_text("authData")?.bytes()?.to_vec();
    x5c.filter(|all| is_ours && all.len() >= 2)
        .map(|all| (all, data))
}

// The uncompressed point of a P-256 key.
fn point_of(jwk: &Json) -> Option<Vec<u8>> {
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
        return None;
    }
    let mut out = vec![4];
    out.extend(from_base64url(jwk["x"].as_str()?));
    out.extend(from_base64url(jwk["y"].as_str()?));
    Some(out)
}

/// `appAttest()`: Apple's validation steps 1 to 9.
#[tracing::instrument(level = "debug", skip_all)]
pub fn app_attest(
    world: &dyn World,
    trust: &dyn Authorities,
    key_id: &str,
    attestation: &str,
    nonce: &str,
) -> Result<Proven, Refused> {
    let apps = app_ids(world);
    if apps.is_empty() {
        return refused(
            codes::STS_DEVICE_0019,
            "This realm accepts no App Attest statement: \
             devices.appleAppAttestAppIds names no app.",
        );
    }
    let sha256 = |bytes: &[u8]| Hash::Sha256.digest(bytes);
    let key_id = secrets::node_base64(key_id);
    let parts = app_attest_parts(attestation).filter(|_| key_id.len() == 32);
    let Some((x5c, raw)) = parts else {
        return falsified(
            "it is not an apple-appattest attestation object with x5c, \
             authData and a 32-byte key id",
        );
    };
    let path = match trust.path(Vendor::Apple, &x5c[0], &x5c[1..]) {
        Ok(path) => path,
        Err(why) => {
            return falsified(&format!(
                "the certificate chain does not end at the Apple App \
                 Attestation root ({why})"
            ))
        }
    };
    let data = parse_authenticator_data(&raw)
        .inspect_err(|e| tracing::debug!("devices: App Attest's data: {e}"));
    let Some((data, cose)) = data.ok().and_then(|data| {
        let cose = data.credential_public_key.clone()?;
        Some((data, cose))
    }) else {
        return falsified(
            "the authenticator data carries no attested credential",
        );
    };
    let mut signed = raw;
    signed.extend(sha256(nonce.as_bytes()));
    let facts = attestation_certificate_facts(&x5c[0]).unwrap_or_default();
    let certified = extension(&facts, OID_APPLE_NONCE)
        .and_then(|value| apple_attestation_nonce(&value));
    if certified != Some(sha256(&signed)) {
        return falsified(
            "the credential certificate's nonce is not SHA-256(authData \
             \u{2016} SHA-256(challenge))",
        );
    }
    let jwk = &facts["publicKeyJwk"];
    if !point_of(jwk).is_some_and(|point| sha256(&point) == key_id) {
        return falsified(
            "the key id is not the SHA-256 of the certified P-256 key",
        );
    }
    let app = apps
        .iter()
        .find(|one| sha256(one.as_bytes()) == data.rp_id_hash);
    let Some(app) = app else {
        return falsified(
            "the RP ID hash is not the SHA-256 of an app in \
             devices.appleAppAttestAppIds",
        );
    };
    let aaguid = data.aaguid.unwrap_or_default();
    let development = aaguid == APP_ATTEST_DEVELOPMENT;
    let allowed =
        world.setting("devices.appleAppAttestAllowDevelopment") == json!(true);
    if data.sign_count != 0 {
        return falsified(&format!(
            "the counter is {}, not 0",
            data.sign_count
        ));
    }
    if aaguid != APP_ATTEST_PRODUCTION && !(development && allowed) {
        let more = if development {
            " (a development key, and \
             devices.appleAppAttestAllowDevelopment is off)"
        } else {
            ""
        };
        return falsified(&format!(
            "the AAGUID is not App Attest's production environment{more}"
        ));
    }
    if data.credential_id.unwrap_or_default() != key_id {
        return falsified("the credential id is not the key id");
    }
    let attested = cose_key_to_jwk(&cose)
        .inspect_err(|e| tracing::debug!("devices: App Attest's key: {e}"));
    if !attested.is_ok_and(|(held, _, _)| same_key(&held, jwk)) {
        return falsified(
            "the attested credential key is not the certified key",
        );
    }
    let environment = if development {
        "development"
    } else {
        "production"
    };
    let said = format!(
        "Apple App Attest ({environment}) for {app}, a P-256 key in the \
         Secure Enclave, chained to {}.",
        path.anchor
    );
    Ok(Proven {
        jwk: json!({ "kty": "EC", "crv": "P-256", "x": jwk["x"],
                     "y": jwk["y"] }),
        alg: "ES256".into(),
        attestation: record(world, "attested", "apple-app-attest", &said),
    })
}

/// The key of a certificate request, as its attestation was found.
#[derive(Clone, Debug, PartialEq)]
pub struct Certified {
    pub attestation: Json,
    /// What the TPM was given to sign over; a nonce, where it was issued as
    /// one, which the caller knows.
    pub extra_data: Option<Vec<u8>>,
}

/// `csrAttestation()`: the id-aa-attestation of a certificate request, or
/// none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn csr_attestation(
    world: &dyn World,
    trust: &dyn Authorities,
    bundle: Option<&[u8]>,
    public_key_pem: &str,
) -> Result<Certified, Refused> {
    let unproven = |said: &str| {
        Ok(Certified {
            attestation: record(world, "self-asserted", "none", said),
            extra_data: None,
        })
    };
    let Some(bundle) = bundle else {
        return unproven(
            "A key certified over a certificate request that carried no \
             attestation.",
        );
    };
    let bundle = match csr_attestation_bundle(bundle) {
        Ok(bundle) => bundle,
        Err(why) => {
            return refused(
                codes::STS_DEVICE_0021,
                format!(
                    "The request's attestation attribute cannot be read: \
                     {}.",
                    why.trim_end_matches('.')
                ),
            )
        }
    };
    let statements = &bundle.attestations;
    let tpm = statements
        .iter()
        .find(|one| one.statement_type == TCG_ATTEST_TPM_CERTIFY);
    let Some(tpm) = tpm else {
        let kinds: Vec<&str> = statements
            .iter()
            .map(|one| one.statement_type.as_str())
            .collect();
        return unproven(&format!(
            "The request carried attestation statement(s) of type {}, none \
             of which this service verifies (it verifies \
             {TCG_ATTEST_TPM_CERTIFY}, tcg-attest-tpm-certify).",
            kinds.join(", ")
        ));
    };
    let key = JwsKey::from_pem(public_key_pem)
        .and_then(|key| key.public_jwk())
        .inspect_err(|e| tracing::debug!("devices: a request's key: {e}"))
        .unwrap_or_default();
    tpm_certify(world, trust, &tpm.stmt, &bundle.certs, key.as_ref()).or_else(
        |why| {
            refused(
                codes::STS_DEVICE_0020,
                format!("The TPM key attestation does not verify: {why}."),
            )
        },
    )
}

// The scheme of a TPMT_SIGNATURE, and how it is named.
fn scheme_of(
    signature: &TpmSignature,
) -> Option<(RawScheme, &'static str, &'static str)> {
    let (family, named) = match signature.sig_alg {
        tpm_alg::RSASSA => (RawFamily::RsaPkcs1, "rsa-pkcs1"),
        tpm_alg::RSAPSS => (RawFamily::RsaPss, "rsa-pss"),
        _ => (RawFamily::Ecdsa, "ecdsa"),
    };
    let hash = match signature.hash {
        tpm_alg::SHA1 => "sha1",
        tpm_alg::SHA256 => "sha256",
        tpm_alg::SHA384 => "sha384",
        tpm_alg::SHA512 => "sha512",
        _ => return None,
    };
    let scheme = RawScheme {
        encoding: Some(EcdsaEncoding::Der),
        salt: Salt::Auto,
        ..RawScheme::new(family, RawHash::from_name(hash))
    };
    Some((scheme, named, hash))
}

// `tpmCertify()`: a TPM2_Certify of the request's key, signed by an
// attestation key whose certificate came with it.
fn tpm_certify(
    world: &dyn World,
    trust: &dyn Authorities,
    stmt: &[u8],
    certs: &[Vec<u8>],
    key: Option<&Json>,
) -> Result<Certified, String> {
    let stmt = tcg_tpm_certify_statement(stmt)?;
    let attest = tpm_parse_attest(&stmt.tpms_attest)?;
    let public = stmt.tpmt_public.as_deref().map(tpm_parse_public);
    let Some(public) = public.transpose()? else {
        return Err("it carries no tpmTPublic, so the certified Name cannot \
                    be tied to the request's key"
            .into());
    };
    let name = tpm_name(&public)
        .inspect_err(|e| tracing::debug!("devices: a TPM name: {e}"))
        .ok();
    let required =
        TPMA_FIXED_TPM | TPMA_FIXED_PARENT | TPMA_SENSITIVE_DATA_ORIGIN;
    if attest.magic != TPM_GENERATED_VALUE {
        return Err("tpmSAttest's magic is not TPM_GENERATED_VALUE".into());
    }
    if attest.attest_type != TPM_ST_ATTEST_CERTIFY {
        return Err("tpmSAttest is not a TPM_ST_ATTEST_CERTIFY".into());
    }
    if name.is_none() || name != attest.name {
        return Err(
            "the certified Name is not nameAlg \u{2016} H(tpmTPublic)".into()
        );
    }
    if !key.is_some_and(|key| same_key(&public.jwk, key)) {
        return Err("the certified key is not the key in the certificate \
                    request"
            .into());
    }
    if public.attributes & required != required {
        return Err("the key's objectAttributes do not say fixedTPM, \
                    fixedParent and sensitiveDataOrigin, so it was not \
                    generated in the TPM or can leave it"
            .into());
    }
    let Some(signature) = tpm_parse_signature(&stmt.signature) else {
        return Err("the signature is not one TPMT_SIGNATURE".into());
    };
    let Some((scheme, family, hash)) = scheme_of(&signature) else {
        return Err("the signature's hash algorithm is not one this service \
                    verifies"
            .into());
    };
    if hash == "sha1" && !trust.uses_broken_algorithms() {
        return Err("the TPMS_ATTEST is signed with SHA-1, which this \
                    service accepts only in development mode"
            .into());
    }
    let signed = |der: &Vec<u8>| {
        let facts = attestation_certificate_facts(der).unwrap_or_default();
        let uses = facts["eku"].as_array();
        uses.is_some_and(|uses| uses.iter().any(|use_| use_ == OID_TCG_AIK))
            && sts_pki::x509::Certificate::from_der(der).is_ok_and(|cert| {
                verify_raw_signature(
                    &scheme,
                    &public_key_from_spki(&cert.spki),
                    &stmt.tpms_attest,
                    &signature.signature,
                )
            })
    };
    let Some(at) = certs.iter().position(signed) else {
        return Err(format!(
            "no certificate in the bundle with tcg-kp-AIKCertificate \
             ({OID_TCG_AIK}) verifies the TPMS_ATTEST signature"
        ));
    };
    let mut rest = certs.to_vec();
    let leaf = rest.remove(at);
    let given = sts_pki::der::hex(&attest.extra_data);
    let given = match given.get(..64).unwrap_or(&given) {
        "" => "empty",
        some => some,
    };
    let said = format!(
        "TPM 2.0 key attestation (TPM2_Certify, {family}/{hash}), extraData \
         {given}, firmware {}",
        attest.firmware_version
    );
    let attestation = match trust.path(Vendor::Tpm, &leaf, &rest) {
        Ok(path) => {
            let said = format!("{said}, its AK chained to {}.", path.anchor);
            record(world, "attested", "tcg-tpm2-key", &said)
        }
        Err(why) => {
            let said = format!(
                "{said}, which verified and whose AK does NOT chain to a \
                 trusted root: {why}."
            );
            record(world, "self-asserted", "tcg-tpm2-key", &said)
        }
    };
    Ok(Certified {
        attestation,
        extra_data: Some(attest.extra_data),
    })
}
