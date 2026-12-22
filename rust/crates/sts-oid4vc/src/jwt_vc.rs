// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `jwt_vc_json` (OpenID4VCI Appendix A.1.1): a W3C credential of the 1.1
//! data model in a JWT, with nothing in it selectively disclosable
//! (`vc_issuer.ts`'s `buildJwtVcJson()`).

use serde_json::{json, Map, Value as Json};
use sts_oauth::js::iso_instant;

use crate::js;
use crate::jws::sign_compact;
use crate::ports::{HeldKey, Randomness};
use crate::sd_jwt::Holder;
use crate::status_codec::Reference;
use crate::VcResult;

/// `VCI_JWT_TYPES`.
pub const TYPES: [&str; 2] = ["VerifiableCredential", "IdentityCredential"];
/// `VC_CONTEXT`.
pub const CONTEXT: &str = "https://www.w3.org/2018/credentials/v1";

/// A credential to be issued.
pub struct NewJwtVc<'a> {
    pub issuer: &'a str,
    pub sub: &'a str,
    pub claims: &'a Map<String, Json>,
    /// A holder named by a DID URL is the credential's subject too.
    pub holder: Holder<'a>,
    pub nbf: i64,
    pub exp: i64,
    pub status: Option<&'a Reference>,
    /// A Bitstring Status List entry.
    pub credential_status: Option<&'a Json>,
    pub certificate_header: Map<String, Json>,
}

/// An issued credential, whose text goes to the wallet and is not kept.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuedJwtVc {
    pub credential: String,
    pub payload: Json,
}

fn uuid(random: &dyn Randomness) -> VcResult<String> {
    let mut b = random.bytes(16)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|b| format!("{:02x}", b)).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// `buildJwtVcJson()`. The signature is awaited CPU work.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn issue(
    new: NewJwtVc<'_>,
    key: &dyn HeldKey,
    random: &dyn Randomness,
) -> VcResult<IssuedJwtVc> {
    let (subject, cnf) = match new.holder {
        Holder::Jwk(jwk) => (new.sub, json!({ "jwk": jwk })),
        Holder::Kid(kid) => {
            let did = kid.split(['?', '#']).next().unwrap_or(kid);
            (did, json!({ "kid": kid }))
        }
    };
    let mut about = Map::new();
    about.insert("id".to_string(), Json::from(subject));
    for (name, value) in js::members(new.claims) {
        if name != "sub" {
            about.insert(name.clone(), value.clone());
        }
    }
    let mut vc = json!({
        "@context": [CONTEXT],
        "type": TYPES,
        "issuer": new.issuer,
        "issuanceDate": iso_instant(new.nbf * 1000),
        "expirationDate": iso_instant(new.exp * 1000),
        "credentialSubject": about,
    });
    if let Some(status) = new.credential_status {
        vc["credentialStatus"] = status.clone();
    }
    let mut payload = json!({
        "iss": new.issuer,
        "sub": subject,
        "iat": new.nbf,
        "nbf": new.nbf,
        "exp": new.exp,
        "jti": format!("urn:uuid:{}", uuid(random)?),
        "cnf": cnf,
        "vc": vc,
    });
    if let Some(status) = new.status {
        payload["status"] = status.to_json();
    }
    let mut header = Map::new();
    header.insert("typ".to_string(), Json::from("JWT"));
    header.extend(new.certificate_header);
    for (name, value) in
        [("alg", key.alg()), ("typ", "JWT"), ("kid", key.kid())]
    {
        header.insert(name.to_string(), Json::from(value));
    }
    Ok(IssuedJwtVc {
        credential: sign_compact(header, &payload, key).await?,
        payload,
    })
}
