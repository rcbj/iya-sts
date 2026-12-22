// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A presented `jwt_vc_json` (OpenID4VP Appendix B.1.3.1): a Verifiable
//! Presentation JWT that embeds the credential's (`vc_verifier.ts`'s
//! `verifyVpJwt()`).

use serde_json::{Map, Value as Json};
use sts_oauth::js::truthy;

use crate::checks::Checks;
use crate::configs::JWT_TYPES;
use crate::js;
use crate::sd_jwt::{
    check_window, claim_text, holder_key, segments, SdJwtVerifier,
};

/// What a presentation is checked against.
pub struct VpRequest<'a> {
    pub nonce: &'a str,
    /// The Verifier's Client Identifier, or the origin.
    pub audience: &'a str,
    pub requested: &'a [String],
    /// `oid4vp.kbMaxAgeS`.
    pub binding_max_age_s: i64,
    pub now_s: i64,
}

/// What a presentation held.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VpJwtContents {
    pub sub: String,
    /// The credential, for the digest a record keeps of it. Never stored
    /// itself.
    pub credential: String,
    pub credential_claims: Json,
    pub issuer_certificate_pem: Option<String>,
    pub claims: Map<String, Json>,
    pub disclosed: Vec<String>,
    pub extra_disclosed: Vec<String>,
    /// The key the credential names. The presenter holds it only where the
    /// presentation verified.
    pub holder_jwk: Option<Json>,
}

/// A presentation as it was read, and what each check of it answered.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VpJwtReport {
    pub checks: Checks,
    pub contents: VpJwtContents,
}

/// A presentation every check of which passed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedVpJwt {
    contents: VpJwtContents,
}

impl VerifiedVpJwt {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn contents(&self) -> &VpJwtContents {
        &self.contents
    }
}

impl VpJwtReport {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn ok(&self) -> bool {
        self.checks.ok()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verified(self) -> Option<VerifiedVpJwt> {
        self.ok().then_some(VerifiedVpJwt {
            contents: self.contents,
        })
    }
}

/// A member, or the dash a person reads for none.
fn said(value: Option<&Json>) -> String {
    match value {
        held if truthy(held) => js::text(held),
        _ => "—".to_string(),
    }
}

impl SdJwtVerifier<'_> {
    /// `verifyVpJwt()`. CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify_vp_jwt(
        &self,
        presentation: &str,
        asked: &VpRequest<'_>,
    ) -> VpJwtReport {
        let mut report = VpJwtReport::default();
        let checks = &mut report.checks;
        let contents = &mut report.contents;
        if presentation.contains('~') {
            checks.add(
                "Format",
                false,
                "this is an SD-JWT Combined Serialization (it contains \
                 \"~\"), but this request asked for jwt_vc_json, whose \
                 presentation is a Verifiable Presentation JWT.",
            );
            return report;
        }
        let parts = presentation.split('.').count();
        if parts != 3 {
            checks.add(
                "Format",
                false,
                format!(
                    "a jwt_vc_json presentation is a Verifiable Presentation \
                     JWT (three parts); this has {} part(s).",
                    parts
                ),
            );
            return report;
        }
        let (header, payload) = match segments(presentation) {
            Ok(read) => read,
            Err(e) => {
                checks.add(
                    "Format",
                    false,
                    format!("the presentation JWT cannot be decoded: {}", e),
                );
                return report;
            }
        };
        let embedded = js::many(
            payload["vp"]
                .get("verifiableCredential")
                .filter(|one| truthy(Some(one))),
        );
        let Some(credential) = embedded.first().and_then(|one| one.as_str())
        else {
            checks.add(
                "Format",
                false,
                "the vp claim carries no verifiableCredential; a jwt_vc_json \
                 presentation embeds the credential JWT there.",
            );
            return report;
        };
        checks.add(
            "Format",
            true,
            format!(
                "Verifiable Presentation JWT carrying {} credential(s); no \
                 Disclosures, because jwt_vc_json has no selective \
                 disclosure.",
                embedded.len()
            ),
        );
        let (vc_header, claims) = match segments(credential) {
            Ok(read) => read,
            Err(e) => {
                checks.add(
                    "Credential",
                    false,
                    format!("the embedded credential cannot be decoded: {}", e),
                );
                return report;
            }
        };
        let subject = &claims["vc"]["credentialSubject"];
        let named = claims.get("sub").filter(|sub| truthy(Some(sub)));
        contents.sub = claim_text(named.or_else(|| subject.get("id")));
        match self.issuers.verify(credential).await {
            Ok(certificate) => {
                contents.issuer_certificate_pem = certificate;
                checks.add(
                    "Issuer signature",
                    true,
                    format!(
                        "verifies against the issuer's key (alg {}).",
                        js::text(vc_header.get("alg"))
                    ),
                );
            }
            Err(e) => {
                let detail = format!("does not verify: {}", e);
                checks.add("Issuer signature", false, detail);
            }
        }
        check_window(&claims, asked.now_s, checks);
        let types = claims["vc"].get("type").filter(|one| truthy(Some(one)));
        let types: Vec<String> = js::many(types)
            .into_iter()
            .map(|one| js::text(Some(one)))
            .collect();
        checks.add(
            "Credential type",
            JWT_TYPES.iter().all(|one| types.iter().any(|t| t == one)),
            format!(
                "type is [{}]; this Verifier asked for [{}].",
                types.join(", "),
                JWT_TYPES.join(", ")
            ),
        );
        contents.credential = credential.to_string();
        contents.holder_jwk = holder_key(claims.get("cnf"), self.issuers);
        self.check_presenter(presentation, &header, contents, checks);
        check_answer(&payload, asked, checks);
        for (name, value) in subject.as_object().into_iter().flatten() {
            if name != "id" {
                contents.claims.insert(name.clone(), value.clone());
                contents.disclosed.push(name.clone());
            }
        }
        contents.credential_claims = claims;
        check_requested(asked.requested, contents, checks);
        report
    }

    fn check_presenter(
        &self,
        presentation: &str,
        header: &Json,
        contents: &VpJwtContents,
        checks: &mut Checks,
    ) {
        let name = "Holder binding";
        let Some(jwk) = &contents.holder_jwk else {
            checks.add(
                name,
                false,
                "the credential carries no cnf.jwk (nor a cnf.kid naming a \
                 did:jwk or did:key), so nothing says which key may present \
                 it.",
            );
            return;
        };
        match self.signed_by(presentation, jwk, "the presentation") {
            Ok(()) => checks.add(
                name,
                true,
                format!(
                    "the presentation JWT is signed by the key the credential \
                     is bound to (cnf, alg {}).",
                    js::text(header.get("alg"))
                ),
            ),
            Err(e) => {
                checks.add(
                    name,
                    false,
                    format!(
                        "the presentation signature could not be checked: {}",
                        e
                    ),
                );
                checks.add(
                    name,
                    false,
                    "the presentation JWT is NOT signed by the key the \
                     credential is bound to (cnf).",
                )
            }
        };
    }
}

/// That the presentation answers this request, and now.
fn check_answer(payload: &Json, asked: &VpRequest, checks: &mut Checks) {
    checks.add(
        "Nonce",
        payload["nonce"] == asked.nonce,
        format!(
            "nonce is \"{}\"; this request used \"{}\".",
            said(payload.get("nonce")),
            asked.nonce
        ),
    );
    let audiences: Vec<String> = js::many(payload.get("aud"))
        .into_iter()
        .map(|one| js::text(Some(one)))
        .collect();
    checks.add(
        "Audience",
        audiences.iter().any(|one| one == asked.audience),
        format!(
            "aud is \"{}\"; this Verifier is \"{}\".",
            audiences.join(", "),
            asked.audience
        ),
    );
    let now = asked.now_s as f64;
    let at = |name: &str| {
        let value = payload.get(name).filter(|one| truthy(Some(one)));
        value.map(|one| js::to_number(Some(one)))
    };
    let age = at("iat").map(|iat| now - iat);
    let max = asked.binding_max_age_s;
    checks.add(
        "Freshness",
        age.is_some_and(|age| age.abs() <= max as f64)
            && at("exp").is_none_or(|exp| exp > now)
            && at("nbf").is_none_or(|nbf| nbf <= now),
        format!(
            "iat is {}{}; at most {}s is accepted.",
            age.map_or("absent".into(), |_| js::text(payload.get("iat"))),
            age.map_or(String::new(), |age| {
                format!(" ({}s ago)", js::js_number(age))
            }),
            max
        ),
    );
}

fn check_requested(
    requested: &[String],
    contents: &mut VpJwtContents,
    checks: &mut Checks,
) {
    let present = &contents.disclosed;
    let without = |names: &[String], held: &[String]| -> Vec<String> {
        let missing = names.iter().filter(|name| !held.contains(name));
        missing.cloned().collect()
    };
    let missing = without(requested, present);
    let extra = if requested.is_empty() {
        Vec::new()
    } else {
        without(present, requested)
    };
    let detail = if !missing.is_empty() {
        format!("missing: {}.", missing.join(", "))
    } else {
        let arrived = if requested.is_empty() {
            "this request named no claims at all, so the whole credential \
             was asked for"
                .to_string()
        } else {
            format!("all {} requested claim(s) arrived", requested.len())
        };
        if extra.is_empty() {
            format!("{}.", arrived)
        } else {
            format!(
                "{}, along with {} this Verifier did not ask for ({}) — \
                 jwt_vc_json cannot withhold them.",
                arrived,
                extra.len(),
                extra.join(", ")
            )
        }
    };
    checks.add("Requested claims", missing.is_empty(), detail);
    contents.extra_disclosed = extra;
}
