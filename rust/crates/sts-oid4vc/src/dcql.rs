// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_verifier_config.ts`, and the two DCQL queries of `vc_verifier.ts`:
//! what this Verifier asks a wallet for.

use serde_json::{json, Map, Value as Json};
use sts_crypto::algorithms::Registry;

use crate::algorithms::Algorithms;
use crate::configs::{Format, JWT_TYPES, VCT};
use crate::js;
use crate::ports::Settings;
use crate::properties::MAX_REQUESTED;

/// The id of the one credential a verification asks for.
pub const DCQL_ID: &str = "identity_credential";
const MDOC_DOCTYPE: &str = "urn:iya:sts:mdoc:identity";
const MDOC_NAMESPACE: &str = "urn:iya:sts:mdoc";

/// What a wallet may sign in with, and the id each is asked for by
/// (`SIGN_IN_QUERY_IDS`).
pub const SIGN_IN_QUERIES: [(Format, &str); 4] = [
    (Format::SdJwtVc, "identity_credential"),
    (Format::JwtVcJson, "identity_credential_jwt_vc"),
    (Format::LdpVc, "identity_credential_ldp_vc"),
    (Format::MsoMdoc, "identity_credential_mdoc"),
];

/// A claim that may be asked for (`vc_claims.ts`'s catalogue).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requestable {
    pub claim: String,
    /// The terms the vendored context defines for it; none where an
    /// `ldp_vc` cannot be asked for it.
    pub ldp_terms: Vec<String>,
}

/// What an administrator chose (`vc_verifier_config.state`), as the store
/// keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    pub requested: Vec<String>,
    pub format: Format,
}

/// `formatById()`: a format by its name, in which a query string may have
/// turned a `+` into a space.
#[tracing::instrument(level = "debug")]
pub fn format_by_id(id: &str) -> Option<Format> {
    let wanted = id.trim_matches(js::is_space).replace(' ', "+");
    SIGN_IN_QUERIES
        .into_iter()
        .map(|(format, _)| format)
        .find(|format| format.as_str() == wanted)
}

/// `parseNames()` of a setting or a field: names between spaces and commas.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_names(text: &str) -> Vec<String> {
    text.split(|c: char| js::is_space(c) || c == ',')
        .filter(|one| !one.is_empty())
        .map(String::from)
        .collect()
}

/// `^[A-Za-z_][A-Za-z0-9_-]*$`.
fn is_claim_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `VcVerifierConfig`.
pub struct VerifierConfig<'a> {
    pub settings: &'a dyn Settings,
    pub catalogue: &'a [Requestable],
    pub chosen: &'a Chosen,
}

impl VerifierConfig<'_> {
    fn named(&self, key: &str, otherwise: &str) -> String {
        let named = self.settings.text(key);
        if named.is_empty() {
            otherwise.to_string()
        } else {
            named
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn expected_vct(&self) -> String {
        self.named("oid4vp.expectedVct", VCT)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn expected_doctype(&self) -> String {
        self.named("oid4vp.expectedDoctype", MDOC_DOCTYPE)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mdoc_namespace(&self) -> String {
        self.named("oid4vp.mdocNamespace", MDOC_NAMESPACE)
    }

    /// `maxRequested()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn max_requested(&self) -> usize {
        match usize::try_from(self.settings.number("oid4vp.maxRequestedClaims"))
        {
            Ok(most) if most > 0 => most,
            _ => MAX_REQUESTED,
        }
    }

    /// `setRequested()`: what the store is to keep, the catalogue's claims
    /// first and in its order, or every reason why not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn requested(
        &self,
        names: &[String],
    ) -> Result<Vec<String>, Vec<String>> {
        let mut errors = Vec::new();
        let mut wanted: Vec<&str> = Vec::new();
        for name in names {
            let name = name.trim_matches(js::is_space);
            if name.is_empty() || wanted.contains(&name) {
                continue;
            }
            if !is_claim_name(name) {
                errors.push(format!(
                    "\"{}\" is not a claim name this service will put in a \
                     DCQL path. Letters, digits, hyphen and underscore, \
                     starting with a letter or an underscore — and no dots, \
                     because the unit of disclosure is the top-level claim \
                     and a nested path would name a claim no credential here \
                     carries.",
                    name
                ));
                continue;
            }
            wanted.push(name);
        }
        if wanted.len() > self.max_requested() {
            errors.push(format!(
                "That is {} claims; at most {} may be requested at once.",
                wanted.len(),
                self.max_requested()
            ));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let known = |name: &str| self.row(name).is_some();
        let rows = self.catalogue.iter().map(|row| row.claim.as_str());
        let first = rows.filter(|name| wanted.contains(name));
        let extras = wanted.iter().copied().filter(|name| !known(name));
        Ok(first.chain(extras).map(String::from).collect())
    }

    fn row(&self, claim: &str) -> Option<&Requestable> {
        self.catalogue.iter().find(|row| row.claim == claim)
    }

    /// `formatOf()`: the format named, or the one chosen.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn format_of(&self, wanted: &str) -> Format {
        format_by_id(wanted).unwrap_or(self.chosen.format)
    }

    /// `mdocElementFor()`: the data element a claim is asked for as.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn mdoc_element(&self, claim: &str) -> String {
        match claim {
            "birthdate" => "birth_date".to_string(),
            "address" => "resident_address".to_string(),
            other => other.to_string(),
        }
    }

    /// `dcqlPathsFor()`: where a claim is in a format's credential.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn paths(&self, format: Format, claim: &str) -> Vec<Json> {
        let subject = |name: &str| json!(["credentialSubject", name]);
        match format {
            Format::SdJwtVc => vec![json!([claim])],
            Format::MsoMdoc => {
                vec![json!([self.mdoc_namespace(), self.mdoc_element(claim)])]
            }
            Format::JwtVcJson => vec![subject(claim)],
            Format::LdpVc => match self.row(claim) {
                None => vec![subject(claim)],
                Some(row) => {
                    row.ldp_terms.iter().map(|term| subject(term)).collect()
                }
            },
        }
    }

    /// `dcqlQuery()`: what a verification asks for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn query(&self, format: Format) -> Json {
        let mut credential = json!({
            "id": DCQL_ID,
            "format": format.as_str(),
            "meta": match format {
                Format::SdJwtVc => {
                    json!({ "vct_values": [self.expected_vct()] })
                }
                Format::MsoMdoc => {
                    json!({ "doctype_value": self.expected_doctype() })
                }
                _ => json!({ "type_values": [JWT_TYPES] }),
            },
        });
        let mut claims: Vec<Json> = self
            .chosen
            .requested
            .iter()
            .flat_map(|claim| self.paths(format, claim))
            .map(|path| json!({ "path": path }))
            .collect();
        if format == Format::LdpVc {
            credential["require_cryptographic_holder_binding"] = json!(false);
            claims.push(json!({ "path": ["credentialStatus"] }));
        }
        if !claims.is_empty() {
            credential["claims"] = Json::Array(claims);
        }
        json!({ "credentials": [credential] })
    }
}

/// `signInFormats()`: those named, or those of `oid4vp.signInFormats`, that
/// a wallet may sign in with; every one of them where that names none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_formats(
    settings: &dyn Settings,
    asked: &[String],
) -> Vec<Format> {
    let configured = settings.list("oid4vp.signInFormats");
    let named = if asked.is_empty() { &configured } else { asked };
    let mut out = Vec::new();
    for format in named.iter().filter_map(|one| format_by_id(one)) {
        if !out.contains(&format) {
            out.push(format);
        }
    }
    if out.is_empty() {
        out.extend(SIGN_IN_QUERIES.iter().map(|(format, _)| *format));
    }
    out
}

/// The id a sign-in asks for a format by.
#[tracing::instrument(level = "debug")]
pub fn sign_in_query_id(format: Format) -> &'static str {
    SIGN_IN_QUERIES
        .iter()
        .find(|(one, _)| *one == format)
        .map_or(DCQL_ID, |(_, id)| id)
}

/// `signInDcqlQuery()`: any one of the formats, and no more of a credential
/// than says whose it is.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn sign_in_query(settings: &dyn Settings, formats: &[Format]) -> Json {
    let paths = |paths: &[&[&str]]| -> Json {
        paths.iter().map(|path| json!({ "path": path })).collect()
    };
    let credentials: Vec<Json> = formats
        .iter()
        .map(|format| {
            let (meta, claims) = match format {
                Format::SdJwtVc => {
                    (json!({ "vct_values": [VCT] }), paths(&[&["sub"]]))
                }
                Format::JwtVcJson => (
                    json!({ "type_values": [JWT_TYPES] }),
                    paths(&[&["credentialSubject", "id"]]),
                ),
                Format::MsoMdoc => {
                    let namespace = settings.text("oid4vci.mdocNamespace");
                    let doctype = settings.text("oid4vci.mdocDoctype");
                    (
                        json!({ "doctype_value": doctype }),
                        paths(&[&[&namespace, "issuing_authority"]]),
                    )
                }
                Format::LdpVc => (
                    json!({ "type_values": [JWT_TYPES] }),
                    paths(&[
                        &["credentialSubject", "id"],
                        &["issuer"],
                        &["validFrom"],
                        &["validUntil"],
                        &["credentialStatus"],
                    ]),
                ),
            };
            json!({ "id": sign_in_query_id(*format),
                    "format": format.as_str(),
                    "meta": meta, "claims": claims })
        })
        .collect();
    let mut query = json!({ "credentials": credentials });
    if credentials.len() > 1 {
        let options: Json =
            credentials.iter().map(|one| json!([one["id"]])).collect();
        query["credential_sets"] =
            json!([{ "options": options, "required": true }]);
    }
    query
}

/// `vpFormatsSupported()`, with `cose` what an mdoc may be signed with
/// (`MdocVerifier::cose_algs`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn formats_supported(algorithms: &Algorithms, cose: &[i64]) -> Json {
    let algs = algorithms.offered(&Registry::get().asymmetric_jose_names());
    let mut suites = vec!["bbs-2023"];
    if algorithms.settings().flag("oid4vc.bbs2023LegacyFormat") {
        suites.push("iya-bbs-2023-legacy");
    }
    suites.extend(crate::data_integrity::SUITES.iter().map(|one| one.id));
    let mut out = Map::new();
    let mut put = |format: Format, value| {
        out.insert(format.as_str().to_string(), value);
    };
    put(
        Format::SdJwtVc,
        json!({ "sd-jwt_alg_values": algs, "kb-jwt_alg_values": algs }),
    );
    put(Format::JwtVcJson, json!({ "alg_values": algs }));
    put(
        Format::LdpVc,
        json!({ "proof_type_values": ["DataIntegrityProof"],
                "cryptosuite_values": suites }),
    );
    put(
        Format::MsoMdoc,
        json!({ "issuerauth_alg_values": cose,
                "deviceauth_alg_values": cose }),
    );
    out.into()
}
