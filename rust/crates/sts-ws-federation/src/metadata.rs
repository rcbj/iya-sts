// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE FEDERATION METADATA (section 3.1): the security token service's
//! role, and the realm's one metadata document in its WS-Federation view.
//!
//! ONE ENTITY, TWO VIEWS (#524): the entityID is the realm's one issuer, so
//! this profile publishes no document of its own. It contributes
//! [`role_descriptor`] to the one `sts-saml` builds and signs, and serves
//! that document with the role in it; the SAML paths serve it without,
//! because a consumer that validates strictly cannot resolve the
//! `xsi:type`.
//!
//! Every answer that carries it is `no-store`, like every document here
//! that carries the signing key.

use sts_core::errors::codes;
use sts_crypto::xmldsig::{
    verify_xml_signature, VerifyOptions, XmlPolicy, XmlVerdict,
};
use sts_saml::assertion::{x509_data_xml, XmlSigner};
use sts_saml::metadata::{metadata_for, MetadataInputs, Published};
use sts_saml::signing_failure::SigningFailure;
use sts_ws_trust::model::{self, escape};

use crate::page::PASSIVE_PATH;

/// What the role says about the realm.
#[derive(Clone, Copy, Debug)]
pub struct RoleFacts<'a> {
    /// The base URL the request reached.
    pub base: &'a str,
    /// `helpers.rebaseTo(base, 'ws-trust')`.
    pub ws_trust_base: &'a str,
    /// One per live generation of the XML signing key (#42).
    pub signing: &'a [Published],
    /// `mode.inventsClaimValues()`: the metadata says so of each claim the
    /// realm invents a value for.
    pub invents_claim_values: bool,
}

fn endpoint(id: &str, element: &str, address: &str) -> String {
    let address = format!("<wsa:Address>{}</wsa:Address>", escape(address));
    let reference = format!(
        "<wsa:EndpointReference>{}</wsa:EndpointReference>",
        model::children("wsa.EndpointReference", &[("address", &address)])
    );
    format!(
        "<fed:{element}>{}</fed:{element}>",
        model::children(id, &[("endpointReference", &reference)])
    )
}

/// `roleDescriptor(base)`: the `fed:SecurityTokenServiceType` role, a
/// fragment whose `md:` the EntityDescriptor around it declares.
#[tracing::instrument(level = "debug", skip_all)]
pub fn role_descriptor(f: &RoleFacts<'_>) -> String {
    let fed = model::term("wsfed.namespace", "federation");
    let keys: String = f
        .signing
        .iter()
        .map(|one| {
            format!(
                "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo \
                 xmlns:ds=\"{}\">{}</ds:KeyInfo></md:KeyDescriptor>",
                model::term("saml2.namespace", "xmlSignature"),
                x509_data_xml(&one.cert_pem, &one.chain_pem)
            )
        })
        .collect();
    let token_types: String =
        model::terms("wsfed.tokenType", Some("offered"), None)
            .iter()
            .map(|uri| {
                format!(
                    "<fed:TokenType{}/>",
                    model::attributes("wsfed.TokenType", &[("uri", uri)])
                )
            })
            .collect();
    let claims: String = model::terms_of("wsfed.claim")
        .iter()
        .map(|one| {
            let text = |key: &str| one[key].as_str().unwrap_or("");
            let invented = text("invented");
            let description = if f.invents_claim_values && !invented.is_empty()
            {
                invented
            } else {
                text("description")
            };
            format!(
                "<auth:ClaimType{}>{}</auth:ClaimType>",
                model::attributes("wsfed.ClaimType", &[("uri", text("value"))]),
                model::children(
                    "wsfed.ClaimType",
                    &[
                        (
                            "displayName",
                            &format!(
                                "<auth:DisplayName>{}</auth:DisplayName>",
                                escape(text("display"))
                            )
                        ),
                        (
                            "description",
                            &format!(
                                "<auth:Description>{}</auth:Description>",
                                escape(description)
                            )
                        ),
                    ]
                )
            )
        })
        .collect();
    let children = model::children(
        "wsfed.RoleDescriptor",
        &[
            ("keyDescriptor", &keys),
            (
                "tokenTypesOffered",
                &format!(
                    "<fed:TokenTypesOffered>{}</fed:TokenTypesOffered>",
                    model::children(
                        "wsfed.TokenTypesOffered",
                        &[("tokenType", &token_types)]
                    )
                ),
            ),
            (
                "claimTypesOffered",
                &format!(
                    "<fed:ClaimTypesOffered>{}</fed:ClaimTypesOffered>",
                    model::children(
                        "wsfed.ClaimTypesOffered",
                        &[("claimType", &claims)]
                    )
                ),
            ),
            (
                "securityTokenServiceEndpoint",
                &endpoint(
                    "wsfed.SecurityTokenServiceEndpoint",
                    "SecurityTokenServiceEndpoint",
                    &format!("{}/sts", f.ws_trust_base),
                ),
            ),
            (
                "passiveRequestorEndpoint",
                &endpoint(
                    "wsfed.PassiveRequestorEndpoint",
                    "PassiveRequestorEndpoint",
                    &format!("{}{PASSIVE_PATH}", f.base),
                ),
            ),
        ],
    );
    let protocols =
        format!("{fed} {}", model::term("wst.namespace", "trust2005"));
    let xml = format!(
        "<md:RoleDescriptor xmlns:xsi=\"{}\" xmlns:fed=\"{fed}\" \
         xmlns:auth=\"{}\" xmlns:wsa=\"{}\"{}>{children}</md:RoleDescriptor>",
        model::term("wsfed.namespace", "schemaInstance"),
        model::term("wsfed.namespace", "authorization"),
        model::term("wsa.namespace", "addressing"),
        model::attributes(
            "wsfed.RoleDescriptor",
            &[("protocolSupportEnumeration", &protocols)]
        )
    );
    model::hold(
        "wsfed.RoleDescriptor",
        xml,
        "WS-Federation metadata role",
        Some(&[("md", model::term("saml2.namespace", "metadata"))]),
    )
}

/// The WS-Federation view of the realm's metadata, ready to sign: `sts-saml`'s
/// inputs with this role in them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn federation_view(
    mut inputs: MetadataInputs,
    f: &RoleFacts<'_>,
) -> MetadataInputs {
    inputs.wsfed_role = role_descriptor(f);
    inputs
}

/// `federationMetadata()`: the view signed. CPU WORK: run it on the crypto
/// threads. A document that cannot be signed is not served (#1865); the
/// endpoint answers [`NOT_SIGNED`] with a 500 under the failure's code.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign(
    view: &MetadataInputs,
    signer: &XmlSigner,
) -> Result<String, SigningFailure> {
    metadata_for(view, signer)
}

/// `metadataSigningFailed()`'s text, `text/plain` and `no-store`.
pub const NOT_SIGNED: &str =
    "The identity provider metadata could not be signed, so it is not \
     served.\n";

/// `verifyAssertionSignature()`: whether a document carries a signature of
/// this realm's on an `element`, any generation of its key. For a caller
/// that reads NOTHING on the strength of it: the first signed element of
/// that name answers, wherever it stands.
#[tracing::instrument(level = "debug", skip(xml, own, policy))]
pub fn verify_own_signature(
    xml: &str,
    element: &str,
    own: &[Published],
    policy: &XmlPolicy,
) -> XmlVerdict {
    let mut first: Option<XmlVerdict> = None;
    for one in own {
        let verdict = verify_xml_signature(
            xml,
            &VerifyOptions {
                element,
                cert_pem: Some(&one.cert_pem),
                nested: true,
                rfc_rsa_floor: true,
                policy: policy.clone(),
                ..VerifyOptions::default()
            },
        );
        if verdict.ok {
            return verdict;
        }
        first.get_or_insert(verdict);
    }
    first.unwrap_or_else(|| XmlVerdict {
        why: "this realm holds no XML signing certificate".to_string(),
        code: Some(codes::STS_KEYS_0265),
        ..XmlVerdict::default()
    })
}
