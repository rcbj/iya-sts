// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_configs.ts`: the credential configurations this issuer offers, their
//! formats and scopes, and what each is signed with and bound to.

use serde::{Deserialize, Serialize};
use sts_crypto::algorithms::{Registry, Surface};

use crate::algorithms::{is_eddsa, Algorithms};

/// The SD-JWT VC's `vct`.
pub const VCT: &str = "urn:iya:sts:sd-jwt-vc:identity";
/// A `jwt_vc_json` credential's types.
pub const JWT_TYPES: [&str; 2] = ["VerifiableCredential", "IdentityCredential"];
/// The VCDM 1.1 context.
pub const VC_CONTEXT: &str = "https://www.w3.org/2018/credentials/v1";
/// The DID methods a holder may bind a credential with.
pub const DID_BINDING_METHODS: [&str; 2] = ["did:jwk", "did:key"];

/// A credential format identifier (OpenID4VCI Appendix A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Format {
    #[serde(rename = "dc+sd-jwt")]
    SdJwtVc,
    #[serde(rename = "jwt_vc_json")]
    JwtVcJson,
    #[serde(rename = "ldp_vc")]
    LdpVc,
    #[serde(rename = "mso_mdoc")]
    MsoMdoc,
}

impl Format {
    /// The identifier on the wire.
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            Format::SdJwtVc => "dc+sd-jwt",
            Format::JwtVcJson => "jwt_vc_json",
            Format::LdpVc => "ldp_vc",
            Format::MsoMdoc => "mso_mdoc",
        }
    }
}

/// What binds a credential to its holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderBinding {
    /// The holder's key itself (`cnf.jwk`, `deviceKey`).
    Key,
    /// The holder's DID.
    Did,
}

impl HolderBinding {
    #[tracing::instrument(level = "trace")]
    pub fn as_str(self) -> &'static str {
        match self {
            HolderBinding::Key => "key",
            HolderBinding::Did => "did",
        }
    }
}

/// One credential configuration (`VCI_CONFIGS`).
#[derive(Debug, PartialEq, Eq)]
pub struct CredentialConfig {
    pub id: &'static str,
    pub format: Format,
    pub scope: &'static str,
    /// Always issued by the realm's DID, whatever the format's setting.
    pub issuer_did: bool,
    /// The configuration whose claims this one shares.
    pub based_on: Option<&'static str>,
}

const fn plain(
    id: &'static str,
    format: Format,
    scope: &'static str,
) -> CredentialConfig {
    CredentialConfig {
        id,
        format,
        scope,
        issuer_did: false,
        based_on: None,
    }
}

const fn by_did(
    id: &'static str,
    format: Format,
    scope: &'static str,
    based_on: &'static str,
) -> CredentialConfig {
    CredentialConfig {
        id,
        format,
        scope,
        issuer_did: true,
        based_on: Some(based_on),
    }
}

/// `VCI_CONFIGS`, in the order the metadata lists them.
pub static CONFIGS: [CredentialConfig; 6] = [
    plain("IdentityCredential", Format::SdJwtVc, "identity_credential"),
    plain(
        "IdentityCredentialJwtVcJson",
        Format::JwtVcJson,
        "identity_credential_jwt",
    ),
    plain(
        "IdentityCredentialLdpVc",
        Format::LdpVc,
        "identity_credential_ldp",
    ),
    by_did(
        "IdentityCredentialDid",
        Format::SdJwtVc,
        "identity_credential_did",
        "IdentityCredential",
    ),
    by_did(
        "IdentityCredentialLdpVcDid",
        Format::LdpVc,
        "identity_credential_ldp_did",
        "IdentityCredentialLdpVc",
    ),
    plain(
        "IdentityCredentialMdoc",
        Format::MsoMdoc,
        "identity_credential_mdoc",
    ),
];

/// The configuration an id names.
#[tracing::instrument(level = "debug")]
pub fn config(id: &str) -> Option<&'static CredentialConfig> {
    CONFIGS.iter().find(|one| one.id == id)
}

/// `configIdOfIdentifier()`: the configuration a `credential_identifier`
/// was minted for, the part before its first colon.
#[tracing::instrument(level = "debug")]
pub fn config_of_identifier(
    identifier: &str,
) -> Option<&'static CredentialConfig> {
    config(identifier.split(':').next().unwrap_or(""))
}

/// `vciHolderBindingOf()`: an mdoc is bound to a key always.
#[tracing::instrument(level = "debug", skip(algorithms))]
pub fn holder_binding(algorithms: &Algorithms, id: &str) -> HolderBinding {
    match config(id) {
        Some(one) if one.format != Format::MsoMdoc => {
            let named = algorithms.settings().list("oid4vci.didHolderBinding");
            if named.iter().any(|n| n == id) {
                HolderBinding::Did
            } else {
                HolderBinding::Key
            }
        }
        _ => HolderBinding::Key,
    }
}

/// `vciSigningAlgsFor()`: what a configuration's
/// `credential_signing_alg_values_supported` lists. A COSE algorithm is its
/// identifier in text; the metadata writes it as a number.
#[tracing::instrument(level = "debug", skip(algorithms))]
pub fn signing_algs(algorithms: &Algorithms, id: &str) -> Vec<String> {
    let Some(one) = config(id) else {
        return Vec::new();
    };
    match one.format {
        Format::MsoMdoc => mdoc_algs(algorithms),
        Format::LdpVc => {
            let legacy =
                algorithms.settings().flag("oid4vc.bbs2023LegacyFormat");
            let suite = if legacy {
                "iya-bbs-2023-legacy"
            } else {
                "bbs-2023"
            };
            vec![suite.to_string()]
        }
        Format::SdJwtVc | Format::JwtVcJson => jose_algs(algorithms, one),
    }
}

fn mdoc_algs(algorithms: &Algorithms) -> Vec<String> {
    let chosen = algorithms.settings().text("oid4vci.mdocSigningAlgorithm");
    let registry = Registry::get();
    let quantum = registry
        .by_id(&chosen)
        .filter(|row| row.is_post_quantum())
        .and_then(|row| row.spelling(Surface::Cose))
        .and_then(serde_json::Value::as_i64)
        .filter(|id| registry.cose_ids("cose.mdoc").contains(id));
    let mut out = Vec::new();
    if let Some(id) = quantum {
        if algorithms.policy().post_quantum_on()
            && !algorithms.wallet_compatibility()
        {
            out.push(id.to_string());
        }
    }
    out.extend(["-7".to_string(), "-9".to_string()]);
    out
}

fn jose_algs(algorithms: &Algorithms, one: &CredentialConfig) -> Vec<String> {
    const SETTING: &str = "oid4vci.credentialSigningAlgorithm";
    let named = algorithms.settings().text(SETTING);
    let configured = if named.is_empty() {
        "RS256".to_string()
    } else {
        named
    };
    let allowed: Vec<&str> = if one.issuer_did {
        vec!["RS256"]
    } else {
        sts_core::settings::row(SETTING)
            .map(|row| row.enum_values.to_vec())
            .unwrap_or_default()
    };
    let list: Vec<&str> = std::iter::once(configured.as_str())
        .chain(allowed.into_iter().filter(|alg| *alg != configured))
        .collect();
    let eddsa = algorithms.policy().eddsa_on();
    algorithms
        .offered(&list)
        .into_iter()
        .filter(|alg| *alg == configured || eddsa || !is_eddsa(alg))
        .filter(|alg| algorithms.unlisted_cause(alg).is_none())
        .collect()
}
