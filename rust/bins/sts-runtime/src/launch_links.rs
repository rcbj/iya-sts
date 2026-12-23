// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SIGN-INS THAT MAY BE STARTED HERE (`common/launch_links.ts`, #426):
//! which protocols an application has one in, whether it is on, what it
//! lacks, and the two addresses — `/launch/{app}` and the protocol's own.

use serde_json::{Map, Value as Json};
use sts_registers::applications::checks::uris::initiate_login_uri_problem;
use sts_registers::applications::record::values_of;
use sts_registers::applications::write::observed_return_addresses;
use sts_registers::applications::ApplicationRegistry;

use sts_saml::binding::encode_uri_component as encode;

/// One protocol a sign-in can be started in.
pub(crate) struct Protocol {
    pub id: &'static str,
    pub label: &'static str,
    families: &'static [&'static str],
    pub setting: &'static str,
    pub attribute: &'static str,
    /// What the application must have registered.
    pub needs: &'static str,
}

pub(crate) const PROTOCOLS: [Protocol; 4] = [
    Protocol {
        id: "saml2",
        label: "SAML 2.0",
        families: &["saml2"],
        setting: "saml2.idpInitiatedSso",
        attribute: "saml2IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "saml11",
        label: "SAML 1.1",
        families: &["saml11"],
        setting: "saml11.idpInitiatedSso",
        attribute: "saml11IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "wsfed",
        label: "WS-Federation",
        families: &["wsfed"],
        setting: "wsfed.idpInitiatedSso",
        attribute: "wsfedIdpInitiatedSso",
        needs: "wsfedReplyUrl",
    },
    Protocol {
        id: "oidc",
        label: "OpenID Connect",
        families: &["oidc", "oauth2"],
        setting: "oauth2.thirdPartyInitiatedLogin",
        attribute: "oauthThirdPartyInitiatedLogin",
        needs: "oauthInitiateLoginUri",
    },
];

fn fields_of(view: &Json) -> Map<String, Json> {
    view["fields"].as_object().cloned().unwrap_or_default()
}

fn has(fields: &Map<String, Json>, name: &str) -> bool {
    values_of(fields.get(name)).iter().any(|v| !v.is_empty())
}

/// `initiateLoginUriOf()`: '' for one that may not be used.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn initiate_login_uri(view: &Json) -> String {
    let held = values_of(view["fields"].get("oauthInitiateLoginUri"));
    let one = held.first().map(|v| v.trim()).unwrap_or_default();
    match initiate_login_uri_problem(one) {
        None => one.to_string(),
        Some(_) => String::new(),
    }
}

/// `protocolsOf(view)`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn protocols_of(view: &Json) -> Vec<&'static Protocol> {
    let families: Vec<&str> = ["allowedProtocols", "recordedProtocols"]
        .iter()
        .filter_map(|name| view[*name].as_array())
        .flatten()
        .filter_map(Json::as_str)
        .collect();
    PROTOCOLS
        .iter()
        .filter(|row| {
            if row.id == "oidc" && !families.contains(&"oidc") {
                return families.contains(&"oauth2")
                    && !initiate_login_uri(view).is_empty();
            }
            row.families.iter().any(|f| families.contains(f))
        })
        .collect()
}

/// `enabled(identifier, protocol)`.
#[tracing::instrument(level = "debug", skip(apps, row))]
pub(crate) fn enabled(
    apps: &ApplicationRegistry,
    identifier: &str,
    row: &Protocol,
) -> bool {
    apps.setting_for(identifier, row.setting) == Json::Bool(true)
}

/// `missingOf(view, protocol)`: what the application has not registered.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn missing_of(
    apps: &ApplicationRegistry,
    view: &Json,
    row: &Protocol,
) -> Vec<&'static str> {
    if row.id == "oidc" {
        return match initiate_login_uri(view).is_empty() {
            true => vec![row.needs],
            false => Vec::new(),
        };
    }
    let fields = fields_of(view);
    let known = apps.return_addresses_of(&fields, row.needs);
    let mut known = values_of(known.get("registered"));
    if row.id == "wsfed" {
        let observed = observed_return_addresses(&fields);
        known.retain(|one| {
            !observed
                .iter()
                .any(|o| o.attribute == row.needs && o.value == *one)
        });
    }
    let metadata = row.id != "wsfed"
        && (has(&fields, "samlSpMetadata")
            || has(&fields, "samlSpMetadataUrl"));
    if known.is_empty() && !metadata {
        vec![row.needs]
    } else {
        Vec::new()
    }
}

/// `launchUrl(base, identifier, protocol)`.
#[tracing::instrument(level = "debug")]
pub(crate) fn launch_url(base: &str, identifier: &str, id: &str) -> String {
    format!(
        "{base}/launch/{}?protocol={}",
        encode(identifier),
        encode(id)
    )
}

/// `endpointUrl(base, view, protocol, target, fresh)`: '' for OpenID
/// Connect, whose sign-in is the application's own to start.
#[tracing::instrument(level = "debug", skip(view))]
pub(crate) fn endpoint_url(
    base: &str,
    view: &Json,
    id: &str,
    target: &str,
    fresh: bool,
) -> String {
    let fields = &view["fields"];
    let named = |name: &str| {
        values_of(fields.get(name))
            .into_iter()
            .next()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                view["identifier"].as_str().unwrap_or("").to_string()
            })
    };
    let mut query: Vec<String> = Vec::new();
    let (path, who, state, again) = match id {
        "saml2" => (
            "/saml2/unsolicited/",
            named("samlEntityId"),
            "target",
            "forceAuthn=true",
        ),
        "saml11" => {
            let who = named("samlEntityId");
            query.push(format!("providerId={}", encode(&who)));
            ("/saml11/sso/", who, "TARGET", "forceAuthn=true")
        }
        "wsfed" => {
            ("/wsfed/initiate/", named("wsfedRealm"), "wctx", "wfresh=0")
        }
        _ => return String::new(),
    };
    if !target.is_empty() {
        query.push(format!("{state}={}", encode(target)));
    }
    if fresh {
        query.push(again.to_string());
    }
    let query = match query.is_empty() {
        true => String::new(),
        false => format!("?{}", query.join("&")),
    };
    format!("{base}{path}{}{query}", encode(&who))
}
