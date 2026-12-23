// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE AN IDENTITY-PROVIDER-INITIATED SIGN-IN STARTS
//! (`common/launch_links.ts`, #426, #713): one URL for an application in
//! each protocol it can be launched in, whether that is on, and what it is
//! missing. The portal's link, the console's sub-tab and the door read it.
//!
//! The door itself (`/launch/{app}`) is not ported, and nor is a listener
//! of an application's own (`rebaseTo()`): every link is on the base asked
//! at.

use serde_json::{json, Map, Value};

use super::checks::uris::initiate_login_uri_of;
use super::record::{values_of, Fields};
use super::write::observed_return_addresses;
use super::ApplicationRegistry;
use crate::people::encode_uri_component;

/// A protocol a launch can start in (`PROTOCOLS`).
struct Protocol {
    id: &'static str,
    label: &'static str,
    /// What turns it on: the setting, and an entry's own attribute.
    setting: &'static str,
    attribute: &'static str,
    /// Without which a link cannot work.
    needs: &'static str,
}

const PROTOCOLS: [Protocol; 4] = [
    Protocol {
        id: "saml2",
        label: "SAML 2.0",
        setting: "saml2.idpInitiatedSso",
        attribute: "saml2IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "saml11",
        label: "SAML 1.1",
        setting: "saml11.idpInitiatedSso",
        attribute: "saml11IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "wsfed",
        label: "WS-Federation",
        setting: "wsfed.idpInitiatedSso",
        attribute: "wsfedIdpInitiatedSso",
        needs: "wsfedReplyUrl",
    },
    Protocol {
        id: "oidc",
        label: "OpenID Connect",
        setting: "oauth2.thirdPartyInitiatedLogin",
        attribute: "oauthThirdPartyInitiatedLogin",
        needs: "oauthInitiateLoginUri",
    },
];

/// `endpointUrl()` with nowhere to land afterwards: each protocol's own
/// endpoint, and the client's for OpenID Connect, which has none here.
fn endpoint(base: &str, fields: &Fields, id: &str, protocol: &str) -> String {
    let named = |attribute: &str| {
        let first = values_of(fields.get(attribute)).into_iter().next();
        let name = first.filter(|v| !v.is_empty());
        encode_uri_component(name.as_deref().unwrap_or(id))
    };
    match protocol {
        "saml2" => {
            format!("{base}/saml2/unsolicited/{}", named("samlEntityId"))
        }
        "saml11" => {
            let rp = named("samlEntityId");
            format!("{base}/saml11/sso/{rp}?providerId={rp}")
        }
        "wsfed" => format!("{base}/wsfed/initiate/{}", named("wsfedRealm")),
        _ => initiate_login_uri_of(fields),
    }
}

impl ApplicationRegistry {
    /// `linksFor(view, base)`: `{<protocol>: {protocol, label, url,
    /// enabled, setting, attribute, missing, endpoint}}`.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn launch_links(&self, row: &Value, base: &str) -> Value {
        let none = Fields::new();
        let fields = row["fields"].as_object().unwrap_or(&none);
        let id = row["identifier"].as_str().unwrap_or("");
        let families: Vec<&str> = ["allowedProtocols", "recordedProtocols"]
            .iter()
            .filter_map(|name| row[*name].as_array())
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut out = Map::new();
        for p in &PROTOCOLS {
            // An OAuth 2.0 client that never asked for OpenID Connect counts
            // once it says where a sign-in is started: a machine client is
            // one too, and could never answer.
            let launchable = families.contains(&p.id)
                || (p.id == "oidc"
                    && families.contains(&"oauth2")
                    && !initiate_login_uri_of(fields).is_empty());
            if !launchable {
                continue;
            }
            let missing = if self.can_answer(fields, p) {
                Vec::new()
            } else {
                vec![p.needs]
            };
            let url = format!(
                "{base}/launch/{}?protocol={}",
                encode_uri_component(id),
                p.id
            );
            out.insert(
                p.id.into(),
                json!({
                    "protocol": p.id, "label": p.label, "url": url,
                    "enabled": self.setting_for(id, p.setting) == json!(true),
                    "setting": p.setting, "attribute": p.attribute,
                    "missing": missing,
                    "endpoint": endpoint(base, fields, id, p.id),
                }),
            );
        }
        Value::Object(out)
    }

    /// `missingOf()`: whether there is a REGISTERED address to send the
    /// answer to. WS-Federation's door posts to no observed one in any mode;
    /// SAML's reads consumed metadata first.
    fn can_answer(&self, fields: &Fields, p: &Protocol) -> bool {
        if p.id == "oidc" {
            return !initiate_login_uri_of(fields).is_empty();
        }
        let held = |name: &str| {
            values_of(fields.get(name)).iter().any(|v| !v.is_empty())
        };
        let known = self.return_addresses_of(fields, p.needs);
        let known = crate::js::strings(known.get("registered"));
        if p.id != "wsfed" {
            return !known.is_empty()
                || held("samlSpMetadata")
                || held("samlSpMetadataUrl");
        }
        let observed = observed_return_addresses(fields);
        known.iter().any(|one| {
            !observed
                .iter()
                .any(|o| o.attribute == p.needs && &o.value == one)
        })
    }
}
