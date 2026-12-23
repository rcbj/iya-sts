// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A ROUTE'S APPLICATION GIVES IT (`resolveRoute()` of
//! `xacml/xacml_pep_proxy.ts`): the audiences, the entity ID and the client a
//! route verifies with, read from the realm's register each time and never
//! kept in the proxy's document. A route whose application does not give it
//! what its mechanisms need is refused when it is saved, and sent as not
//! usable when the application changed since.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js::{self, Object};
use sts_pdp::ports::Asked;
use sts_pdp::store::Refused;

use super::ports::PepRegisters;
use super::proxy::{self, CALLBACK_PATH};

/// `Resolution` of a route that may be used.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Resolved {
    pub audiences: Option<Vec<String>>,
    pub saml_audience: Option<String>,
    pub client_id: Option<String>,
    /// `ClientFacts`: the point's own credential at this service, for the
    /// pull alone. No page and no answer of the console carries it.
    pub client: Option<Json>,
}

impl Resolved {
    /// The `resolved` member of a route that is sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self) -> Json {
        let mut out = json!({ "usable": true });
        if let Some(audiences) = &self.audiences {
            out["audiences"] = json!(audiences);
        }
        if let Some(audience) = &self.saml_audience {
            out["samlAudience"] = json!(audience);
        }
        if let Some(client_id) = &self.client_id {
            out["clientId"] = json!(client_id);
        }
        out
    }
}

fn values(fields: &Object, name: &str) -> Vec<String> {
    let held = match fields.get(name) {
        Some(Json::Array(list)) => list.iter().collect(),
        Some(one) if js::truthy(Some(one)) => vec![one],
        _ => Vec::new(),
    };
    held.into_iter()
        .map(|one| js::trim(&js::string(Some(one))).to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

fn texts(value: &Json) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|one| js::string(Some(one)))
        .collect()
}

/// `resolveRoute()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn route(
    registers: &dyn PepRegisters,
    realm: &str,
    route: &Json,
    document: &Json,
) -> Asked<Result<Resolved, Refused>> {
    let mut out = Resolved::default();
    if proxy::is_public(route) {
        return Ok(Ok(out));
    }
    let refuse = |code, why: String| Ok(Err(Refused::new(code, why)));
    let id = js::text(route.get("id"));
    let application = js::text(route.get("application"));
    let Some(fields) = registers.fields(realm, &application)? else {
        return refuse(
            codes::STS_XACML_0217,
            format!(
                "There is no application \"{application}\" in this realm's \
                 registry."
            ),
        );
    };
    let first = |name: &str| values(&fields, name).into_iter().next();
    let mut audiences = values(&fields, "oauthAudience");
    for one in values(&fields, "oauthPermissionBaseUri") {
        if !audiences.contains(&one) {
            audiences.push(one);
        }
    }
    if proxy::takes(route, "oauth2") {
        if audiences.is_empty() {
            return refuse(
                codes::STS_XACML_0218,
                format!(
                    "Route \"{id}\" accepts an OAuth 2.0 access token and \
                     its application \"{application}\" declares no audience \
                     (oauthAudience or oauthPermissionBaseUri), so no token \
                     is addressed to it."
                ),
            );
        }
        let mut once: Vec<String> = Vec::new();
        for one in &audiences {
            if !once.contains(one) {
                once.push(one.clone());
            }
        }
        out.audiences = Some(once);
    }
    let entity = first("samlEntityId");
    if proxy::takes(route, "saml2") {
        if entity.is_none() {
            return refuse(
                codes::STS_XACML_0219,
                format!(
                    "Route \"{id}\" accepts a SAML 2.0 assertion and its \
                     application \"{application}\" has no SAML entity ID \
                     (samlEntityId), which is the Audience an assertion for \
                     it names."
                ),
            );
        }
        out.saml_audience.clone_from(&entity);
    }
    let mode = &route["identity"]["mode"];
    if *mode == "saml" {
        let lacks = match (&entity, first("samlAssertionConsumerService")) {
            (None, _) => Some("has no SAML entity ID (samlEntityId)"),
            (Some(_), None) => Some(
                "registers no assertion consumer service \
                 (samlAssertionConsumerService)",
            ),
            _ => None,
        };
        if let Some(lacks) = lacks {
            return refuse(
                codes::STS_XACML_0228,
                format!(
                    "Route \"{id}\" forwards the identity as a SAML \
                     assertion and its application \"{application}\" {lacks}."
                ),
            );
        }
    }
    if *mode == "jwt" && audiences.is_empty() {
        return refuse(
            codes::STS_XACML_0218,
            format!(
                "Route \"{id}\" forwards the identity as an access token and \
                 its application \"{application}\" declares no audience \
                 (oauthAudience or oauthPermissionBaseUri) to issue it for."
            ),
        );
    }
    if proxy::takes(route, "session") {
        let client_id =
            first("oauthClientId").unwrap_or_else(|| application.clone());
        let config = registers.client_config(realm, &client_id)?;
        match session_client(&id, &application, &fields, &config, document) {
            Ok(client) => out.client = Some(client),
            Err(refused) => return Ok(Err(refused)),
        }
        out.client_id = Some(client_id);
    }
    Ok(Ok(out))
}

// The client a route signs a browser in as.
fn session_client(
    id: &str,
    application: &str,
    fields: &Object,
    config: &Json,
    document: &Json,
) -> Result<Json, Refused> {
    let methods = texts(&config["token_endpoint_auth_methods"]);
    let method = ["client_secret_basic", "client_secret_post"]
        .into_iter()
        .find(|one| methods.iter().any(|m| m == one));
    let known = js::truthy(config.get("known"));
    let Some(method) = method.filter(|_| known) else {
        return Err(Refused::new(
            codes::STS_XACML_0220,
            format!(
                "Route \"{id}\" signs a browser in as application \
                 \"{application}\", which is not a confidential OpenID \
                 Connect client: its token_endpoint_auth_method must include \
                 client_secret_basic or client_secret_post."
            ),
        ));
    };
    let grants = values(fields, "oauthGrantType");
    if !grants.is_empty() && !grants.iter().any(|g| g == "authorization_code") {
        return Err(Refused::new(
            codes::STS_XACML_0221,
            format!(
                "Route \"{id}\": application \"{application}\" does not \
                 allow the authorization_code grant (oauthGrantType)."
            ),
        ));
    }
    let base = js::text(document.get("publicBaseUrl"));
    let redirect = format!("{base}{CALLBACK_PATH}");
    if !texts(&config["redirect_uris"]).contains(&redirect) {
        return Err(Refused::new(
            codes::STS_XACML_0222,
            format!(
                "Route \"{id}\": application \"{application}\" does not \
                 register the proxy's callback {redirect} among its redirect \
                 URIs (oauthRedirectUri), and a sign-in may return only to \
                 one it registered."
            ),
        ));
    }
    let now_s = chrono::Utc::now().timestamp() as f64;
    let secrets = config["client_secrets"].as_array();
    let live = secrets.into_iter().flatten().find(|one| {
        let expires = js::number(one.get("expiresAt"));
        js::truthy(one.get("secret"))
            && !expires.is_some_and(|at| at > 0.0 && at <= now_s)
    });
    let Some(live) = live else {
        return Err(Refused::new(
            codes::STS_XACML_0223,
            format!(
                "Route \"{id}\": application \"{application}\" holds no \
                 unexpired client secret for the proxy to authenticate with."
            ),
        ));
    };
    let mut scopes = vec!["openid".to_string()];
    for one in values(fields, "oauthAllowedScope") {
        if !scopes.contains(&one) {
            scopes.push(one);
        }
    }
    Ok(json!({
        "clientSecret": js::string(live.get("secret")),
        "tokenEndpointAuthMethod": method,
        "redirectUri": redirect,
        "scopes": scopes,
    }))
}

/// `resolutionProblem()`: what the first route that cannot be used lacks.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problem(
    registers: &dyn PepRegisters,
    realm: &str,
    document: &Json,
) -> Asked<Option<Refused>> {
    for one in proxy::routes(document) {
        if let Err(refused) = route(registers, realm, one, document)? {
            return Ok(Some(refused));
        }
    }
    Ok(None)
}
