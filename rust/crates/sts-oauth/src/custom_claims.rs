// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONFIGURED CLAIMS OF A TOKEN: the realm's claim sets and the
//! application's own, the roles and the groups (`stats.jwtClaims()`), and
//! what the resource server a token is for declares
//! (`resourceServerClaims()`), as the token endpoint and UserInfo ask for
//! them. The sets are the console's; the service that runs this crate holds
//! them behind [`CustomClaims`].
//!
//! THE PROTOCOL'S OWN CLAIMS WIN. What is answered here goes in first and
//! the payload over it, so no configured claim displaces `iss`, `sub` or a
//! scope. A section 5.4 claim whose scope was not granted is taken out last
//! ([`sts_registers::claim_rows::gate`]), unless a granted permission maps
//! it.

use serde_json::{json, Map, Value as Json};

use crate::js::string_of as s;

/// What the audiences of an access token declare.
#[derive(Debug, Default, PartialEq)]
pub struct ResourceLayer {
    /// The claims a granted permission maps, with their values.
    pub claims: Map<String, Json>,
    /// The declared claims that are read from the person.
    pub named: Vec<String>,
    /// `union`, `intersection`, `resource` or `client`.
    pub mode: String,
    pub granted_by_permission: Vec<String>,
}

/// The realm's claim sets, asked of the ambient realm.
pub trait CustomClaims: Send + Sync {
    /// `stats.jwtClaims(set, context)`.
    fn jwt_claims(&self, set: &str, context: &Json) -> Map<String, Json>;
    /// `stats.samlAttributes(set, context)`: rows of `name` and `value` or
    /// `values`, with a `nameFormat` or a `namespace` by the set.
    fn saml_attributes(&self, set: &str, context: &Json) -> Vec<Json>;
    /// `stats.applyClaimRelease(claims, context, what)`: what a federation
    /// partner is not released is taken out.
    fn release(
        &self,
        claims: &mut Map<String, Json>,
        context: &Json,
        what: &str,
    );
    /// `resourceServerClaims(aud, user, granted)`, or none where no
    /// audience wants any.
    fn resource_layer(
        &self,
        audiences: &[String],
        username: &str,
        granted: &str,
    ) -> Option<ResourceLayer>;
}

/// `customClaimContext()`: what an artifact is issued about and for. A
/// client's own token is about no person.
#[tracing::instrument(level = "debug", skip_all)]
pub fn context_of(
    base: &str,
    payload: &Map<String, Json>,
    user: &Json,
    grant: &str,
    session_id: &str,
) -> Json {
    let about_client = grant == "client_credentials";
    let said = |values: [Option<&Json>; 2]| -> String {
        let mut found = values.into_iter().map(s);
        found.find(|text| !text.is_empty()).unwrap_or_default()
    };
    let audience = match payload.get("aud") {
        Some(Json::Array(list)) => {
            let list: Vec<String> = list.iter().map(|a| s(Some(a))).collect();
            list.join(" ")
        }
        aud => match s(aud) {
            none if none.is_empty() => base.to_string(),
            one => one,
        },
    };
    let username = said([user.get("username"), payload.get("username")]);
    json!({
        "session_id": if about_client { "" } else { session_id },
        "username": if about_client { "" } else { &username },
        "sub": s(payload.get("sub")),
        "email": s(user.get("email")),
        "name": s(user.get("name")),
        "given_name": s(user.get("given_name")),
        "family_name": s(user.get("family_name")),
        "client_id": said([payload.get("client_id"), payload.get("azp")]),
        "audience": audience,
        "base_url": base,
    })
}

/// The configured claims with the protocol's own over them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn beneath(
    mut configured: Map<String, Json>,
    payload: Map<String, Json>,
) -> Map<String, Json> {
    configured.extend(payload);
    configured
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use super::*;

    fn object(value: Json) -> Map<String, Json> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn a_configured_claim_never_displaces_the_protocols() {
        let configured = object(json!({ "iss": "x", "dept": "y" }));
        let payload = object(json!({ "iss": "https://sts.example.org" }));
        assert_eq!(
            Json::Object(beneath(configured, payload)),
            json!({ "iss": "https://sts.example.org", "dept": "y" })
        );
    }

    #[test]
    fn a_clients_own_token_is_about_no_person() {
        let payload = object(json!({ "sub": "c", "client_id": "c",
                                     "aud": ["a", "b"] }));
        let user = json!({ "username": "alice", "email": "a@example.org" });
        let about = |grant: &str| {
            context_of("https://sts.example.org", &payload, &user, grant, "s")
        };
        assert_eq!(about("authorization_code")["username"], "alice");
        assert_eq!(about("authorization_code")["session_id"], "s");
        assert_eq!(about("client_credentials")["username"], "");
        assert_eq!(about("client_credentials")["session_id"], "");
        assert_eq!(about("client_credentials")["audience"], "a b");
    }
}
