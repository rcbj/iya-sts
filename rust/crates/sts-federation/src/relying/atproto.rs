// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AT PROTOCOL'S OAUTH PROFILE (`federation/atproto_client.ts`), of its
//! documents: the server's metadata, this service's as its client, and what
//! has to be so of a DID before it is believed.
//!
//! **AN ANSWER'S `sub` IS WORTH NOTHING BY ITSELF**: any server of the
//! protocol can name any DID. It is believed where the DID's own document
//! names a data server and that server names this issuer.

use serde_json::{json, Value as Json};
use sts_registers::js;

use crate::record::Record;
use crate::relying::fapi;
use crate::relying::oauth::Sent;

/// What the profile asks for, and what an answer has to grant.
pub const SCOPE: &str = "atproto";

/// The endpoints of an authorization server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub pushed: String,
    pub authorize: String,
    pub token: String,
    /// The proof algorithms it lists, where it lists any.
    pub proofs: Option<Vec<String>>,
}

/// `serverMetadata()`: what a server's document says, where it names the
/// issuer the relationship names and has every endpoint.
#[tracing::instrument(level = "debug", skip_all)]
pub fn server(document: &Json, issuer: &str) -> Option<Server> {
    if issuer.is_empty() || document["issuer"].as_str() != Some(issuer) {
        return None;
    }
    let of = |name: &str| {
        let at = document[name].as_str().filter(|at| !at.is_empty());
        at.map(str::to_string)
    };
    let listed = &document["dpop_signing_alg_values_supported"];
    Some(Server {
        pushed: of("pushed_authorization_request_endpoint")?,
        authorize: of("authorization_endpoint")?,
        token: of("token_endpoint")?,
        proofs: listed.as_array().map(|all| {
            all.iter()
                .filter_map(Json::as_str)
                .map(Into::into)
                .collect()
        }),
    })
}

/// Where a server's document is (RFC 8414 as the profile has it).
#[tracing::instrument(level = "debug")]
pub fn server_url(issuer: &str) -> String {
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    format!("{base}/.well-known/oauth-authorization-server")
}

/// `dpopAlgProblem()`: why a server cannot take this sign-in's proofs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn proofs_problem(server: &Server, record: &Record) -> Option<String> {
    let alg = fapi::proof_algorithm(record);
    let listed = server.proofs.as_ref()?;
    (!listed.contains(&alg)).then(|| {
        format!(
            "its server signs DPoP proofs with {} and this relationship's \
             fedDpopAlg is {alg}",
            listed.join(", ")
        )
    })
}

/// `clientMetadata()`: the document whose address is the client's id.
#[tracing::instrument(level = "debug")]
pub fn client_metadata(client_id: &str, acs: &str, name: &str) -> Json {
    json!({
        "client_id": client_id,
        "client_name": name,
        "application_type": "web",
        "redirect_uris": [acs],
        "scope": SCOPE,
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "dpop_bound_access_tokens": true,
    })
}

/// The DID a token response is for; `None` where it is not one the profile
/// allows: bound to the proof's key, for the profile's scope.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject(tokens: &Sent) -> Option<String> {
    let of = |name: &str| js::or_empty(tokens.get(name));
    let granted = of("scope").split(' ').any(|one| one == SCOPE);
    let bound = of("token_type").eq_ignore_ascii_case("dpop");
    let sub = of("sub");
    (granted && bound && !sub.is_empty()).then_some(sub)
}

/// Whether a subject is a DID of the one method that is looked up.
#[tracing::instrument(level = "debug")]
pub fn is_plc(did: &str) -> bool {
    did.strip_prefix("did:plc:").is_some_and(|id| {
        id.len() == 24
            && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    })
}

/// The data server a DID's own document names.
#[tracing::instrument(level = "debug", skip(document))]
pub fn data_server(document: &Json, did: &str) -> Option<String> {
    if document["id"].as_str() != Some(did) {
        return None;
    }
    let all = document["service"].as_array()?;
    let one = all.iter().find(|one| {
        one["id"]
            .as_str()
            .is_some_and(|id| id.ends_with("#atproto_pds"))
    })?;
    let at = one["serviceEndpoint"].as_str()?;
    let at = at.strip_suffix('/').unwrap_or(at);
    (!at.is_empty()).then(|| at.to_string())
}

/// Whether a data server's document names an issuer as one of its own.
#[tracing::instrument(level = "debug", skip(document))]
pub fn names_issuer(document: &Json, issuer: &str) -> bool {
    let servers = document["authorization_servers"].as_array();
    servers.is_some_and(|all| all.iter().any(|one| one == issuer))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";

    #[test]
    fn only_a_plc_did_is_looked_up() {
        assert!(is_plc(DID));
        for bad in [
            "",
            "did:web:evil.example",
            "did:plc:ewvi7nxzyoun6zhxrhs64oi",
            "did:plc:ewvi7nxzyoun6zhxrhs64oi1",
            "did:plc:EWVI7NXZYOUN6ZHXRHS64OIZ",
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz/../x",
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz\n",
        ] {
            assert!(!is_plc(bad), "{bad}");
        }
    }

    #[test]
    fn a_document_speaks_for_itself_alone() {
        let service = json!([{ "id": "#other", "serviceEndpoint": "x" },
            { "id": "#atproto_pds", "serviceEndpoint": "https://pds/" }]);
        let doc = json!({ "id": DID, "service": service });
        assert_eq!(data_server(&doc, DID).as_deref(), Some("https://pds"));
        assert_eq!(data_server(&doc, "did:plc:another"), None);
        assert_eq!(data_server(&json!({ "id": DID }), DID), None);
        let names = json!({ "authorization_servers": ["https://a"] });
        assert!(names_issuer(&names, "https://a"));
        assert!(!names_issuer(&names, "https://a/"));
        assert!(!names_issuer(&json!({}), ""));
    }

    #[test]
    fn a_server_is_its_own_issuers_and_has_every_endpoint() {
        let whole = json!({
            "issuer": "https://a", "token_endpoint": "t",
            "authorization_endpoint": "z",
            "pushed_authorization_request_endpoint": "p",
            "dpop_signing_alg_values_supported": ["ES256"],
        });
        let one = server(&whole, "https://a").unwrap();
        assert!(server(&whole, "https://b").is_none());
        for name in ["token_endpoint", "authorization_endpoint"] {
            let mut less = whole.clone();
            less[name] = "".into();
            assert!(server(&less, "https://a").is_none());
        }
        let record =
            |alg: &str| Record::from_json(&json!({ "fedDpopAlg": alg }));
        assert_eq!(proofs_problem(&one, &record("")), None);
        assert!(proofs_problem(&one, &record("ES384")).is_some());
    }

    #[test]
    fn a_token_is_bound_and_for_the_scope() {
        let of = |more: Json| {
            let mut all = json!({ "sub": DID, "scope": "a atproto",
                                  "token_type": "DPoP" });
            for (name, value) in more.as_object().unwrap() {
                all[name] = value.clone();
            }
            subject(all.as_object().unwrap())
        };
        assert_eq!(of(json!({})).as_deref(), Some(DID));
        for bad in [
            json!({ "sub": "" }),
            json!({ "scope": "atprotox" }),
            json!({ "token_type": "Bearer" }),
        ] {
            assert_eq!(of(bad), None);
        }
    }
}
