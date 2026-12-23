// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT EVERY PROTOCOL ENDS IN (`completeSignIn()`, `finishSignIn()`): a
//! verified answer as one shape, and the session's account of it. The shape
//! is also what is held while the person links, steps up or completes a
//! profile, so its names are Node's.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_registers::js;

use super::{bag_rows, Refused};
use crate::links::Asserted;
use crate::map::Incoming;
use crate::record::Record;
use crate::relying::client::Refresh;
use crate::subject::{Decision, How};
use crate::surface;

/// What verified an answer: asked about again when a held one is taken up.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Signer {
    /// The relationship's signing certificate.
    Certificate,
    /// A key of the partner's set.
    Jwk { jwk: Json },
    /// The secret an HMAC was made with, by its fingerprint.
    SharedSecret { fingerprint: String },
    /// A DID whose data server named this issuer.
    Did { did: String },
    /// Nothing was signed: the partner's own endpoint was asked.
    #[default]
    None,
}

/// A verified answer, of any protocol (`result`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SignIn {
    pub subject: String,
    pub issuer: String,
    pub name_format: String,
    pub name_qualifier: String,
    pub sp_name_qualifier: String,
    pub session_index: String,
    /// When the partner's session ends, in milliseconds; 0 for no bound.
    pub session_not_on_or_after: f64,
    /// OpenID Connect's `sid`.
    pub sid: String,
    /// Kept where the partner has an end-session endpoint, which is sent it.
    pub id_token: String,
    pub bag: Map<String, Json>,
    pub amr: Vec<String>,
    pub acr: String,
    #[serde(deserialize_with = "signer_or_none")]
    pub signer: Option<Signer>,
    pub return_to: String,
    pub application: String,
    pub authn_pending: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect: Option<Json>,
    /// The person has already stepped up here for this answer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stepped_up: bool,
    /// The partner's refresh token, for the session to hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partner_refresh: Option<Refresh>,
    /// When the partner authenticated them, in seconds; 0 for unsaid.
    pub authenticated_at: f64,
    /// What a newcomer was asked for here and gave, by attribute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_supplied: Option<Map<String, Json>>,
}

// A row whose signer cannot be read has none, and is refused for it.
fn signer_or_none<'de, D>(from: D) -> Result<Option<Signer>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Json::deserialize(from)?;
    Ok(serde_json::from_value(value).ok())
}

/// `federatedAmr(partner)`: `federated` first, then the partner's own.
#[tracing::instrument(level = "debug", skip_all)]
pub fn federated_amr(partner: &[Json]) -> Vec<String> {
    let said = partner
        .iter()
        .map(|one| js::trim(&js::or_empty(Some(one))).to_string())
        .filter(|one| !one.is_empty() && one != "federated");
    std::iter::once("federated".to_string())
        .chain(said)
        .collect()
}

/// `partnerDisownsMail(bag)`: the partner said the address is not verified.
#[tracing::instrument(level = "debug", skip_all)]
pub fn disowns_mail(bag: &Map<String, Json>) -> bool {
    let said = match bag.get("email_verified") {
        Some(Json::Array(all)) => all.first(),
        one => one,
    };
    said.is_some_and(|v| js::string(v).eq_ignore_ascii_case("false"))
}

impl SignIn {
    /// What the person gave here, where this sign-in is to create them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn supplied(&self, decision: &Decision) -> Option<&Map<String, Json>> {
        self.profile_supplied.as_ref().filter(|_| decision.create)
    }

    /// An address the newcomer typed is unverified, whatever the partner
    /// said of the one it did not send.
    fn typed_mail(&self, decision: &Decision) -> bool {
        self.supplied(decision).is_some_and(|all| {
            all.keys().any(|n| n.eq_ignore_ascii_case("mail"))
        })
    }

    /// What the subject rules read of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn asserted(&self) -> Asserted {
        Asserted {
            subject: self.subject.clone(),
            issuer: self.issuer.clone(),
            name_format: self.name_format.clone(),
            name_qualifier: self.name_qualifier.clone(),
        }
    }

    /// `partnerSessionOf()`: what a sign-out in either direction is matched
    /// against and built from.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn partner_session(&self, record: &Record, now_ms: i64) -> Json {
        let issuer = match self.issuer.as_str() {
            "" => record.text("fedPeer"),
            issuer => issuer,
        };
        let mut out = json!({
            "relationship": record.id(),
            "protocol": record.protocol(),
            "issuer": issuer,
            "at": now_ms,
        });
        match record.protocol() {
            "saml2" | "wsfed" => {
                out["nameId"] = json!(self.subject);
                out["nameIdFormat"] = json!(self.name_format);
                out["nameQualifier"] = json!(self.name_qualifier);
                out["spNameQualifier"] = json!(self.sp_name_qualifier);
                out["sessionIndex"] = json!(self.session_index);
            }
            "oidc" => {
                out["sub"] = json!(self.subject);
                out["sid"] = json!(self.sid);
                if !self.id_token.is_empty() {
                    out["idToken"] = json!(self.id_token);
                }
            }
            _ => {}
        }
        out
    }
}

/// `protocolRow(id).label`, or the id.
// A hot path: no span.
pub fn protocol_name(record: &Record) -> String {
    surface::protocol_label(record.protocol())
}

fn partner_of<'a>(record: &'a Record, unnamed: &'a str) -> &'a str {
    match record.text("fedPeer") {
        "" => unnamed,
        peer => peer,
    }
}

/// `finishSignIn()`'s `via`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn via(record: &Record) -> String {
    format!("Federation ({})", protocol_name(record))
}

/// `finishSignIn()`'s `detail`: what a session says of how it began.
#[tracing::instrument(level = "debug", skip_all)]
pub fn session_detail(
    record: &Record,
    result: &SignIn,
    mapped: &Incoming,
    decision: &Decision,
    now_ms: i64,
) -> Map<String, Json> {
    let named = protocol_name(record);
    let confirmed = decision.how == How::Confirmed;
    let provider = record.text("fedProvider");
    let detail = json!({
        "credential": {
            "kind": "federation",
            "id": record.id(),
            "relationship": record.id(),
        },
        "application": record.text("fedApplication"),
        "method": format!(
            "{named} assertion from {}, verified against this \
             relationship's configured key",
            partner_of(record, record.id())
        ),
        "sub": result.subject,
        "summary": format!(
            "{} was signed in through the federation relationship \"{}\"{}; \
             this service checked no credential of theirs and verified {}'s \
             signature",
            decision.username,
            record.id(),
            if confirmed {
                ", linked to the partner after signing in here"
            } else {
                ""
            },
            partner_of(record, "the partner")
        ),
        "note": "No credential was checked HERE — the partner authenticated \
                 this person and this service verified the partner's \
                 signature. That is the one thing this service does check.",
        "federation": {
            "id": record.id(),
            "peer": record.text("fedPeer"),
            "protocol": record.protocol(),
            "category": if record.is_consumer() {
                "consumer"
            } else {
                "enterprise"
            },
            "provider": provider,
            "protocolLabel": named,
            "subject": result.subject,
            "link": decision.link,
            "create": decision.create,
            "policy": decision.policy.id(),
            "how": decision.how.id(),
            "updateAttributes": record.on("fedUpdateUserAttributes", true),
            "attributes": mapped.json()["attributes"],
            "mailVerified":
                !disowns_mail(&result.bag) && !result.typed_mail(decision),
            "mapped": mapped.mapped.len(),
            "unmapped": mapped
                .unmapped
                .iter()
                .map(|one| one.incoming.as_str())
                .collect::<Vec<_>>(),
        },
        "fedPartnerSession": result.partner_session(record, now_ms),
        "sessionNotOnOrAfter": result.session_not_on_or_after,
    });
    match detail {
        Json::Object(detail) => detail,
        _ => Map::new(),
    }
}

/// `samlFieldsFor(record)`: what the application register keeps of a
/// partner.
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_fields(record: &Record) -> Json {
    let mut out = Map::new();
    let mut put = |name: &str, from: &str| {
        let value = record.text(from);
        if !value.is_empty() {
            out.insert(name.to_string(), json!(value));
        }
    };
    match record.protocol() {
        "saml2" | "saml11" => {
            put("samlEntityId", "fedPeer");
            put("samlSigningCertificate", "fedSigningCertificate");
        }
        "wsfed" => put("wsfedRealm", "fedPeer"),
        "oidc" | "oauth2" => put("oauthClientId", "fedClientId"),
        _ => {}
    }
    Json::Object(out)
}

/// The answer verified and gives nobody a name.
#[tracing::instrument(level = "debug", skip_all)]
pub fn unnamed(record: &Record, result: &SignIn) -> Box<Refused> {
    let source = record.text("fedUsernameSource");
    let why = if source.is_empty() {
        "it carried no subject, and no fedUsernameSource is configured to \
         take one from an attribute instead"
            .to_string()
    } else {
        format!(
            "this relationship takes the username from \"{source}\", which \
             was not sent, and there was no subject either"
        )
    };
    let mut out = Refused::new(
        400,
        codes::STS_FED_0043,
        "The partner named nobody",
        format!(
            "The assertion verified, but nothing in it could be read as a \
             username: {why}"
        ),
    );
    out.rows = bag_rows(&result.bag);
    out
}

/// `signedInView()`: the page of a sign-in that was going nowhere.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signed_in_view(
    record: &Record,
    result: &SignIn,
    mapped: &Incoming,
    username: &str,
    session: &str,
    autocreate: bool,
) -> Json {
    let sent = mapped.json();
    json!({
        "kind": "signedIn",
        "relationship": record.id(),
        "partner": record.label(),
        "peer": record.text("fedPeer"),
        "protocol": protocol_name(record),
        "subject": result.subject,
        "username": username,
        "usernamePrefixed": sent["usernamePrefixed"],
        "usernameFrom": sent["usernameFrom"],
        "session": session,
        "autocreate": autocreate,
        "updates": record.on("fedUpdateUserAttributes", true),
        "mapped": sent["mapped"],
        "unmapped": mapped
            .unmapped
            .iter()
            .map(|one| {
                json!({ "incoming": one.incoming, "values": one.values })
            })
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_answer_reads_back_whole_and_one_without_a_signer_has_none() {
        let held = SignIn {
            subject: "s".into(),
            signer: Some(Signer::Jwk {
                jwk: json!({ "kty": "RSA" }),
            }),
            ..SignIn::default()
        };
        let row = serde_json::to_value(&held).unwrap();
        assert_eq!(row["signer"]["kind"], "jwk");
        assert_eq!(serde_json::from_value::<SignIn>(row).unwrap(), held);
        for bad in [json!(null), json!({ "kind": "x" }), json!("jwk")] {
            let row = json!({ "subject": "s", "signer": bad });
            let read: SignIn = serde_json::from_value(row).unwrap();
            assert_eq!(read.signer, None);
        }
        let none = json!({ "signer": { "kind": "shared-secret",
                                       "fingerprint": "f" } });
        let read: SignIn = serde_json::from_value(none).unwrap();
        assert!(matches!(read.signer, Some(Signer::SharedSecret { .. })));
    }

    #[test]
    fn a_partners_own_word_for_federated_is_not_repeated() {
        let said = [json!("pwd"), json!("federated"), json!(""), json!(null)];
        assert_eq!(federated_amr(&said), ["federated", "pwd"]);
    }
}
