// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! KERBEROS TOKENS IN THE TOKEN EXCHANGE (#658; `oauth2.ts`'s
//! `kerberosSubject()`, `kerberosActor()` and `kerberosExchangeToken()`).
//!
//! A `subject_token` or `actor_token` typed by one of the Kerberos Token
//! Profile 1.1's six URIs is an AP-REQ for this server's own SPN, accepted by
//! its acceptor in every mode, which spends it. A ticket for one service
//! proves nothing to another, so what makes a subject token a DELEGATED one is
//! how it was obtained:
//!
//! * by S4U2Proxy: its PAC names the services it passed through, and the last
//!   of them must be the exchanging client (`STS-OAUTH-0989`); the ones before
//!   are the issued token's prior actors;
//! * with a TGT the subject forwarded, which only a client trusted for
//!   unconstrained delegation may present (`STS-OAUTH-0990`);
//! * neither: a ticket the subject made for this server and handed over,
//!   refused in every mode (`STS-OAUTH-0991`), unless it is the exchanging
//!   client's own.
//!
//! A Kerberos token asked for is this realm's KDC's, for one target that is a
//! Kerberos service, with every party that acted in its PAC. The KDC's own
//! policy is asked first, as for a ticket bought from it. Its key goes in the
//! answer, which is therefore made only over TLS.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use super::exchange::client_actor_subject;
use super::{s, Issuing, TokenEndpoint};

/// How a ticket's client came to be represented by whoever presents it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    S4u2Proxy,
    Forwarded,
    /// It is the presenter's own, or was handed over.
    Own,
}

/// A Kerberos token the acceptor accepted, and spent.
#[derive(Clone)]
pub struct AcceptedTicket {
    /// A person of this realm by name alone, anybody else with the realm.
    pub name: String,
    pub components: Vec<String>,
    pub realm: String,
    pub is_service: bool,
    pub own_realm: bool,
    pub key_identifier: String,
    /// What the KDC checked, in words.
    pub method: String,
    pub shape: Shape,
    /// The services that acted, in the order they did.
    pub transited: Vec<String>,
    /// The PAC, for a token issued about a client of another realm.
    pub pac: Option<Vec<u8>>,
}

impl AcceptedTicket {
    fn principal(&self) -> String {
        format!("{}@{}", self.components.join("/"), self.realm)
    }
}

/// An application, as the exchange asks of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Party {
    pub identifier: String,
    pub client_ids: Vec<String>,
    /// The Kerberos service it is: its SPN, and that SPN's realm.
    pub service: Option<(String, String)>,
    pub trusted_for_delegation: bool,
}

impl Party {
    /// `registersClient()`.
    fn registers(&self, client_id: &str) -> bool {
        !client_id.is_empty()
            && (self.identifier == client_id
                || self.client_ids.iter().any(|one| one == client_id))
    }

    fn subject(&self, namespaced: bool) -> String {
        let id = self.client_ids.iter().find(|one| !one.is_empty());
        client_actor_subject(id.unwrap_or(&self.identifier), namespaced)
    }
}

/// What the KDC is asked for.
pub struct TicketAsked {
    pub token_type: String,
    pub subject: String,
    /// The subject's Kerberos realm; `None` for this one's.
    pub subject_realm: Option<String>,
    pub target: (String, String),
    pub transited: Vec<String>,
    pub carried_pac: Option<Vec<u8>>,
}

/// The token the KDC made.
pub struct IssuedTicket {
    pub token: Vec<u8>,
    pub key_identifier: String,
    pub key: Vec<u8>,
    pub etype: i64,
    pub expires_ms: i64,
    pub service_principal: String,
}

type Awaited<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// This realm's acceptor, its KDC, and the applications as they name them.
pub trait KerberosExchange: Send + Sync {
    /// Accepts a token, which spends it. The refusal is a sentence.
    fn accept<'a>(
        &'a self,
        token: &'a str,
        token_type: &'a str,
        via: &'static str,
    ) -> Awaited<'a, Result<AcceptedTicket, String>>;
    /// What the KDC asks before it issues such a ticket: the issuance
    /// policy, with the risk and the device it knows of, and whether the
    /// person would have to choose a role. The code is `None` where the
    /// policy itself refused.
    fn may_issue(
        &self,
        asked: &TicketAsked,
    ) -> Result<(), (Option<ErrorCode>, String)>;
    /// Mints a ticket and the AP-REQ around it. The refusal is a sentence.
    fn issue(
        &self,
        asked: TicketAsked,
    ) -> Awaited<'_, Result<IssuedTicket, String>>;
    /// `applications.get()`.
    fn party(&self, identifier: &str) -> Option<Party>;
    /// Every application with the client_id, the registered ones first.
    fn clients(&self, client_id: &str) -> Vec<Party>;
    /// `applications.forAudience()`.
    fn for_audience(&self, audience: &str) -> Option<Party>;
    /// `applicationOfTransited()`: the application a service of a PAC is.
    fn transited(&self, service: &str) -> Option<Party>;
}

/// The slot, filled as the Kerberos family starts. Empty, no Kerberos token
/// is taken or issued.
pub type KerberosSlot = OnceLock<Arc<dyn KerberosExchange>>;

/// Why a Kerberos token is not exchanged.
pub(super) struct Refused {
    pub code: ErrorCode,
    pub error: &'static str,
    pub why: String,
}

fn no(code: ErrorCode, why: impl Into<String>) -> Refused {
    Refused {
        code,
        error: "invalid_request",
        why: why.into(),
    }
}

/// `consumedInput()` of a ticket; an actor's says nothing of its shape.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn consumed(
    which: &str,
    ticket: &AcceptedTicket,
    shape: Shape,
) -> Json {
    json!({
        "kind": format!("{which} (Kerberos AP-REQ)"),
        "identifier": ticket.key_identifier,
        "note": format!(
            "a Kerberos ticket for this authorization server's own SPN, \
             accepted under its key in every mode{}",
            match shape {
                Shape::S4u2Proxy =>
                    ", obtained by S4U2Proxy (its PAC's \
                     S4U_DELEGATION_INFO names the exchanging client last)",
                Shape::Forwarded => ", bought with a forwarded TGT",
                Shape::Own => "",
            }
        ),
    })
}

/// What an exchange for a Kerberos token is about.
pub(super) struct Wanted<'a> {
    pub issuing: &'a Issuing<'a>,
    pub token_type: &'a str,
    pub username: &'a str,
    pub presented: Option<&'a AcceptedTicket>,
    pub act: &'a Json,
    pub audiences: &'a [String],
    /// The application the delegation policy found the target to be.
    pub target: &'a str,
}

impl TokenEndpoint {
    /// Accepts a subject_token, and reads who it is about.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn kerberos_subject(
        &self,
        port: &dyn KerberosExchange,
        client_id: &str,
        (token, token_type): (&str, &str),
        kerberos_out: bool,
    ) -> Result<(Json, AcceptedTicket), Refused> {
        let ticket = port
            .accept(token, token_type, "an RFC 8693 subject_token")
            .await
            .map_err(|why| {
                tracing::info!(
                    "oauth2: a Kerberos subject_token from \"{client_id}\" \
                     was refused: {why}"
                );
                no(codes::STS_OAUTH_0988, why)
            })?;
        let itself = if ticket.is_service {
            port.party(&ticket.name)
        } else {
            None
        };
        let own = itself.as_ref().is_some_and(|p| p.registers(client_id));
        let of_client = port
            .clients(client_id)
            .into_iter()
            .next()
            .or_else(|| port.party(client_id));
        let last = ticket.transited.last().map_or("", String::as_str);
        let last_party = match ticket.shape {
            Shape::S4u2Proxy if !last.is_empty() => port
                .transited(last)
                .filter(|party| party.registers(client_id)),
            _ => None,
        };
        let client = if let Some(party) = &last_party {
            party.identifier.clone()
        } else if let Some(party) = itself.as_ref().filter(|_| own) {
            party.identifier.clone()
        } else {
            of_client
                .as_ref()
                .map_or_else(|| client_id.to_string(), |p| p.identifier.clone())
        };
        match ticket.shape {
            Shape::Own if !own => {
                return Err(no(
                    codes::STS_OAUTH_0991,
                    "The Kerberos subject_token was not obtained by Kerberos \
                     delegation: its PAC carries no S4U_DELEGATION_INFO and it \
                     is not FORWARDED. A ticket the subject made for this \
                     authorization server and handed over is not evidence that \
                     anybody may act for them; obtain one by S4U2Proxy to this \
                     server, or with a TGT the subject forwarded.",
                ));
            }
            Shape::S4u2Proxy if last_party.is_none() => {
                return Err(no(
                    codes::STS_OAUTH_0989,
                    format!(
                        "The Kerberos subject_token's S4U_DELEGATION_INFO \
                         names {} as the service that obtained it, and the \
                         exchanging client is {client_id}. Only the party a \
                         ticket was delegated to may exchange it.",
                        if last.is_empty() { "nobody" } else { last }
                    ),
                ));
            }
            Shape::Forwarded
                if !of_client
                    .as_ref()
                    .is_some_and(|p| p.trusted_for_delegation) =>
            {
                return Err(no(
                    codes::STS_OAUTH_0990,
                    format!(
                        "The Kerberos subject_token was bought with a \
                         forwarded TGT, and the client {client} is not \
                         trusted for unconstrained delegation \
                         (krb5TrustedForDelegation)."
                    ),
                ));
            }
            _ => {}
        }
        self.met_by_ticket(&ticket, client_id);
        let namespaced = self.bcp_mode().enabled;
        // The prior chain, least to most recent, the most recent outermost
        // (RFC 8693 section 4.1).
        let acted = match ticket.shape {
            Shape::S4u2Proxy => {
                &ticket.transited[..ticket.transited.len().saturating_sub(1)]
            }
            _ => &[],
        };
        let act = acted.iter().fold(Json::Null, |inner, one| {
            let mut entry = json!({
                "sub": port
                    .transited(one)
                    .map_or_else(|| one.clone(), |p| p.subject(namespaced)),
            });
            if !inner.is_null() {
                entry["act"] = inner;
            }
            entry
        });
        let (sub, username) = if let Some(party) = &itself {
            (party.subject(namespaced), party.identifier.clone())
        } else if ticket.own_realm {
            let user = self.people.user_for(&ticket.name);
            let sub = s(user.get("sub"));
            if sub.is_empty() && self.people.has_subject_resolver() {
                return Err(no(
                    codes::STS_OAUTH_0992,
                    format!(
                        "The Kerberos subject_token names \"{}\", who has no \
                         directory entry here, so there is nobody to issue a \
                         token about.",
                        ticket.name
                    ),
                ));
            }
            let named = s(user.get("username"));
            let named = if named.is_empty() {
                ticket.name.clone()
            } else {
                named
            };
            (sub, named)
        } else if kerberos_out {
            // Somebody of another Kerberos realm needs no entry here for a
            // Kerberos ticket: it carries the PAC their own realm wrote.
            (String::new(), ticket.name.clone())
        } else {
            return Err(no(
                codes::STS_OAUTH_0992,
                format!(
                    "The Kerberos subject_token names {}, a principal of \
                     another Kerberos realm with no directory entry here; \
                     only a Kerberos token can be issued about them.",
                    ticket.name
                ),
            ));
        };
        let mut subject = json!({
            "sub": sub, "username": username, "aud": [client],
            "client_id": client_id, "jti": ticket.key_identifier,
        });
        if !act.is_null() {
            subject["act"] = act;
        }
        Ok((subject, ticket))
    }

    fn met_by_ticket(&self, ticket: &AcceptedTicket, client_id: &str) {
        let Some(records) = &self.records else {
            return;
        };
        records.record_authentication(
            &json!({
                "presented": ticket.principal(),
                "protocol": "OAuth 2.0",
                "method": "RFC 8693 token exchange of a Kerberos token \
                           (subject_token)",
                "client_id": client_id,
                "note": format!(
                    "The ticket was accepted by this service's Kerberos \
                     acceptor under its own key, in every mode ({}), {}",
                    ticket.method,
                    match ticket.shape {
                        Shape::S4u2Proxy =>
                            "and the client obtained it by S4U2Proxy.",
                        Shape::Forwarded =>
                            "and it was bought with a forwarded TGT.",
                        Shape::Own => "and it is the client's own.",
                    }
                ),
            }),
            None,
        );
    }

    /// Accepts an actor_token: the exchanging client's own ticket.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn kerberos_actor(
        &self,
        port: &dyn KerberosExchange,
        client_id: &str,
        (token, token_type): (&str, &str),
    ) -> Result<(Json, AcceptedTicket), Refused> {
        let ticket = port
            .accept(token, token_type, "an RFC 8693 actor_token")
            .await
            .map_err(|why| no(codes::STS_OAUTH_0988, why))?;
        let own = ticket.is_service
            && port
                .party(&ticket.name)
                .is_some_and(|party| party.registers(client_id));
        if !own {
            return Err(no(
                codes::STS_OAUTH_0993,
                format!(
                    "The Kerberos actor_token's client is {}, not the \
                     exchanging client's own service principal; an \
                     actor_token is the exchanging client's own.",
                    ticket.principal()
                ),
            ));
        }
        let namespaced = self.bcp_mode().enabled;
        let claims = json!({
            "sub": client_actor_subject(client_id, namespaced),
            "client_id": client_id, "iss": "", "jti": ticket.key_identifier,
        });
        Ok((claims, ticket))
    }

    // A party by its principal name, which is what S4U_DELEGATION_INFO holds
    // (MS-PAC section 2.9); one with no SPN by its identifier.
    fn kerberos_name(&self, port: &dyn KerberosExchange, sub: &str) -> String {
        let id = sub.strip_prefix("urn:sts:client:").unwrap_or(sub);
        let mut parties = port.clients(id);
        parties.extend(port.party(id));
        let service = parties.iter().find_map(|p| p.service.as_ref());
        if let Some((spn, realm)) = service {
            return format!("{spn}@{realm}");
        }
        if let Some(party) = parties.into_iter().next() {
            return party.identifier;
        }
        let person = sub
            .to_lowercase()
            .starts_with("urn:uuid:")
            .then(|| self.people.name_for_subject(sub))
            .flatten();
        person
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| sub.to_string())
    }

    /// Issues the Kerberos token an exchange asked for: the answer (RFC 8693
    /// section 2.2.1, `N_A` for a token that is no access token), and what was
    /// made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn kerberos_answer(
        &self,
        port: &dyn KerberosExchange,
        wanted: &Wanted<'_>,
    ) -> Result<(Json, IssuedTicket), Refused> {
        let base = wanted.issuing.ask.base.to_lowercase();
        if !base.starts_with("https:") {
            return Err(no(
                codes::STS_OAUTH_0996,
                "A Kerberos token is answered with its session key, which is \
                 sent only over TLS; this request arrived without it.",
            ));
        }
        let nowhere = |why: String| Refused {
            code: codes::STS_OAUTH_0995,
            error: "invalid_target",
            why,
        };
        let [audience] = wanted.audiences else {
            return Err(nowhere(
                "A Kerberos token is for one service: name exactly one \
                 audience or resource."
                    .to_string(),
            ));
        };
        let found = Some(wanted.target)
            .filter(|name| !name.is_empty())
            .and_then(|name| port.party(name))
            .or_else(|| port.for_audience(audience))
            .or_else(|| port.party(audience));
        let target = found
            .and_then(|party| party.service)
            .or_else(|| service_named(audience))
            .ok_or_else(|| {
                nowhere(format!(
                    "The audience \"{audience}\" is not a Kerberos service: \
                     no application registered for it has an SPN@REALM \
                     identifier or a krb5ServicePrincipalName."
                ))
            })?;
        let mut transited = Vec::new();
        let mut acting = wanted.act;
        while acting.is_object() {
            transited.push(self.kerberos_name(port, &s(acting.get("sub"))));
            acting = acting.get("act").unwrap_or(&Json::Null);
        }
        transited.reverse();
        let foreign = wanted.presented.filter(|t| !t.own_realm);
        let itself = Some(wanted.username)
            .filter(|name| !name.is_empty())
            .and_then(|name| port.party(name))
            .and_then(|party| party.service);
        let (subject, realm, pac) = match (foreign, itself) {
            (Some(t), _) => {
                (t.components.join("/"), t.realm.clone(), t.pac.clone())
            }
            (None, Some((spn, realm))) => (spn, realm, None),
            (None, None) => (wanted.username.to_string(), String::new(), None),
        };
        let asked = TicketAsked {
            token_type: wanted.token_type.to_string(),
            subject,
            subject_realm: Some(realm).filter(|r| !r.is_empty()),
            target,
            transited,
            carried_pac: pac,
        };
        port.may_issue(&asked).map_err(|(code, why)| Refused {
            code: code.unwrap_or(codes::STS_OAUTH_0191),
            error: "access_denied",
            why,
        })?;
        let made = port.issue(asked).await.map_err(|why| {
            no(
                codes::STS_OAUTH_0997,
                format!("The Kerberos ticket could not be issued: {why}."),
            )
        })?;
        // The AP-REQ's own window: it is good once, within the clock skew.
        let left = made.expires_ms - self.clock.now_s() * 1000;
        let answer = json!({
            "access_token": URL_SAFE_NO_PAD.encode(&made.token),
            "issued_token_type": wanted.token_type,
            "token_type": "N_A",
            "expires_in": left.div_euclid(1000).max(1),
            "session_key": URL_SAFE_NO_PAD.encode(&made.key),
            "session_key_etype": made.etype,
        });
        Ok((answer, made))
    }
}

/// `servicePrincipalOf()` for a name: `<service>/<host>@<REALM>`.
#[tracing::instrument(level = "trace")]
pub fn service_named(name: &str) -> Option<(String, String)> {
    let (spn, realm) = name.split_once('@')?;
    let (class, host) = spn.split_once('/')?;
    let written = |part: &str| {
        !part.is_empty()
            && !part.contains('@')
            && !part.contains(char::is_whitespace)
    };
    (written(class) && written(host) && written(realm))
        .then(|| (spn.to_string(), realm.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_named_whole_or_not_at_all() {
        let named = service_named("HTTP/web.one.example@ONE.EXAMPLE");
        let parts = ("HTTP/web.one.example", "ONE.EXAMPLE");
        assert_eq!(named, Some((parts.0.into(), parts.1.into())));
        for none in [
            "",
            "ann@ONE.EXAMPLE",
            "HTTP/web",
            "/web@R",
            "HTTP/@R",
            "HTTP/web@",
            "HTTP/web@R@S",
            "HTTP/w b@R",
            "https://api.example/x",
        ] {
            assert_eq!(service_named(none), None, "{none}");
        }
    }

    #[test]
    fn a_party_registers_its_own_client_ids_only() {
        let party = Party {
            identifier: "HTTP/web@R".into(),
            client_ids: vec!["web".into(), String::new()],
            ..Party::default()
        };
        assert!(party.registers("web") && party.registers("HTTP/web@R"));
        assert!(!party.registers("") && !party.registers("we"));
        assert_eq!(party.subject(true), "urn:sts:client:web");
        assert_eq!(
            Party {
                client_ids: vec![],
                ..party
            }
            .subject(false),
            "HTTP/web@R"
        );
    }
}
