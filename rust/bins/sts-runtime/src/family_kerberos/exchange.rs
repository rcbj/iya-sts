// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! KERBEROS TOKENS IN THE TOKEN EXCHANGE: the realm's acceptor and KDC
//! ([`super::tokens`]), and the applications as a ticket names them.

use std::sync::{Arc, Weak};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_kdc::kdc::ports::{KdcPolicy, RoleQuestion, RoleSubject};
use sts_oauth::token_endpoint::exchange_kerberos::{
    service_named, AcceptedTicket, IssuedTicket, KerberosExchange, Party,
    Shape, TicketAsked,
};
use sts_registers::applications::ApplicationRegistry;
use sts_ws_trust::ticket::{Kdc, Principal, TicketOrder};
use sts_ws_trust::verification::{Pending, TicketShape};

use super::tokens::Tokens;
use super::KerberosFamily;

/// What the exchange asks.
pub(super) struct Exchanges {
    family: Weak<KerberosFamily>,
    apps: Arc<ApplicationRegistry>,
}

impl Exchanges {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn over(
        family: &Arc<KerberosFamily>,
        apps: Arc<ApplicationRegistry>,
    ) -> Exchanges {
        Exchanges {
            family: Arc::downgrade(family),
            apps,
        }
    }

    // The family holds what holds this.
    fn tokens(&self) -> Result<Tokens, String> {
        let family = self.family.upgrade();
        family
            .map(Tokens)
            .ok_or_else(|| "it is stopping".to_string())
    }
}

fn texts(row: &Json, field: &str) -> Vec<String> {
    let text = |v: &Json| v.as_str().map(String::from);
    match &row["fields"][field] {
        Json::Array(all) => all.iter().filter_map(text).collect(),
        one => text(one).into_iter().collect(),
    }
}

fn party_of(row: &Json) -> Party {
    let identifier = row["identifier"].as_str().unwrap_or_default();
    let service = service_named(identifier).or_else(|| {
        let listed = texts(row, "krb5ServicePrincipalName");
        listed.iter().find_map(|one| service_named(one))
    });
    let trusted = texts(row, "krb5TrustedForDelegation");
    Party {
        identifier: identifier.to_string(),
        client_ids: texts(row, "oauthClientId"),
        service,
        trusted_for_delegation: trusted
            .first()
            .is_some_and(|one| one.eq_ignore_ascii_case("TRUE")),
    }
}

impl KerberosExchange for Exchanges {
    fn accept<'a>(
        &'a self,
        token: &'a str,
        token_type: &'a str,
        via: &'static str,
    ) -> Pending<'a, Result<AcceptedTicket, String>> {
        Box::pin(async move {
            let tokens = self.tokens()?;
            let ticket = tokens.0.accept_token(token, token_type, via).await?;
            Ok(AcceptedTicket {
                name: ticket.name,
                components: ticket.components,
                realm: ticket.realm,
                is_service: ticket.is_service,
                own_realm: ticket.own_realm,
                key_identifier: ticket.key_identifier,
                method: ticket.method,
                shape: match ticket.shape {
                    TicketShape::S4u2Proxy => Shape::S4u2Proxy,
                    TicketShape::Forwarded => Shape::Forwarded,
                    TicketShape::Own => Shape::Own,
                },
                transited: ticket.transited,
                pac: ticket.pac,
            })
        })
    }

    fn may_issue(
        &self,
        asked: &TicketAsked,
    ) -> Result<(), (Option<ErrorCode>, String)> {
        let tokens = self.tokens().map_err(|why| (None, why))?;
        let family = &tokens.0;
        let local = family.realm_here();
        let across = asked.subject_realm.as_ref().filter(|r| **r != local);
        let (spn, realm) = &asked.target;
        let application =
            format!("{spn}@{}", if realm.is_empty() { &local } else { realm });
        // Of a stranger's PAC no group is said here, so a policy that wants
        // one refuses.
        let question = RoleQuestion {
            application: application.clone(),
            subject: RoleSubject {
                name: match across {
                    Some(other) => format!("{}@{other}", asked.subject),
                    None => asked.subject.clone(),
                },
                cross_realm: across.is_some(),
                sids: Vec::new(),
            },
            actor: asked.transited.last().cloned(),
        };
        let policy: &dyn KdcPolicy = family.policies.as_ref();
        policy.may_issue(&question).map_err(|why| (None, why))?;
        if across.is_some() || asked.subject.contains('/') {
            return Ok(());
        }
        match policy.role_choice_refusal(&asked.subject, Some(&application)) {
            Some(why) => Err((Some(codes::STS_XACML_0332), why)),
            None => Ok(()),
        }
    }

    fn issue(
        &self,
        asked: TicketAsked,
    ) -> Pending<'_, Result<IssuedTicket, String>> {
        Box::pin(async move {
            let (spn, realm) = asked.target;
            let order = TicketOrder {
                token_type: &asked.token_type,
                subject: asked.subject,
                subject_realm: asked.subject_realm,
                target: Principal { spn, realm },
                transited: asked.transited,
                forwardable: true,
                forward_tgt: false,
                carried_pac: asked.carried_pac.as_deref(),
                lifetime_seconds: None,
            };
            let made = self.tokens()?.issue(order).await?;
            Ok(IssuedTicket {
                token: STANDARD
                    .decode(&made.token)
                    .map_err(|e| e.to_string())?,
                key_identifier: made.key_identifier,
                key: made.proof_key,
                etype: made.etype,
                expires_ms: made.expires.timestamp_millis(),
                service_principal: made.service_principal,
            })
        })
    }

    fn party(&self, identifier: &str) -> Option<Party> {
        self.apps.get(identifier).as_ref().map(party_of)
    }

    // The registered ones first: what development's token endpoint files of a
    // client it saw has the client_id too, and is not who is meant.
    fn clients(&self, client_id: &str) -> Vec<Party> {
        let mut rows = self.apps.every_for_client_id(client_id);
        rows.sort_by_key(|row| {
            row["registeredBy"].as_str().unwrap_or_default().is_empty()
        });
        rows.iter().map(party_of).collect()
    }

    fn for_audience(&self, audience: &str) -> Option<Party> {
        self.apps.for_audience(audience).as_ref().map(party_of)
    }

    fn transited(&self, service: &str) -> Option<Party> {
        let found = self
            .apps
            .get(service)
            .or_else(|| self.apps.for_service_principal(service));
        found.as_ref().map(party_of)
    }
}
