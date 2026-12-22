// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `http_challenge` (`spiffe/spiffe_attestor_http_challenge.ts`): a nonce
//! served over HTTP by the host an agent says it is. The host is the
//! CALLER'S kind of address, so it is dialled only after it matched
//! `spiffe.httpChallengeAllowedDnsPatterns`, and an empty list allows none —
//! stricter than SPIRE.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use sts_core::errors::codes;

use super::{
    base64, object, selectors, Attested, Context, NodeAttestor, Refusal, Status,
};
use crate::id::SpiffeId;
use crate::js;
use crate::patterns::JsPattern;
use crate::ports::{list, number, on, Outbound, Random, Settings};

/// `HttpChallengeAttestor`.
pub struct HttpChallenge {
    pub settings: Arc<dyn Settings>,
    pub random: Arc<dyn Random>,
    pub outbound: Arc<dyn Outbound>,
}

struct Rules {
    patterns: Vec<JsPattern>,
    required_port: i64,
    non_root_ports: bool,
    tofu: bool,
    verify_client_ip: bool,
}

impl HttpChallenge {
    fn rules(&self) -> Result<Rules, String> {
        let s = &*self.settings;
        let texts = list(s, "spiffe.httpChallengeAllowedDnsPatterns");
        if texts.is_empty() {
            return Err("spiffe.httpChallengeAllowedDnsPatterns is empty, \
                        and this server dials no host name nobody allowed"
                .into());
        }
        let mut patterns = Vec::new();
        for text in texts {
            patterns.push(JsPattern::new(&text).map_err(|why| {
                format!("cannot compile allowed_dns_pattern \"{text}\": {why}")
            })?);
        }
        let rules = Rules {
            patterns,
            required_port: number(s, "spiffe.httpChallengeRequiredPort"),
            non_root_ports: on(s, "spiffe.httpChallengeAllowNonRootPorts"),
            tofu: on(s, "spiffe.httpChallengeTofu"),
            verify_client_ip: on(s, "spiffe.httpChallengeVerifyClientIp"),
        };
        let non_root = rules.required_port >= 1024
            || (rules.required_port == 0 && rules.non_root_ports);
        if !rules.tofu && non_root {
            return Err("you can not turn off trust on first use (TOFU) when \
                        non-root ports are allowed"
                .into());
        }
        Ok(rules)
    }
}

/// `/^[a-zA-Z][a-zA-Z0-9-]*$/`, and at most 32 characters.
fn agent_name_valid(name: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[async_trait]
impl NodeAttestor for HttpChallenge {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "http_challenge"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "A nonce served over HTTP from a host name the realm allows, fetched \
         by this server — as strong as the network's DNS."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let rules = self.rules().map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!(
                    "http_challenge is not configured in this realm: {why}."
                ),
            )
        })?;
        let data = object(ctx.payload).ok_or_else(|| {
            Refusal::new(
                codes::STS_SPIFFE_0086,
                Status::InvalidArgument,
                "failed to unmarshal data",
            )
        })?;
        let host = js::text_or_empty(&data["hostname"]);
        let agent = js::text_or_empty(&data["agentname"]);
        let port = js::number(data.get("port"));
        let bad = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0103, Status::InvalidArgument, why)
        };
        let said = js::number_text(port);
        if rules.required_port != 0 && port != rules.required_port as f64 {
            return Err(bad(format!(
                "port {said} is not allowed to be used by this server"
            )));
        }
        if !rules.non_root_ports && port >= 1024.0 {
            return Err(bad(format!(
                "port {said} is not allowed to be >= 1024"
            )));
        }
        if !agent_name_valid(&agent) {
            return Err(bad("agent name is not valid".into()));
        }
        let denied = |code, why: String| {
            Err(Refusal::new(code, Status::PermissionDenied, why))
        };
        if host == "localhost" {
            return denied(
                codes::STS_SPIFFE_0104,
                "you can not use localhost as a hostname".into(),
            );
        }
        let whole = port.fract() == 0.0 && port > 0.0 && port < 65536.0;
        if host.is_empty()
            || host.contains(['/', ':'])
            || !whole
            || !rules.patterns.iter().any(|p| p.is_match(&host))
        {
            return denied(
                codes::STS_SPIFFE_0104,
                "the requested hostname is not allowed to connect".into(),
            );
        }
        if rules.verify_client_ip {
            let unknown = |why: String| {
                Refusal::new(codes::STS_SPIFFE_0091, Status::Internal, why)
            };
            if ctx.client_ip.is_empty() {
                return Err(unknown(
                    "client IP not available for verification".into(),
                ));
            }
            let found = self.outbound.lookup(&host).await.map_err(|why| {
                unknown(format!("failed to resolve hostname \"{host}\": {why}"))
            })?;
            if !found.iter().any(|ip| ip == ctx.client_ip) {
                return denied(
                    codes::STS_SPIFFE_0090,
                    format!(
                        "client IP {} does not match any address for hostname \
                         \"{host}\"",
                        ctx.client_ip
                    ),
                );
            }
        }
        let internal = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0095, Status::Internal, why)
        };
        let bytes = self.random.bytes(32).map_err(internal)?;
        let nonce = base64(&bytes).replace('+', "-").replace('/', "_");
        let challenge = json!({ "nonce": nonce }).to_string();
        ctx.conversation.challenge(challenge.into_bytes()).await?;
        let path = format!(
            "/.well-known/spiffe/nodeattestor/http_challenge/{agent}/challenge"
        );
        let fetched = self
            .outbound
            .http_challenge(&host, port as u16, &path)
            .await
            .and_then(|body| {
                let text = String::from_utf8_lossy(&body);
                (js::trim(&text) == nonce).then_some(()).ok_or_else(|| {
                    "expected nonce was not found in HTTP response".into()
                })
            });
        if let Err(why) = fetched {
            return denied(
                codes::STS_SPIFFE_0105,
                format!("challenge verification failed: {why}"),
            );
        }
        let agent_id = SpiffeId::make(
            ctx.trust_domain,
            &format!("/spire/agent/http_challenge/{host}"),
        )
        .map_err(|_| internal("failed to make spiffe id".into()))?
        .id;
        Ok(Attested {
            agent_id,
            selectors: selectors(self.kind(), vec![format!("hostname:{host}")]),
            can_reattest: !rules.tofu,
            method: "agent attestation (http_challenge)".into(),
            note: format!(
                "attested by a nonce served from {host}:{said}, as strong as \
                 the network's DNS"
            ),
            evidence: None,
        })
    }
}
