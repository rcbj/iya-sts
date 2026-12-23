// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The shared outbound queue (`sts-deliveries`) as this process fills it,
//! for every kind on it: through the one door out, under the federation
//! family's settings as Node sends them, and after the store has what a
//! delivery tells of.

use std::sync::Arc;
use std::time::Duration;

use hyper::Method;
use sts_cluster::schedule::BoxFuture;
use sts_deliveries::{Commits, Door, Failed, How, Ports, Posted, Prepared};
use sts_store::persistence::Persistence;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;

use super::OAuthParts;
use crate::outbound::{Ask, Effect, How as Unsent, OutboundDoor};

struct ToClients {
    door: Arc<OutboundDoor>,
    settings: Arc<sts_core::settings::Settings>,
}

impl Door for ToClients {
    fn post<'a>(
        &'a self,
        url: &'a str,
        request: &'a Prepared,
        timeout: Duration,
    ) -> BoxFuture<'a, Posted> {
        Box::pin(async move {
            let mut headers = request.headers.clone();
            headers.push(("content-type", request.content_type.to_string()));
            let cap = self.settings.value_of("federation.maxResponseBytes");
            let asked = Ask {
                family: &FEDERATION,
                effect: Effect::Changes,
                url,
                method: Method::POST,
                headers,
                body: request.body.clone(),
                agent: "federation",
                timeout,
                cap: usize::try_from(cap.as_int()).unwrap_or(usize::MAX),
                ca: Vec::new(),
                identity: None,
                exemption: Exemption::default(),
                signed_artifact: false,
            };
            // Boxed: what a dial awaits is too large for every future that
            // may come to one.
            match Box::pin(self.door.send(asked)).await {
                Ok(answer) => Ok(answer.status),
                Err(no) => Err(Failed {
                    how: match no.how {
                        Unsent::Off => How::Off,
                        Unsent::Url => How::Url,
                        Unsent::Host => How::Host,
                        // The queue opens no unit, so one here is a mistake
                        // of this program's, as a request that cannot be
                        // made is.
                        Unsent::Build | Unsent::InUnit => How::Build,
                        Unsent::TimedOut => How::TimedOut,
                        // It answered, and more than this service reads.
                        Unsent::Peer | Unsent::TooLarge | Unsent::Network => {
                            How::Network
                        }
                    },
                    why: no.why,
                }),
            }
        })
    }
}

struct Stored(Arc<Persistence>);

impl Commits for Stored {
    fn stored(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(self.0.settle_writes())
    }
}

/// What every kind's queue stands on.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn ports(parts: &OAuthParts) -> Ports {
    Ports {
        settings: parts.settings.clone(),
        claims: parts.claims.clone(),
        realms: parts.registry.clone(),
        door: Arc::new(ToClients {
            door: parts.trust.outbound.clone(),
            settings: parts.settings.clone(),
        }),
        commits: Arc::new(Stored(parts.persistence.clone())),
        now_ms: Arc::new(sts_core::time::now_ms_f64),
        random_id: Arc::new(|| {
            sts_crypto::random::random_bytes(16)
                .map(|bytes| sts_crypto::b64::encode(&bytes))
                .map_err(|e| e.to_string())
        }),
        holder: parts.node_name.clone(),
    }
}
