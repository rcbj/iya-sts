// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Pwned Passwords' range API by the one way out (`outbound/`), and the
//! breached passwords as the management API asks about them.

use std::sync::Arc;
use std::time::Duration;

use hyper::Method;
use sts_authn_api::breached::{BreachedPasswords, RangeAnswer, RangeApi};
use sts_core::settings::Settings;
use sts_mgmt_api::router::{PasswordScreen, Waited};
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;

use crate::outbound::{Ask, Effect, OutboundDoor};

/// `fetchPublished(base + prefix, …)` of `common/breached_passwords.ts`.
pub(crate) struct Ranges {
    pub(crate) door: Arc<OutboundDoor>,
    pub(crate) settings: Arc<Settings>,
}

impl RangeApi for Ranges {
    #[tracing::instrument(level = "debug", skip_all)]
    fn range<'a>(&'a self, url: &'a str, timeout_ms: u64) -> RangeAnswer<'a> {
        let wait = Duration::from_millis(timeout_ms);
        let cap = self.settings.value_of("federation.maxResponseBytes");
        let ask = Ask {
            family: &FEDERATION,
            url,
            method: Method::GET,
            headers: vec![("accept", "text/plain".to_string())],
            body: Vec::new(),
            agent: "federation",
            timeout: wait,
            cap: usize::try_from(cap.as_int()).unwrap_or(0),
            ca: Vec::new(),
            identity: None,
            // The setting admits its own host (#2619), and nothing else.
            exemption: Exemption {
                own_download: "risk.breachApiUrl".to_string(),
                ..Exemption::default()
            },
            signed_artifact: false,
            // A question, which nothing here would have to take back.
            effect: Effect::Asks,
        };
        Box::pin(async move {
            // The whole answer in that time, and not each piece of it: a
            // person is waiting.
            let answer = tokio::time::timeout(wait, self.door.send(ask))
                .await
                .map_err(|_| format!("it took more than {timeout_ms} ms"))?
                .map_err(|no| no.why)?;
            if !(200..300).contains(&answer.status) {
                return Err(format!("it answered {}", answer.status));
            }
            Ok(String::from_utf8_lossy(&answer.body).into_owned())
        })
    }
}

/// The screen the management API asks.
pub(crate) struct Screen(pub(crate) Arc<BreachedPasswords>);

impl PasswordScreen for Screen {
    // Hot path: two lookups.
    fn enabled(&self) -> bool {
        self.0.enabled()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn screen<'a>(&'a self, password: &'a str) -> Waited<'a> {
        Box::pin(async move {
            self.0.screen(password).await;
        })
    }
}
