// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ANSWERS THAT ARE NEITHER OAUTH'S NOR AN ASSERTION'S: Steam's OpenID
//! 2.0 (`consumeSteamAssertion()`) and DiscourseConnect
//! (`consumeDiscourseAnswer()`).

use axum::response::Response;
use serde_json::{json, Map};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::time::now_ms_f64;
use sts_federation::record::Record;
use sts_federation::relying::consumer;
use sts_federation::relying::flow::Flow;
use sts_federation::relying::oauth::{self, Reading, Sent};
use sts_federation::relying::sign_in::{federated_amr, SignIn, Signer};
use sts_federation::relying::Refused;
use sts_federation::secrets::client_secret;
use sts_federation::{providers, surface};
use sts_oauth::used_assertions::{ClaimAsk, NotClaimed};

use super::ports::Keys;
use super::{Step, Turn};

impl Turn<'_> {
    /// An answer to a flow this browser started, of one of the two.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn consumer_answer(
        &mut self,
        record: &Record,
        flow: &Flow,
        handle: &str,
        params: &Sent,
    ) -> Step<Response> {
        let secret = client_secret(&Keys(self.deps()), record);
        if providers::adapts(record, "discourse-connect") {
            let (said, by) = consumer::discourse_answer(flow, params, &secret)?;
            let subject = oauth::sent(&said, "external_id").to_string();
            let mut sources = Map::new();
            sources.insert("token".into(), said.into());
            return self.read_and_complete(record, flow, sources, subject, by);
        }
        let base = &self.arrived.base;
        let steam = consumer::steam_answer(base, record, handle, params)?;
        let to = record.text("fedTokenUrl");
        let check = Some(steam.check.clone());
        let asked = self.dial().published("fedTokenUrl", to, check);
        if !asked.ok || !consumer::steam_confirms(&asked.text) {
            return Err(Refused::new(
                401,
                codes::STS_FED_0226,
                "The assertion did not verify",
                "Steam did not confirm that it signed this assertion.",
            ));
        }
        let kept = surface::number("STEAM_NONCE_KEEP_MS") as i64;
        let claim = ClaimAsk {
            format: "openid2".to_string(),
            use_: "steam-assertion".to_string(),
            issuer: record.text("fedPeer").to_string(),
            identifier: steam.nonce.clone(),
            expires_at: now_ms_f64() as i64 + kept,
            reserve: true,
            ..ClaimAsk::default()
        };
        let used = &self.deps().oauth.used;
        let held =
            self.rt.block_on(used.claim(&claim)).map_err(used_already)?;
        let mut sources = Map::new();
        let id = steam.steamid;
        sources.insert("token".into(), json!({ "steamid": id }));
        let summary = consumer::steam_summary(record, &secret, &id);
        if !summary.is_empty() {
            let asked = self.dial().published("fedUserinfoUrl", &summary, None);
            match asked.document() {
                Some(said) => {
                    sources.insert("userinfo".into(), said.clone());
                }
                None => tracing::info!(
                    "{}federation: {}: the Steam Web API gave no summary \
                     ({}), so this person has no name or picture from it.",
                    tag(codes::STS_FED_0228),
                    record.id(),
                    asked.why
                ),
            }
        }
        let done =
            self.read_and_complete(record, flow, sources, id, Signer::None);
        let spent = done.as_ref().is_ok_and(|r| r.status().as_u16() < 400);
        self.rt
            .block_on(self.deps().oauth.used.settle(&held, spent));
        done
    }

    /// What was asserted, read as the provider has it, and the sign-in
    /// finished.
    // A hot path: no span.
    pub fn read_and_complete(
        &mut self,
        record: &Record,
        flow: &Flow,
        sources: Sent,
        subject: String,
        by: Signer,
    ) -> Step<Response> {
        let read = oauth::reading(
            record,
            &sources,
            Reading {
                subject,
                bag: Map::new(),
                amr: federated_amr(&[]),
                acr: String::new(),
            },
        );
        let result = SignIn {
            subject: read.subject,
            issuer: record.text("fedPeer").to_string(),
            bag: read.bag,
            amr: read.amr,
            acr: read.acr,
            signer: Some(by),
            return_to: flow.return_to.clone(),
            application: flow.application.clone(),
            authn_pending: flow.authn_pending.clone(),
            connect: flow.connect.clone(),
            ..SignIn::default()
        };
        self.complete(record, flow, result)
    }
}

fn used_already(no: NotClaimed) -> Box<Refused> {
    tracing::debug!("federation: a Steam assertion was not claimed: {no:?}");
    Refused::new(
        401,
        codes::STS_FED_0227,
        "The assertion was refused",
        "This assertion was already used, or could not be proved unused.",
    )
}
