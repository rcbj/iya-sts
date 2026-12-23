// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN EXTERNAL AUTHZEN PDP ASKED ABOUT A TOKEN EXCHANGE
//! (`authzen/authzen_external_pdp.ts`): the settings that name it, the
//! client certificate this service is there, and the one POST. What is
//! asked and what an answer makes of the exchange are
//! [`sts_authzen::external`]'s.
//!
//! **EVERY WAY IT IS NOT ASKED IS A REFUSAL**, 503 to the client, and what
//! was wrong is in the log alone.

use std::sync::Arc;
use std::time::Duration;

use sts_authzen::external::{
    self, batch_of, fault, outcome_of, Narrowed, Question, Stopped,
};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm_lifecycle::BoxFuture;
use sts_core::settings::Settings;
use sts_core::unit;
use sts_oauth::delegation_policy::OutsideOpinion;
use sts_trust::outbound::policy::{AUTHZEN_PDP, FEDERATION};
use sts_trust::ports::{FileProblem, NamedFiles};

use crate::outbound::{Ask, Effect, How, Identity};
use crate::trust::Trust;

/// The wait where the setting holds none.
const WAIT_MS: i64 = 5000;

/// `AuthzenExternalPdp`.
pub(crate) struct ExternalPdp {
    pub settings: Arc<Settings>,
    pub trust: Arc<Trust>,
}

/// What the PDP's own certificate is held to.
enum Held {
    /// The truststores assigned to this use.
    Assigned,
    /// The certificates in `authzen.externalPdpCaFile`, and no others.
    File(Vec<String>),
    /// What every back-channel request is held to.
    Usual,
}

fn stopped(code: ErrorCode, why: &str) -> Stopped {
    tracing::error!("{}{why}", tag(code));
    fault(code)
}

/// The certificates of a PEM file, each a text of its own.
fn certificates_in(pem: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    pem.split(BEGIN)
        .skip(1)
        .filter_map(|rest| rest.split_once(END))
        .map(|(body, _)| format!("{BEGIN}{body}{END}\n"))
        .collect()
}

impl ExternalPdp {
    fn text(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    /// `readPem()`: what a setting's file holds. The log names the setting
    /// and never the file.
    fn pem(&self, setting: &str, what: &str) -> Result<String, Stopped> {
        let refuse = |why: String| {
            Err(stopped(
                codes::STS_AUTHZEN_0127,
                &format!("{setting} {why}"),
            ))
        };
        let file = self.text(setting);
        if file.is_empty() {
            return refuse("is empty while authzen.externalPdp is on.".into());
        }
        let text = match self.trust.files.read(&file) {
            Ok(text) => text,
            Err(FileProblem::NotAllowed) => {
                return refuse("is not a file this process may read.".into());
            }
            Err(FileProblem::Io { code, .. }) => {
                return refuse(format!("could not be read ({code})."));
            }
        };
        if !text.contains(&format!("{what}-----")) {
            let what = what.to_lowercase();
            return refuse(format!("does not hold a PEM {what}."));
        }
        Ok(text)
    }

    /// Whom the PDP's certificate must come from: what an administrator
    /// assigned to this use, else the file, else what every back-channel
    /// request trusts.
    fn held_to(&self) -> Result<Held, Stopped> {
        let use_case = AUTHZEN_PDP.use_case;
        let unusable = |why: &str| stopped(codes::STS_AUTHZEN_0127, why);
        let chosen = self
            .trust
            .truststores
            .names_for(use_case, None)
            .map_err(|fault| unusable(&fault.why))?;
        if chosen.assigned {
            return match self.trust.outbound.policy().anchors(use_case, &[]) {
                Ok(_) => Ok(Held::Assigned),
                Err(refused) => Err(unusable(&refused.why)),
            };
        }
        let setting = "authzen.externalPdpCaFile";
        if self.text(setting).is_empty() {
            return Ok(Held::Usual);
        }
        let held = certificates_in(&self.pem(setting, "CERTIFICATE")?);
        if held.is_empty() {
            return Err(unusable(&format!(
                "{setting} does not hold a PEM certificate."
            )));
        }
        Ok(Held::File(held))
    }

    async fn asked(&self, question: &Question) -> Result<Narrowed, Stopped> {
        let url = self.text("authzen.externalPdpUrl");
        if let Some(problem) = external::url_problem(&url) {
            return Err(stopped(
                codes::STS_AUTHZEN_0123,
                &format!(
                    "authzen.externalPdpUrl cannot be dialled ({problem})."
                ),
            ));
        }
        let certificate_pem =
            self.pem("authzen.externalPdpClientCertFile", "CERTIFICATE")?;
        let key_pem =
            self.pem("authzen.externalPdpClientKeyFile", "PRIVATE KEY")?;
        let held = self.held_to()?;
        let (body, items) = batch_of(question);
        let wait = self.settings.value_of("authzen.externalPdpTimeoutMs");
        let wait = Some(wait.as_int()).filter(|ms| *ms > 0);
        let cap = self.settings.value_of("federation.maxResponseBytes");
        let ask = Ask {
            family: match held {
                Held::Assigned => &AUTHZEN_PDP,
                _ => &FEDERATION,
            },
            url: &url,
            method: hyper::Method::POST,
            headers: vec![
                ("accept", "application/json".to_string()),
                ("content-type", "application/json".to_string()),
            ],
            body: body.to_string().into_bytes(),
            agent: "an authorization decision asked for",
            timeout: Duration::from_millis(
                wait.unwrap_or(WAIT_MS).unsigned_abs(),
            ),
            cap: usize::try_from(cap.as_int()).unwrap_or(0),
            ca: Vec::new(),
            identity: Some(Identity {
                certificate_pem,
                key_pem,
            }),
            exemption: Default::default(),
            signed_artifact: false,
            effect: Effect::Asks,
        };
        let door = &self.trust.outbound;
        let sent = unit::outside(async {
            match held {
                Held::File(pems) => door.send_trusting_only(ask, pems).await,
                _ => door.send(ask).await,
            }
        })
        .await;
        let answer = match sent {
            Ok(Ok(answer)) => answer,
            Ok(Err(none)) if none.how == How::Url => {
                let why = "the external AuthZEN PDP was not dialled (url).";
                return Err(stopped(codes::STS_AUTHZEN_0123, why));
            }
            Ok(Err(none)) => {
                return Err(stopped(
                    codes::STS_AUTHZEN_0124,
                    &format!(
                        "the external AuthZEN PDP did not answer ({:?}).",
                        none.how
                    ),
                ));
            }
            Err(refused) => {
                return Err(stopped(
                    codes::STS_AUTHZEN_0124,
                    &format!(
                        "the external AuthZEN PDP was not asked: {}",
                        refused.why
                    ),
                ));
            }
        };
        if !(200..300).contains(&answer.status) {
            return Err(stopped(
                codes::STS_AUTHZEN_0124,
                &format!(
                    "the external AuthZEN PDP did not answer ({}).",
                    answer.status
                ),
            ));
        }
        outcome_of(&answer.body, &items)
    }
}

impl OutsideOpinion for ExternalPdp {
    #[tracing::instrument(level = "debug", skip_all)]
    fn consult<'a>(
        &'a self,
        question: &'a Question,
    ) -> BoxFuture<'a, Result<Narrowed, Stopped>> {
        Box::pin(self.asked(question))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use std::sync::Mutex;

    use serde_json::{json, Value as Json};

    use super::*;
    use crate::outbound::tests::{certificate, door, serving};

    /// What the PDP was sent, and what it answers.
    type Heard = Arc<Mutex<Vec<Json>>>;

    fn pdp(answer: Json) -> (axum::Router, Heard) {
        let heard = Heard::default();
        let kept = heard.clone();
        let decide = move |body: axum::Json<Json>| {
            kept.lock().unwrap().push(body.0);
            std::future::ready(axum::Json(answer))
        };
        let routes = axum::Router::new()
            .route("/evaluations", axum::routing::post(decide));
        (routes, heard)
    }

    fn question() -> Question {
        Question {
            audiences: vec!["api".into()],
            scopes: vec!["read".into(), "write".into()],
            client_id: "a-client".into(),
            ..Question::default()
        }
    }

    /// The setting's own refusals, then a PDP over TLS whose CA is a file:
    /// it narrows, and one that refuses or says nothing usable stops the
    /// exchange.
    #[tokio::test]
    async fn an_exchange_is_narrowed_or_stopped_by_the_answer() {
        let own = certificate("localhost", &["127.0.0.1"]);
        let home = std::env::temp_dir()
            .join(format!("sts-external-pdp-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let file = |name: &str, text: &str| {
            let path = home.join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let certificate_file = file("c.pem", &own.cert_pem);
        let key_file = file("k.pem", &own.private_key_pem);
        let evaluations = |gate: bool, write: bool| {
            json!({ "evaluations": [
                { "decision": gate, "context": {
                    "issuance": { "token_lifetime": 60 } } },
                { "decision": true }, { "decision": write },
            ] })
        };
        let refused = Err(codes::STS_AUTHZEN_0125);
        let unread = Err(codes::STS_AUTHZEN_0126);
        for (answer, expected) in [
            (evaluations(true, false), Ok(("read", 60))),
            (evaluations(false, true), refused),
            (json!({ "evaluations": [{ "decision": true }] }), unread),
        ] {
            let (routes, heard) = pdp(answer);
            let (port, _tasks) = serving(&own, routes).await;
            let url = format!("https://127.0.0.1:{port}/evaluations");
            let (stack, _) = door(&[
                ("authzen.externalPdp", "true"),
                ("authzen.externalPdpUrl", &url),
                ("authzen.externalPdpClientCertFile", &certificate_file),
                ("authzen.externalPdpClientKeyFile", &key_file),
                ("authzen.externalPdpCaFile", &certificate_file),
            ]);
            let asking = ExternalPdp {
                settings: stack.settings.clone(),
                trust: stack.trust.clone(),
            };
            let got = asking.consult(&question()).await;
            let got = got.map_err(|stopped| stopped.code);
            let got = got.map(|left| (left.scope, left.lifetime_cap_s));
            let expected =
                expected.map(|(s, life)| (Some(s.to_string()), Some(life)));
            assert_eq!(got, expected);
            assert_eq!(heard.lock().unwrap().len(), 1);
        }
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[tokio::test]
    async fn a_pdp_that_cannot_be_asked_stops_the_exchange() {
        for (settings, code) in [
            (vec![], codes::STS_AUTHZEN_0123),
            (
                vec![("authzen.externalPdpUrl", "http://127.0.0.1/")],
                codes::STS_AUTHZEN_0123,
            ),
            (
                vec![("authzen.externalPdpUrl", "https://127.0.0.1/")],
                codes::STS_AUTHZEN_0127,
            ),
        ] {
            let (stack, _) = door(&settings);
            let asking = ExternalPdp {
                settings: stack.settings.clone(),
                trust: stack.trust.clone(),
            };
            let stopped = asking.consult(&question()).await.unwrap_err();
            assert_eq!((stopped.code, stopped.status), (code, 503));
        }
    }
}
