// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CERTIFICATE ON THE CONNECTION AS THE SCREEN'S FIRST FACTOR (#1051),
//! from Node's `authn.ts`:
//!
//! | Here | Node |
//! |---|---|
//! | `SignIn::certificate_not_here` | `certificateNotHere()` |
//! | `SignIn::certificate_option` | `certificateOption()` |
//! | `SignIn::certificate_sign_in` | `certificateSignIn()` |
//!
//! Who the certificate is, and whether it is taken at all, is answered by
//! whoever has the connection ([`ConnectionCertificate`]). The certificate
//! handed over from another listener (`certSignIn.handoff`) is not in this
//! runtime, so the screen offers the one on its own connection only.

use serde_json::{json, Map, Value as Json};
use sts_authn::ports::Response;
use sts_core::errors::codes;
use sts_core::sentence::Sentence;
use sts_credentials::evidence::Evidence;

use crate::ports::CertificateHolder;

use super::after_first::FirstFactor;
use super::{text, truthy, Answer, Call, OnRisk, SignIn};

impl SignIn {
    /// Why this sign-in takes no certificate, where it takes none.
    fn certificate_not_here(&self, record: &Json) -> Option<&'static str> {
        let restricted: Vec<String> = record["allowedMechanisms"]
            .as_array()
            .map(|all| all.iter().map(|one| text(Some(one))).collect())
            .unwrap_or_default();
        let takes = |kind: &str| self.facts.authn_allows(kind, "primary");
        // Which of the two this one is, is known once it is read; the act
        // asks the policy about that one.
        if !takes("certificate") && !takes("smartCard") {
            Some(
                "the authentication policy does not take a certificate as a \
                 first factor",
            )
        } else if !text(record.get("lockedUsername")).is_empty() {
            Some("a linking sign-in rests on the password")
        } else if !restricted.is_empty()
            && !restricted.iter().any(|one| one == "attested-hardware")
        {
            Some("the application names the mechanisms it allows")
        } else if truthy(record.get("forceKey"))
            || truthy(record.get("forcePasswordless"))
        {
            Some("a security key or a passkey is demanded")
        } else if self.usernameless_required(record) {
            Some("the passkey policy requires a passkey with no username")
        } else {
            None
        }
    }

    /// The screen's offer, `{ name, mfaNote }`, or null.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn certificate_option(
        &self,
        call: &Call,
        record: &Json,
    ) -> Json {
        if self.certificate_not_here(record).is_some() {
            return Json::Null;
        }
        let name = call.certificate.as_ref().and_then(|one| one.offered());
        name.map_or(Json::Null, |name| {
            json!({ "name": name,
                    "mfaNote": truthy(record.get("forceMfa")) })
        })
    }

    /// The act. The view is not the enforcement: everything is asked again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn certificate_sign_in(
        &self,
        call: &Call,
        mut record: Json,
    ) -> Answer {
        if let Some(why) = self.certificate_not_here(&record) {
            tracing::info!(
                "authn: a certificate sign-in was refused at the screen: \
                 {why}."
            );
            return self.certificate_refused(
                call,
                &mut record,
                Sentence::say("refusals.authn.certificateNotOffered", &[]),
                codes::STS_AUTHN_0467,
            );
        }
        let held = match &call.certificate {
            Some(one) => one.holder().await,
            None => Err((
                codes::STS_AUTHN_0463,
                Sentence::say("refusals.authn.certificateNone", &[]),
            )),
        };
        let CertificateHolder {
            username,
            amr,
            smart_card,
            credential,
            keep,
        } = match held {
            Ok(holder) => holder,
            Err((code, why)) => {
                return self.certificate_refused(call, &mut record, why, code)
            }
        };
        let username = username.as_str();
        let kind = if smart_card {
            "smartCard"
        } else {
            "certificate"
        };
        if !self.facts.authn_allows(kind, "primary") {
            tracing::info!(
                "authn: a certificate sign-in was refused at the screen: the \
                 authentication policy does not take {} as a first factor.",
                if smart_card {
                    "a smart card"
                } else {
                    "a certificate that is not a smart card"
                }
            );
            return self.certificate_refused(
                call,
                &mut record,
                Sentence::say("refusals.authn.certificateNotOffered", &[]),
                codes::STS_AUTHN_0593,
            );
        }
        let application = text(record.get("application"));
        let protocol = text(record.get("protocol"));
        let mut about = Map::new();
        about.insert("application".into(), json!(application));
        about.insert("credential".into(), credential.clone());
        // A key may answer next, and prove the device.
        about.insert("deviceAwaited".into(), json!(true));
        let assessment = self.sessions.assess_sign_in(
            &call.request,
            username,
            &protocol,
            &about,
        );
        let mut on_risk = OnRisk::of(self, assessment, &amr, "1");
        let first = FirstFactor {
            username,
            amr: &amr,
            acr: "1",
            called: "a TLS client certificate",
        };
        match self.second_factor_after(call, &record, &first, &mut on_risk) {
            Ok(None) => {}
            Ok(Some(step)) => {
                keep.await;
                return step;
            }
            Err(refused) => {
                let why = if refused.on_risk {
                    Sentence::say("refusals.authn.failed", &[])
                } else {
                    refused.why
                };
                return self.certificate_refused(
                    call,
                    &mut record,
                    why,
                    refused.code,
                );
            }
        }
        self.stores.pending.delete(&text(record.get("id")));
        let mut said = Map::new();
        said.insert("postLoginHold".into(), json!(true));
        said.insert("application".into(), json!(application));
        said.insert(
            "method".into(),
            json!("a TLS client certificate on the connection"),
        );
        if !on_risk.assessment.is_null() {
            said.insert("risk".into(), on_risk.assessment);
        }
        let evidence = Evidence {
            amr,
            acr: "1".into(),
            credential,
        };
        let mut response = Response::default();
        let started = evidence.start_session(
            &self.sessions,
            &mut response,
            username,
            &protocol,
            &mut said,
            Some(&call.request),
        );
        let is_started = started.is_some();
        let answer = self.after_session(
            call,
            &mut record,
            username,
            started,
            &said,
            response,
            false,
        );
        if is_started {
            keep.await;
            tracing::info!("authn: {username} continued with a certificate.");
        }
        answer
    }

    fn certificate_refused(
        &self,
        call: &Call,
        record: &mut Json,
        why: Sentence,
        code: sts_core::errors::ErrorCode,
    ) -> Answer {
        self.screen_refused(call, record, why, 400, false, false)
            .marked(code)
    }
}
