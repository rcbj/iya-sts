// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PERSON'S KERBEROS PRINCIPAL AND THEIR OWN KEYTAB
//! (`portal/portal_kerberos.ts`). A keytab is as good as the password it is
//! made from, so a session alone buys none: the password on the form is
//! checked first, against the budget of the password change.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::credentials::VerifyOptions;
use sts_mgmt_api::account::{refuse, Asked, Out};
use tokio::runtime::Handle;

use super::secrets::{detail, why};
use super::Account;
use crate::family_kerberos::KerberosFamily;

/// A refusal's row.
const REFUSED: &str = "portal.kerberos.refused";

impl Account {
    fn kdc(&self) -> Option<Arc<KerberosFamily>> {
        self.shared.kerberos.get()?.upgrade()
    }

    /// `GET /account-api/kerberos`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn kerberos(&self, asked: &Asked<'_>) -> Option<Out> {
        Some(Out::ok(self.kdc()?.own_state(asked.who())))
    }

    /// `POST /account-api/kerberos`: `PortalKerberos.keytab()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn make_keytab(&self, asked: &Asked<'_>) -> Option<Out> {
        const DOOR: &str = "password-change";
        let kdc = self.kdc()?;
        let who = asked.who();
        let refused = |status, code, why| {
            let view = kdc.own_state(who);
            Some(refuse(status, code, why, json!({ "view": view })))
        };
        if !matches!(asked.said("action").as_str(), "" | "keytab") {
            let why = "That is not something this page does.";
            return refused(400, codes::STS_PORTAL_0082, why.into());
        }
        let allowed = self.attempt(DOOR, asked);
        if !allowed.ok() {
            let code = allowed.code.unwrap_or(codes::STS_PORTAL_0019);
            return refused(429, code, detail(&allowed));
        }
        let password = asked.said("current");
        let options = VerifyOptions {
            via: Some("the portal keytab download".into()),
            second_factor: Some("session-held".into()),
            ..VerifyOptions::default()
        };
        let credentials = &self.shared.deps.credentials;
        let checked = credentials.verify(who, &password, &options);
        if !checked.ok() {
            let code = checked.code.unwrap_or(codes::STS_PORTAL_0080);
            let reason = checked.reason();
            self.record(
                asked,
                json!({
                    "action": REFUSED, "outcome": "failure",
                    "errorCode": code.as_str(),
                    "summary": "a keytab download was refused: the password \
                                was not right",
                    "detail": { "reason": reason },
                }),
            );
            tracing::info!(
                "portal: a keytab download for {who} was refused ({reason})."
            );
            let why = "Your password is not right.";
            return refused(400, codes::STS_PORTAL_0080, why.into());
        }
        let made = Handle::current().block_on(kdc.own_keytab(who, &password));
        let made = match made {
            Ok(Ok(made)) => made,
            Ok(Err(no)) => {
                let code = no.code.unwrap_or(codes::STS_PORTAL_0081);
                self.record(
                    asked,
                    json!({
                        "action": REFUSED, "outcome": "failure",
                        "errorCode": code.as_str(),
                        "summary": "a keytab could not be made",
                        "detail": { "errors": no.answer["errors"] },
                    }),
                );
                let why = why(&no.answer, "No keytab was made.");
                return refused(400, codes::STS_PORTAL_0081, why);
            }
            Err(e) => {
                let code = codes::STS_PORTAL_0081;
                tracing::error!("{code}: a keytab was not worked on: {e}");
                return refused(500, code, "No keytab was made.".into());
            }
        };
        self.succeeded(DOOR, asked);
        let kvno = &made["kvno"];
        self.record(
            asked,
            json!({
                "action": "portal.kerberos.keytab", "target": who,
                "summary": format!(
                    "{who} made a Kerberos keytab for themselves (kvno {kvno})"
                ),
                "detail": { "kvno": kvno, "etypes": made["etypes"],
                            "source": made["source"] },
            }),
        );
        tracing::info!(
            "portal: {who} made themselves a Kerberos keytab at kvno {kvno}. \
             It was shown once."
        );
        let etypes = made["etypes"].as_array().into_iter().flatten();
        let etypes: Vec<String> = etypes.map(Json::to_string).collect();
        let mut view = kdc.own_state(who);
        view["made"] = json!({
            "principal": made["principal"], "kvno": kvno, "etypes": etypes,
            "source": made["source"], "keytab": made["keytab"],
            "keytabFilename": made["keytabFilename"],
        });
        Some(Out::ok(json!({ "ok": true, "view": view })))
    }
}
