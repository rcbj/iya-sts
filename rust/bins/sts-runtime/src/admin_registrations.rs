// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an administrator does about RFC 7591 registration on
//! `/admin-api/applications`: `issue-software-statement`, as the publisher
//! of a piece of software, and `revoke-registration`, which is RFC 7592's
//! delete by somebody who does not hold the registration access token.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oauth::software_statement::{Asked as Wanted, SoftwareStatements};
use sts_registers::applications::ApplicationRegistry;

use super::{finish, ok, refused, text};

pub(super) struct Registrations<'a> {
    pub apps: &'a ApplicationRegistry,
    pub statements: &'a SoftwareStatements,
}

impl Registrations<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act(&self, asked: &Asked<'_>) -> Answered {
        let named = text(asked.body, "application");
        if named.is_empty() {
            return refused(
                codes::STS_ADMIN_0529,
                vec!["Which application? Send `application` with the \
                      identifier exactly as this registry holds it — the \
                      client_id, wtrealm, AppliesTo, entityID or service \
                      principal name."
                    .to_string()],
            );
        }
        if asked.action == "revoke-registration" {
            self.revoke(&named)
        } else {
            self.issue(&named, asked)
        }
    }

    fn revoke(&self, named: &str) -> Answered {
        let Some(held) = self.apps.get(named) else {
            return refused(
                codes::STS_ADMIN_0533,
                vec![format!(
                    "There is no application called \"{named}\" here."
                )],
            );
        };
        if held["registered"] != json!(true) {
            return refused(
                codes::STS_ADMIN_0534,
                vec![format!(
                    "\"{named}\" has no registration to revoke. It is a \
                     client_id this service has seen rather than one that \
                     went through POST /oauth2/register, which RFC 9700 mode \
                     already treats as public."
                )],
            );
        }
        if !self.apps.forget_registration(named) {
            return refused(
                codes::STS_ADMIN_0534,
                vec![format!(
                    "The registration of \"{named}\" could not be withdrawn: \
                     nothing was written."
                )],
            );
        }
        ok(json!({
            "ok": true,
            "application": self.apps.get(named),
            "message": format!(
                "The RFC 7591 registration for \"{named}\" is gone, along \
                 with its client_secret and its registration access token. \
                 The ENTRY stays, with everything it had recorded — losing \
                 that this application was ever here because its \
                 registration was withdrawn would be losing the fact rather \
                 than the configuration. The redirect URIs it registered stay \
                 on the entry and are still what a redirect_uri is matched \
                 against; with its secret gone, a confidential method on the \
                 entry has nothing to check."
            ),
        }))
    }

    fn issue(&self, named: &str, asked: &Asked<'_>) -> Answered {
        let nothing = Json::Null;
        let sent = |name: &str| asked.body.get(name).unwrap_or(&nothing);
        // The issuer is the address the request arrived on and never one
        // the body names: a registration has to match it.
        let wanted = Wanted {
            identifier: named,
            metadata: sent("metadata"),
            lifetime: sent("lifetimeSeconds"),
            base: asked.base,
        };
        let jti = sts_crypto::b64::encode(&sts_crypto::random::or_stop(
            sts_crypto::random::random_bytes(16),
        ));
        let made = self.statements.draft(&wanted, jti).and_then(|claims| {
            let signed = finish(self.statements.sign(&claims))?;
            Ok((claims, signed))
        });
        let (claims, statement) = match made {
            Ok(made) => made,
            Err((code, why)) => return refused(code, vec![why]),
        };
        let written = self.apps.update_application(
            named,
            &json!({
                "mode": "set", "attribute": "oauthIssuedSoftwareStatement",
                "value": statement, "actor": "",
            }),
        );
        if written.answer["ok"] == json!(false) {
            return Answered {
                status: 400,
                body: written.answer,
                code: Some(written.code.unwrap_or(codes::STS_ADMIN_0649)),
            };
        }
        let until = claims
            .get("exp")
            .and_then(Json::as_i64)
            .map(|at| sts_oauth::js::iso_instant(at.saturating_mul(1000)));
        let until = until.map_or(String::new(), |at| format!(", until {at}"));
        ok(json!({
            "ok": true,
            "softwareStatement": statement,
            "claims": claims,
            "application": self.apps.get(named),
            "message": format!(
                "A software statement for \"{named}\" is issued and on the \
                 entry as `oauthIssuedSoftwareStatement`. A client presenting \
                 it at POST /oauth2/register is registered with these members \
                 fixed{until}; whatever the statement does not fix, the \
                 client chooses."
            ),
        }))
    }
}
