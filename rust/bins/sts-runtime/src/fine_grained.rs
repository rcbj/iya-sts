// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The applications' own fine-grained policies, for the token endpoint, a
//! push and the authorization endpoint (`common/fga_gate.ts`, filled by the
//! XACML family).

use std::sync::Arc;

use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_oauth::fine_grained::{Asked, FineGrained, Verdict};
use sts_pdp::fga;

use crate::family_authzen::world::fga_state;
use crate::family_gate::Engines;

pub(crate) struct ApplicationPolicies {
    pub apps: Arc<sts_registers::applications::ApplicationRegistry>,
    pub engines: Arc<Engines>,
}

impl FineGrained for ApplicationPolicies {
    fn decide(
        &self,
        detail: &Json,
        definition: &Map<String, Json>,
        asked: &Asked<'_>,
    ) -> Verdict {
        let application = definition
            .get("identifier")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let answer = self.engines.fga().decide(&fga::Question {
            realm: &realm::current_id(),
            application,
            state: &fga_state(&self.apps, application),
            detail,
            definition,
            stage: asked.stage,
            client: asked.client,
            subject: fga::Who {
                id: asked.subject,
                kind: asked.subject_kind,
            },
            grant_type: asked.grant_type,
            is_dry_run: asked.is_dry_run,
        });
        match answer.outcome {
            fga::Outcome::Permit => Verdict::Permitted,
            fga::Outcome::Deny => {
                Verdict::Denied(answer.code.unwrap_or(codes::STS_FGA_0014))
            }
            fga::Outcome::Failure => {
                Verdict::Undecided(answer.code.unwrap_or(codes::STS_FGA_0015))
            }
        }
    }
}
