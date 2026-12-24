// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN AUTHZEN QUESTION ABOUT A REGISTERED RESOURCE (`decideUma()` of
//! `authzen/authzen.ts`). A resource server that needs the current answer,
//! and not the one a token was issued with, asks its authorization server:
//! the same layers decide it as at the token endpoint. Nobody asks for a
//! token, so no client is named and its grant is taken as declared, and
//! nothing is recorded as a decision about one.

use sts_authn::ports::People as _;
use sts_authzen::map::{Evaluation, Outcome};
use sts_core::errors::codes;
use sts_uma::claims::Claims;
use sts_uma::js;

use super::pep::{Pep, Question};
use super::Uma;

fn refused(decision: &str, why: &str) -> Outcome {
    Outcome {
        xacml_decision: decision.to_string(),
        why: why.to_string(),
        ..Outcome::default()
    }
}

impl Uma {
    /// The answer, and the code of a question that could not be decided.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn evaluate(
        &self,
        asked: &Evaluation,
        application: &str,
    ) -> (Outcome, Option<&'static str>) {
        let resource = match self.enabled() {
            true => self.stores.resource(&asked.resource_id),
            false => None,
        };
        let theirs = resource
            .filter(|row| js::member(row, "resourceServer") == application);
        let Some(resource) = theirs else {
            let why = "no such UMA resource of this resource server";
            return (refused("NotApplicable", why), None);
        };
        if !js::list(resource.get("resource_scopes"))
            .contains(&asked.action_name)
        {
            let why = "not a scope the resource was registered with";
            return (refused("NotApplicable", why), None);
        }
        let id = &asked.subject_id;
        let is_subject = id
            .get(..9)
            .is_some_and(|head| head.eq_ignore_ascii_case("urn:uuid:"));
        let subject = match is_subject {
            true => id.clone(),
            false => self.shared.deps.people.subject_for_name(id),
        };
        let party = self.party_of(&subject, "authzen", "", "");
        let owner = js::member(&resource, "owner");
        let verdict = Pep::of(self, &owner)
            .decide(&Question {
                resource: &resource,
                scope: &asked.action_name,
                party: party.as_ref(),
                client: "",
                is_client_declared: true,
                claims: &Claims::default(),
                ticket_age_s: 0,
                has_rpt: false,
                stage: "assess",
                is_dry: true,
            })
            .verdict;
        match verdict.outcome.name() {
            "fault" => {
                let code = verdict.code.unwrap_or(codes::STS_AUTHZEN_0028);
                let mut outcome = refused("Indeterminate", &verdict.why);
                outcome.fault = true;
                (outcome, Some(code.as_str()))
            }
            "permit" => {
                let mut outcome = refused("Permit", &verdict.why);
                outcome.decision = true;
                (outcome, None)
            }
            _ => (refused("Deny", &verdict.why), None),
        }
    }
}
