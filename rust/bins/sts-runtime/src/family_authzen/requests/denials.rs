// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A DENIAL THAT MAY BE REQUESTED, and the approval that comes back.
//!
//! What is denied is bound to its answer by a token this realm signs over
//! the question, its asker and the terms the policy named: a submission says
//! nothing the token does not. A denial whose token cannot be made is an
//! ordinary one. The denial is recorded too, by its evaluation, for a caller
//! that names only that; one there is no room for is requestable by its
//! token.

use std::sync::PoisonError;

use serde_json::{json, Map, Value as Json};
use sts_authzen::access_request::shown::{self, Denied, Unused, Verified};
use sts_authzen::access_request::{
    binding_input, bound, relevant, same_tuple, text, texts, whole,
    APPROVAL_TYPE, APPROVED, DENIAL_TYPE, FORM_PATH, MAX_ID, REQUESTS_PATH,
};
use sts_authzen::service::Requestable;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_xacml::js::js_slice;

use super::stores::By;
use super::{wait, warn, Requests, SERVICE};

/// `bindingHash()`: base64url SHA-256 of the JCS of the bound question.
#[tracing::instrument(level = "debug", skip_all)]
fn binding_hash(input: &Json) -> String {
    sts_gnap::store::digest(&sts_oid4vc::js::jcs(input))
}

fn is_for(claims: &Json, audience: &str) -> bool {
    match &claims["aud"] {
        Json::Array(all) => all.iter().any(|one| one == audience),
        one => one == audience,
    }
}

fn ordinary(why: &str) {
    tracing::error!(
        "{}authzen: a requestable denial could not be bound, so it is \
         answered as an ordinary false: {why}",
        tag(codes::STS_AUTHZEN_0087)
    );
}

impl Requests {
    /// `requestableDenial()`: what the answer's context says of how to
    /// request it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn requestable(
        &self,
        asked: &Requestable<'_>,
    ) -> Option<Map<String, Json>> {
        let on = self.on();
        if !on.enabled {
            return None;
        }
        let now = self.now();
        let part = |name: &str| bound(name, &asked.body[name]);
        let members = texts(&asked.terms["contextMembers"]);
        let mut denied = Denied {
            evaluation_id: format!("eval_{}", crate::oauth::random_id(18)),
            jti: crate::oauth::random_id(18),
            base: asked.base.to_string(),
            caller: asked.caller.to_string(),
            application: asked.application.to_string(),
            subject: part("subject"),
            resource: part("resource"),
            action: part("action"),
            context: relevant(&asked.body["context"], &members),
            hash: String::new(),
            terms: asked.terms.clone(),
            at: now,
            until: now + self.number("authzen.accessRequestDenialLifetimeS"),
        };
        denied.hash = binding_hash(&binding_input(
            &denied.subject,
            &denied.resource,
            &denied.action,
            &denied.context,
        ));
        let lifetime = denied.until - denied.at;
        let signed = wait(self.sign(denied.claims(), asked.base, lifetime));
        let token = signed.inspect_err(|why| ordinary(why)).ok()?;
        let is_recorded = self.record(&denied);
        let names_one = denied.terms["entitlements"]
            .as_array()
            .is_some_and(|all| !all.is_empty());
        let display = self.denial_display(&denied.terms, asked.languages);
        let has_catalog = is_recorded && on.catalogs && names_one;
        // The form reads the record.
        let form = (is_recorded && on.form).then(|| {
            let id = &denied.evaluation_id;
            format!("{}{FORM_PATH}?evaluation_id={id}", asked.base)
        });
        Some(denied.context(&token, display, form, has_catalog))
    }

    // `denialDisplay()`: the policy's own words before this service's.
    fn denial_display(&self, terms: &Json, languages: &str) -> Option<Json> {
        if !self.on().display {
            return None;
        }
        let words = &self.shared.deps.oauth.catalogs;
        let preferred = sts_http::i18n::accept_language(languages);
        let words = words.translator(&preferred, "");
        let said = |own: &str, key: &str| match text(&terms[own]) {
            none if none.is_empty() => words.text(key, &[]),
            own => own,
        };
        Some(json!({
            "title": said("displayTitle", "authzenDisplay.denialTitle"),
            "description":
                said("displayDescription", "authzenDisplay.denialDescription")
        }))
    }

    // `recordDenial()`: whether there was room. The bound is on what a realm
    // holds and not on one more: a few at once may pass it together.
    fn record(&self, denied: &Denied) -> bool {
        let stores = self.stores();
        let most = self.number("authzen.accessRequestMaxDenials");
        let held = stores.denials.len();
        let is_full =
            most > 0 && i64::try_from(held).unwrap_or(i64::MAX) >= most;
        let was_full = {
            let mut full =
                stores.full.lock().unwrap_or_else(PoisonError::into_inner);
            let id = realm::current_id();
            if is_full {
                !full.insert(id)
            } else {
                full.remove(&id)
            }
        };
        if !is_full {
            if was_full {
                tracing::info!(
                    "authzen: the requestable denial store has room again; \
                     denials are recorded by evaluation_id once more."
                );
            }
            stores.denials.set(&denied.evaluation_id, denied.row());
            return true;
        }
        if !was_full {
            let code = codes::STS_AUTHZEN_0144;
            warn(
                code,
                format_args!(
                    "this realm holds {held} requestable denials \
                     (authzen.accessRequestMaxDenials), so new ones are not \
                     recorded; each is still requestable by its \
                     binding_token."
                ),
            );
            let detail = format!(
                "The requestable denial store is full ({held} of {most}). A \
                 new denial is requestable by its binding_token only until \
                 the job removes old ones."
            );
            self.audit("denials-full", SERVICE, detail, Some(code));
        }
        false
    }

    /// `verifyBinding()`: what a binding token says, whenever it was signed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn bound_by(&self, token: &str, base: &str) -> Option<Json> {
        self.signed_here(token, DENIAL_TYPE).filter(|claims| {
            claims["iss"] == base
                && is_for(claims, &format!("{base}{REQUESTS_PATH}"))
        })
    }

    /// `denialByEvaluation()`: what a recorded denial says, as its token
    /// would.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn bound_to(
        &self,
        evaluation: &str,
        base: &str,
    ) -> Option<Json> {
        let row = self.denial(evaluation)?;
        (row["base"] == base).then(|| shown::bound_of(&row))
    }

    /// A recorded denial that is still kept.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn denial(&self, evaluation: &str) -> Option<Json> {
        let row = self.stores().denials.get(&js_slice(evaluation, MAX_ID))?;
        (whole(&row["keepUntil"]) > self.now()).then_some(row)
    }

    /// `bindingMismatch()`: how a submission is not about what was denied.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn mismatch(
        &self,
        denial: &Json,
        given: &Json,
        caller: &str,
    ) -> Option<String> {
        if denial["caller"] != caller {
            return Some("the denial was answered to another caller".into());
        }
        let members = texts(&denial["binding_context_members"]);
        let hash = text(&denial["binding_hash"]);
        if !hash.is_empty() {
            let part = |name: &str| bound(name, &given[name]);
            let own = binding_hash(&binding_input(
                &part("subject"),
                &part("resource"),
                &part("action"),
                &relevant(&given["context"], &members),
            ));
            if own != hash {
                return Some(
                    "binding_hash does not match the denied tuple".into(),
                );
            }
        }
        if !denial["subject"].is_object() {
            let is_bare = hash.is_empty();
            return is_bare.then(|| {
                "the binding token carries no denied tuple".to_string()
            });
        }
        let named =
            sts_authzen::access_request::differs(denial, given, &members)?;
        Some(match named {
            "context" => format!(
                "an authorization-relevant context member ({}) differs from \
                 the denied evaluation's",
                members.join(", ")
            ),
            name => format!("{name} differs from the denied {name}"),
        })
    }

    /// `verify()`: the approval a question presents. It is its task's, this
    /// caller's, about this question, given and neither revoked nor over;
    /// whatever does not say so is no approval. It may be presented for as
    /// long as it holds, as in Node.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn approval(
        &self,
        presented: &Json,
        body: &Json,
        caller: &str,
        application: &str,
    ) -> Result<Verified, Unused> {
        const NO: Unused = Unused::Unverifiable;
        if !self.on().enabled {
            return Err(NO);
        }
        let id = js_slice(&text(&presented["id"]), MAX_ID);
        let state = text(&presented["state"]);
        let signed = match state.as_str() {
            "" => None,
            state => Some(self.signed_here(state, APPROVAL_TYPE).ok_or(NO)?),
        };
        if id.is_empty() || signed.as_ref().is_some_and(|c| c["id"] != *id) {
            return Err(NO);
        }
        let now = self.now();
        let filed = self.stores().filed(&By::Approval.key(&id), now);
        let task = filed.and_then(|row| self.task(&text(&row["task"])));
        let task = task.ok_or(NO)?;
        let approval = &task["approval"];
        let is_this = task["status"] == APPROVED
            && approval["id"] == *id
            && task["requester"] == caller;
        let base = text(&task["base"]);
        let is_ours =
            signed.is_none_or(|c| c["iss"] == *base && is_for(&c, &base));
        if !is_this || !is_ours {
            return Err(NO);
        }
        if whole(&approval["revokedAt"]) > 0
            || whole(&approval["approvedUntil"]) <= now
        {
            return Err(Unused::Expired);
        }
        let members = texts(&task["contextMembers"]);
        if task["application"] != application
            || !same_tuple(&task, body, &members)
        {
            return Err(Unused::OutOfScope);
        }
        Ok(Verified::of(&task))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hash Node's `bindingHash()` gives this question: the two
    /// services verify each other's denials by it.
    #[test]
    fn a_question_has_the_hash_node_gives_it() {
        let subject = json!({ "id": "a", "type": "user", "properties": {
            "b": 1, "a": [2, { "z": 1, "y": null }] } });
        let input = binding_input(
            &subject,
            &json!({ "type": "r", "id": "1" }),
            &Json::Null,
            &json!({ "ticket": "T-1" }),
        );
        assert_eq!(
            binding_hash(&input),
            "RbPFHp36FTxtFmdX7RZpOWXw5MBwM1fXaByru_d4ZpE"
        );
        let other = binding_input(&subject, &json!({}), &json!({}), &json!({}));
        assert_ne!(binding_hash(&other), binding_hash(&input));
    }
}
