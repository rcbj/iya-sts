// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A NEWCOMER IS ASKED FOR (`beginProfile()` to `profileSubmit()` of
//! `federation_sp.ts`, #729): the realm's attribute policy requires what
//! the partner did not send, so the person is asked before anything is
//! created.
//!
//! The partner's verified answer is held under a handle that is used once,
//! the browser bound to it by a cookie, and the form carries a token held
//! with it. A wrong value draws the form again under a new handle, five
//! times at most. What was typed goes beside what the partner sent and
//! never over it, and the whole sign-in is decided again: who it is, whether
//! they may be created, and what their entry would still lack.

use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::time::now_ms_f64;
use sts_crypto::{b64, random, secrets};
use sts_directory::funnel;
use sts_federation::map::Incoming;
use sts_federation::providers;
use sts_federation::record::Record;
use sts_federation::relying::flow::{self, Flow};
use sts_federation::relying::sign_in::SignIn;
use sts_federation::relying::{Refused, Said};
use sts_federation::subject::Decision;
use sts_federation::surface;
use sts_policy::kinds::attributes::AttributePolicy;
use sts_registers::js;

use super::finish::{said, told, LINK_COOKIE};
use super::stores::NotTaken;
use super::{answer, failed, Step, Turn};
use crate::family_policy::PersonAttributes;

/// What a flow of this step calls itself.
const KIND: &str = "profile";
const FAILED: &str = "refusals.federation.what.authenticationFailed";

/// `/^[^\s@]+@[^\s@]+\.[^\s@]+$/`, with JavaScript's white space.
// Hot path (one value of a form): no span.
fn is_mail(text: &str) -> bool {
    let Some((name, host)) = text.split_once('@') else {
        return false;
    };
    let dotted = host
        .char_indices()
        .any(|(at, c)| c == '.' && at > 0 && at + 1 < host.len());
    !name.is_empty()
        && dotted
        && !host.contains('@')
        && !text.contains(js::is_space)
}

/// How long one value may be, in UTF-16 units.
fn longest() -> usize {
    surface::number("PROFILE_VALUE_MAX") as usize
}

// Whether an entry with these holds a value of a name (`holds()`).
fn holds(have: &Map<String, Json>, name: &str) -> bool {
    let is_value =
        |v: &Json| !v.is_null() && !js::trim(&js::string(v)).is_empty();
    have.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case(name)
            && match value {
                Json::Array(all) => all.iter().any(is_value),
                one => is_value(one),
            }
    })
}

/// `withProfileValues()`: what the person gave, where the partner sent no
/// value of it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn with_supplied(mapped: &mut Incoming, given: &Map<String, Json>) {
    for (name, value) in given {
        let sent = mapped.attributes.iter().any(|(one, values)| {
            one.eq_ignore_ascii_case(name)
                && values.iter().any(|v| !js::trim(v).is_empty())
        });
        if !sent {
            mapped
                .attributes
                .retain(|(one, _)| !one.eq_ignore_ascii_case(name));
            let value = js::string(value);
            mapped.attributes.push((name.clone(), vec![value]));
        }
    }
}

impl Turn<'_> {
    fn person_policy(&self) -> PersonAttributes {
        let deps = self.deps();
        PersonAttributes::new(
            self.fed.shared.door.dir().clone(),
            deps.settings.clone(),
            deps.mode.clone(),
        )
    }

    // The entry as this sign-in would write it, and what the realm's policy
    // says every person has; `None` where it is not enforced.
    fn prospect(
        &self,
        username: &str,
        mapped: &Incoming,
    ) -> Option<(Map<String, Json>, Vec<String>)> {
        let required = self.person_policy().required()?;
        let invents = self.deps().mode.predicate("inventsClaimValues");
        let plan = funnel::name_plan(
            username,
            None,
            "",
            invents.unwrap_or(false),
            &|_| None,
        );
        let mut have: Map<String, Json> = Map::new();
        for (name, values) in plan.attributes {
            have.insert(name.to_lowercase(), json!(values));
        }
        for (name, value) in &mapped.attributes {
            have.insert(name.to_lowercase(), json!(value));
        }
        AttributePolicy::derive_common_name(&mut have);
        Some((have, required))
    }

    /// The realm's attribute policy, asked before somebody is made: what
    /// they would lack.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn lacking(
        &self,
        username: &str,
        mapped: &Incoming,
    ) -> Vec<String> {
        let Some((have, required)) = self.prospect(username, mapped) else {
            return Vec::new();
        };
        required.into_iter().filter(|n| !holds(&have, n)).collect()
    }

    /// `profileMissing()`: what a newcomer is to be asked for, or nothing
    /// where one of the names is not a person's to give. A common name is
    /// made of the names asked for, and is asked for only where it is not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn to_ask(
        &self,
        username: &str,
        mapped: &Incoming,
    ) -> Vec<String> {
        let Some((mut have, required)) = self.prospect(username, mapped) else {
            return Vec::new();
        };
        let is = |name: &str, one: &str| name.eq_ignore_ascii_case(one);
        let missing: Vec<String> =
            required.into_iter().filter(|n| !holds(&have, n)).collect();
        for name in missing.iter().filter(|n| !is(n, "cn")) {
            have.insert(name.to_lowercase(), json!(["x"]));
        }
        AttributePolicy::derive_common_name(&mut have);
        let common = holds(&have, "cn");
        let asked: Vec<String> = missing
            .into_iter()
            .filter(|n| !is(n, "uid") && !(common && is(n, "cn")))
            .collect();
        let policy = self.person_policy();
        let askable = asked
            .iter()
            .all(|name| is(name, "mail") || policy.is_askable(name));
        if askable {
            asked
        } else {
            Vec::new()
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn step_cookie(&self, binding: &str) -> String {
        let https = self.deps().settings.value_of("global.https").as_bool();
        format!(
            "{LINK_COOKIE}={binding}; Path=/; HttpOnly; SameSite=Lax; \
             Max-Age={}{}",
            self.cookie_age(),
            if https { "; Secure" } else { "" }
        )
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn drop_step_cookie(&mut self) {
        self.out.append_cookie(format!(
            "{LINK_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
        ));
    }

    /// `beginProfile()`: the partner's answer waits for the form.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn begin_profile(
        &mut self,
        record: &Record,
        result: SignIn,
        decision: &Decision,
        asked: Vec<String>,
    ) -> Step<Response> {
        let secret = || -> Step<String> {
            Ok(b64::encode(&random::random_bytes(24).map_err(failed)?))
        };
        let binding = secret()?;
        let names = asked.join(", ");
        let held = Flow {
            kind: KIND.to_string(),
            id: record.id().to_string(),
            protocol: record.protocol().to_string(),
            username: decision.username.clone(),
            asked,
            csrf: secret()?,
            binding_hash: secrets::credential_digest(&binding)
                .map_err(failed)?,
            result: Some(result),
            ..Flow::default()
        };
        let started = held.start(false).map_err(failed)?;
        self.fed.stores.put(&started).map_err(failed)?;
        let cookie = self.step_cookie(&binding);
        self.out.append_cookie(cookie);
        tracing::info!(
            "federation: {} signed in a newcomer, {}, without {names}, which \
             this realm's attribute policy requires; asking them.",
            record.id(),
            decision.username
        );
        let to = format!("{}/{}", surface::path(KIND), started.handle);
        Ok(sts_http::mark(self.sent_to(&to), codes::STS_FED_0188))
    }

    // `profileView()`.
    fn profile_view(
        &self,
        status: u16,
        record: &Record,
        held: &Flow,
        handle: &str,
    ) -> Response {
        let policy = self.person_policy();
        let provider = providers::profile(record.text("fedProvider"));
        let fields: Vec<Json> = held
            .asked
            .iter()
            .map(|name| {
                let mail = name.eq_ignore_ascii_case("mail");
                json!({ "name": name, "label": policy.label_of(name),
                        "type": if mail { "email" } else { "text" },
                        "max": longest() })
            })
            .collect();
        let view = json!({
            "kind": KIND,
            "relationship": record.id(),
            "partner": record.label(),
            "provider": provider.map_or("", |p| p.label.as_str()),
            "action": format!("{}/{handle}", surface::path(KIND)),
            "csrf": held.csrf,
            "problem": held.problem,
            "fields": fields,
        });
        let application =
            held.result.as_ref().map_or("", |r| r.application.as_str());
        self.pages().view(status, view, application, "")
    }

    // `profileContext()`: the held answer, its relationship and handle, the
    // browser checked. `spend` is the form's arrival.
    fn asked_of(&mut self, spend: bool) -> Step<(Flow, Record, String)> {
        let handle = self.arrived.last_segment();
        let none = || {
            Refused::new(
                400,
                codes::STS_FED_0100,
                said("refusals.federation.what.noSignInWaiting"),
                told("refusals.federation.noStep", &[("handle", &handle)]),
            )
        };
        let stores = &self.fed.stores;
        // One of another kind is not taken up here, and stays.
        let waiting = Some(handle.as_str())
            .filter(|one| flow::is_handle(one))
            .and_then(|one| stores.held(one))
            .filter(|one| one.kind == KIND && one.expires >= now_ms_f64());
        let mut held = waiting.ok_or_else(none)?;
        if spend {
            held = match stores.take(self.rt, &handle) {
                Ok(held) => held,
                Err(NotTaken::Unknown) => return Err(none()),
                Err(NotTaken::Unasked) => return Err(answer::not_now()),
            };
        }
        let presented = self.arrived.cookie(LINK_COOKIE);
        if !flow::same_browser(&presented, &held.binding_hash) {
            if spend {
                self.drop_step_cookie();
            }
            return Err(Refused::new(
                403,
                codes::STS_FED_0111,
                said(FAILED),
                said("refusals.federation.stepOtherBrowser"),
            ));
        }
        let gone = "refusals.federation.relationshipGoneProvider";
        let record = self.still_usable(&held.id, gone)?;
        Ok((held, record, handle))
    }

    /// `GET /federation/profile/{handle}` (`profileEndpoint()`): the form.
    /// Nothing is used up.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn profile(&mut self) -> Step<Response> {
        self.surface = true;
        if !self.fed.enabled() {
            return Ok(self.not_here(json!({ "kind": "off" })));
        }
        let (held, record, handle) = self.asked_of(false)?;
        Ok(self.profile_view(200, &record, &held, &handle))
    }

    /// `POST /federation/profile/{handle}` (`profileSubmit()`): the values,
    /// and the sign-in they were asked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn profile_given(&mut self) -> Step<Response> {
        self.surface = true;
        if !self.fed.enabled() {
            return Ok(self.not_here(json!({ "kind": "off" })));
        }
        let (mut held, record, _) = self.asked_of(true)?;
        // The form's own fields, and never the address's.
        let sent = |name: &str| {
            let one = self.arrived.form.iter().find(|(n, _)| n == name);
            one.map_or("", |(_, value)| value.as_str())
        };
        let token = sent("csrf");
        let known = !token.is_empty()
            && !held.csrf.is_empty()
            && secrets::constant_time_equals(
                token.as_bytes(),
                held.csrf.as_bytes(),
            );
        if !known {
            self.drop_step_cookie();
            return Err(Refused::new(
                403,
                codes::STS_FED_0189,
                said(FAILED),
                said("refusals.federation.formNoToken"),
            ));
        }
        let policy = self.person_policy();
        let mut given = Map::new();
        let mut problems = Vec::new();
        for name in &held.asked {
            match checked(&policy, name, js::trim(sent(name))) {
                Ok(value) => {
                    given.insert(name.clone(), json!(value));
                }
                Err(why) => problems.push(why),
            }
        }
        if !problems.is_empty() {
            return self.asked_again(&record, held, &problems.join(" "));
        }
        self.drop_step_cookie();
        tracing::info!(
            "federation: the newcomer {} through {} gave {}; finishing the \
             sign-in.",
            held.username,
            record.id(),
            held.asked.join(", ")
        );
        // What verified the answer is asked for again: it was held for as
        // long as the person took.
        let mut result = held.result.take().unwrap_or_default();
        let signer = self.held_signer(&result)?;
        self.still_accepted(&record, &signer)?;
        result.profile_supplied = Some(given);
        self.complete(&record, &Flow::default(), result)
    }

    // The form once more, under a handle of its own, or the end of it.
    fn asked_again(
        &mut self,
        record: &Record,
        mut held: Flow,
        problem: &str,
    ) -> Step<Response> {
        held.attempts += 1.0;
        if held.attempts >= surface::number("PROFILE_MAX_ATTEMPTS") {
            self.drop_step_cookie();
            let attempts = json!(held.attempts as u64);
            return Err(Refused::new(
                400,
                codes::STS_FED_0191,
                said(FAILED),
                Said::Message(
                    "refusals.federation.formIncomplete",
                    vec![("attempts", attempts)],
                ),
            ));
        }
        held.problem = problem.to_string();
        let started = held.start(false).map_err(failed)?;
        self.fed.stores.put(&started).map_err(failed)?;
        let page =
            self.profile_view(400, record, &started.flow, &started.handle);
        Ok(sts_http::mark(page, codes::STS_FED_0190))
    }
}

// One value as it is stored, or what the form says is wrong with it.
fn checked(
    policy: &PersonAttributes,
    name: &str,
    value: &str,
) -> Result<String, String> {
    let label = policy.label_of(name);
    if value.is_empty() {
        return Err(format!("{label} is required."));
    }
    let long = value.encode_utf16().count() > longest();
    if long || value.chars().any(char::is_control) {
        return Err(format!(
            "{label} is at most {} characters, with no control characters.",
            longest()
        ));
    }
    if name.eq_ignore_ascii_case("mail") {
        let shaped = is_mail(value);
        return match shaped {
            true => Ok(value.to_string()),
            false => Err(format!("{label} is not an email address.")),
        };
    }
    if !policy.is_askable(name) {
        return Err(format!("{label} cannot be given here."));
    }
    let all = policy.check_values(name, &[value.to_string()])?;
    Ok(all.into_iter().next().unwrap_or_else(|| value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_typed_never_replaces_what_the_partner_sent() {
        let mut mapped = Incoming {
            attributes: vec![
                ("mail".into(), vec!["sent@example.com".into()]),
                ("sn".into(), vec![" ".into()]),
            ],
            ..Incoming::default()
        };
        let given = json!({ "Mail": "typed@example.com", "sn": "Typed",
                            "givenName": "Ann" });
        with_supplied(&mut mapped, given.as_object().unwrap());
        let of = |name: &str| {
            let all = mapped.attributes.iter().filter(|(n, _)| n == name);
            all.flat_map(|(_, v)| v.clone()).collect::<Vec<_>>()
        };
        assert_eq!(of("mail"), ["sent@example.com"]);
        assert!(of("Mail").is_empty());
        assert_eq!(of("sn"), ["Typed"]);
        assert_eq!(of("givenName"), ["Ann"]);
    }
}
