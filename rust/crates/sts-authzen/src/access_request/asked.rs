// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SUBMISSION ASKS FOR (`requestedAccess()`), WHO IT SAYS IS ACTING
//! (`actorOf()`), AND WHERE IT WANTS TO BE TOLD (`callbackOf()`). Each is
//! believed as far as something other than the submission says it: the terms
//! of the denial, the caller's own credential, and what an administrator
//! registered for the caller.

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_xacml::js::{js_length, js_slice, js_trim};

use super::{second_of, text, texts, whole, Switches};
use super::{MAX_ID, MAX_TEXT, MAX_URL};
use crate::model::{self, Refusal};

const MAX_ACT_DEPTH: usize = 8;

fn refused(code: ErrorCode, message: impl Into<String>) -> Refusal {
    Refusal {
        status: 400,
        code,
        message: message.into(),
    }
}

/// `requestedAccess()`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Asked {
    pub until: i64,
    pub emergency: bool,
    pub justification: String,
    pub entitlement: String,
    pub scope: String,
}

/// The items of the dependent catalog under one entitlement.
// Hot path: no span.
pub fn scopes_under<'a>(terms: &'a Value, entitlement: &str) -> Vec<&'a Value> {
    let all = terms["entitlementScopes"].as_array().into_iter().flatten();
    all.filter(|one| one["entitlement"] == entitlement)
        .collect()
}

fn justification_of(given: &Value) -> String {
    let said = given["context"]["business_justification"].as_str();
    js_slice(js_trim(said.unwrap_or("")), MAX_TEXT)
}

impl Asked {
    /// Reads `requested_access` against the terms of the denial. `by_form` is
    /// a person's own choice, which may leave the dependent catalog out.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(
        given: &Value,
        terms: &Value,
        on: &Switches,
        by_form: bool,
        now: i64,
    ) -> Result<Asked, Refusal> {
        let asked = given.get("requested_access");
        if let Some(refusal) =
            model::field("access-request", "requested_access", asked)
        {
            return Err(refusal);
        }
        let nothing = json!({});
        let asked = asked.unwrap_or(&nothing);
        let until = match asked.get("requested_until") {
            None => 0,
            Some(said) => said
                .as_str()
                .and_then(second_of)
                .filter(|at| *at > now)
                .ok_or_else(|| {
                    refused(
                        codes::STS_AUTHZEN_0096,
                        "requested_access.requested_until must be an RFC \
                         3339 instant in the future.",
                    )
                })?,
        };
        let emergency = asked["emergency"] == json!(true);
        let justification = justification_of(given);
        if emergency && terms["emergency"] != json!(true) {
            return Err(refused(
                codes::STS_AUTHZEN_0083,
                "requested_access.emergency was asked for, and the policy \
                 that denied this does not allow emergency access to it.",
            ));
        }
        if emergency && justification.is_empty() {
            return Err(refused(
                codes::STS_AUTHZEN_0083,
                "Emergency access needs a business justification, in \
                 context.business_justification.",
            ));
        }
        let entitlement = Asked::entitlement(asked, terms, on)?;
        let scope = if entitlement.is_empty() || !on.scopes {
            String::new()
        } else {
            Asked::scope(asked, terms, &entitlement, by_form)?
        };
        Ok(Asked {
            until,
            emergency,
            justification,
            entitlement,
            scope,
        })
    }

    fn entitlement(
        asked: &Value,
        terms: &Value,
        on: &Switches,
    ) -> Result<String, Refusal> {
        let listed = terms["entitlements"].as_array().filter(|_| on.catalogs);
        let Some(listed) = listed.filter(|all| !all.is_empty()) else {
            return Ok(String::new());
        };
        let chosen = asked["entitlement"].as_str();
        chosen
            .filter(|one| listed.iter().any(|held| held["value"] == *one))
            .map(str::to_string)
            .ok_or_else(|| {
                refused(
                    codes::STS_AUTHZEN_0152,
                    "requested_access.entitlement must be one of the values \
                     the denial's catalog lists.",
                )
            })
    }

    fn scope(
        asked: &Value,
        terms: &Value,
        entitlement: &str,
        by_form: bool,
    ) -> Result<String, Refusal> {
        let under = scopes_under(terms, entitlement);
        let Some(picked) = asked.get("entitlement_scope") else {
            return if under.is_empty() || by_form {
                Ok(String::new())
            } else {
                Err(Asked::not_a_scope(true))
            };
        };
        let picked = picked.as_str();
        picked
            .filter(|one| under.iter().any(|held| held["value"] == *one))
            .map(str::to_string)
            .ok_or_else(|| Asked::not_a_scope(!under.is_empty()))
    }

    fn not_a_scope(has_items: bool) -> Refusal {
        refused(
            codes::STS_AUTHZEN_0165,
            if has_items {
                "requested_access.entitlement_scope must be one of the \
                 values the dependent catalog lists for the entitlement \
                 chosen."
            } else {
                "requested_access.entitlement_scope was given, and the \
                 entitlement chosen has no dependent catalog."
            },
        )
    }

    /// `sameAugmentations()`: whether a submission asks for no more and no
    /// less than the request its subject already made on the hosted form.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_of(task: &Value, given: &Value, on: &Switches, now: i64) -> bool {
        let context = &given["context"];
        if given.get("requested_access").is_none()
            && context.get("business_justification").is_none()
        {
            return true;
        }
        let Ok(asked) = Asked::read(given, &task["terms"], on, false, now)
        else {
            return false;
        };
        asked
            == Asked {
                until: whole(&task["requestedUntil"]),
                emergency: task["emergency"] == json!(true),
                justification: text(&task["justification"]),
                entitlement: text(&task["entitlement"]),
                scope: text(&task["entitlementScope"]),
            }
    }
}

/// The submission without `client.actor.assertion`, which is another one
/// each time the same request is sent.
#[tracing::instrument(level = "debug", skip_all)]
pub fn without_assertion(given: &Value) -> Value {
    let mut out = given.clone();
    let actor = out.pointer_mut("/client/actor");
    if let Some(actor) = actor.and_then(Value::as_object_mut) {
        actor.shift_remove("assertion");
    }
    out
}

/// What a caller's own credential says, against which an actor chain is
/// held.
#[derive(Debug, Clone, Default)]
pub struct Vouched {
    /// Every name the caller itself goes by.
    pub names: Vec<String>,
    /// This realm, and the issuer of the token presented.
    pub issuers: Vec<String>,
    /// That issuer alone, '' for a certificate.
    pub token_issuer: String,
    /// The token's `act`.
    pub act: Option<Value>,
    /// The chain of an actor assertion that was verified, each link's id
    /// with its issuer.
    pub asserted: Vec<(String, String)>,
}

/// A link of the chain: who, by whose word, and what kind.
struct Link {
    id: String,
    issuer: String,
    kind: String,
}

fn links_of(actor: &Value) -> Result<Vec<Link>, Refusal> {
    let bad = |why: String| refused(codes::STS_AUTHZEN_0155, why);
    let short = |value: Option<&Value>, most: usize| match value {
        None => Some(String::new()),
        Some(value) => value
            .as_str()
            .filter(|one| js_length(one) <= most)
            .map(str::to_string),
    };
    let mut links = Vec::<Link>::new();
    let mut at = Some(actor);
    while let Some(one) = at {
        let depth = links.len();
        if !one.is_object() || depth >= MAX_ACT_DEPTH {
            return Err(bad(format!(
                "client.actor must be an object, its act nested objects, at \
                 most {MAX_ACT_DEPTH} deep."
            )));
        }
        let names = match depth {
            0 => ["id", "issuer", "type"],
            _ => ["sub", "iss", "sub_profile"],
        };
        let id = short(one.get(names[0]), 256).filter(|id| !id.is_empty());
        let issuer = short(one.get(names[1]), MAX_URL);
        let kind = short(one.get(names[2]), 64);
        let (Some(id), Some(issuer), Some(kind)) = (id, issuer, kind) else {
            return Err(bad(format!(
                "Every link of client.actor needs a string {}, and its {} \
                 and {}, when present, must be short strings.",
                names[0], names[1], names[2]
            )));
        };
        links.push(Link { id, issuer, kind });
        at = one.get("act");
    }
    Ok(links)
}

fn source_of(source: &Value) -> Result<Option<Value>, Refusal> {
    let is_short = |name: &str| {
        source.get(name).is_none_or(|one| {
            one.as_str().is_some_and(|one| js_length(one) <= 256)
        })
    };
    let is_https = |url: &str| {
        let scheme = url.get(..8).unwrap_or("");
        let host = url.get(8..).and_then(|rest| rest.chars().next());
        scheme.eq_ignore_ascii_case("https://")
            && host.is_some_and(|c| {
                !c.is_whitespace() && !['/', '?', '#'].contains(&c)
            })
            && js_length(url) <= MAX_URL
    };
    let url = source.get("external_url");
    let is_fine = source.is_object()
        && is_short("session_id")
        && is_short("integration_id")
        && url.is_none_or(|one| one.as_str().is_some_and(is_https));
    if !is_fine {
        return Err(refused(
            codes::STS_AUTHZEN_0155,
            "client.source must be an object whose session_id and \
             integration_id are short strings and whose external_url is an \
             https URL.",
        ));
    }
    let names = ["session_id", "external_url", "integration_id"];
    let held: Map<String, Value> = names
        .into_iter()
        .filter(|name| source[*name].as_str().is_some_and(|s| !s.is_empty()))
        .map(|name| (name.to_string(), source[name].clone()))
        .collect();
    Ok((!held.is_empty()).then_some(Value::Object(held)))
}

/// A token's `act` as a list, one link past the most that is allowed so a
/// longer chain equals none.
fn chain_of(act: Option<&Value>) -> Vec<&Value> {
    let mut chain = Vec::new();
    let mut at = act.filter(|one| one.is_object());
    while let Some(one) = at.filter(|_| chain.len() <= MAX_ACT_DEPTH) {
        chain.push(one);
        at = one.get("act").filter(|one| one.is_object());
    }
    chain
}

/// Who acts for the subject and where it came from, as a task keeps them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Acting {
    pub actor: Option<Value>,
    pub source: Option<Value>,
}

impl Acting {
    /// `actorOf()`: nothing of `client` is believed about itself. The chain
    /// must be the caller, or what its token or its assertion says.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(
        client: Option<&Value>,
        by: &Vouched,
        on: &Switches,
    ) -> Result<Acting, Refusal> {
        let client = client.filter(|one| on.actor && one.is_object());
        let Some(client) = client else {
            return Ok(Acting::default());
        };
        let source = match client.get("source") {
            Some(source) => source_of(source)?,
            None => None,
        };
        let Some(actor) = client.get("actor") else {
            return Ok(Acting {
                actor: None,
                source,
            });
        };
        let mut links = links_of(actor)?;
        let is_ours =
            |issuer: &String| issuer.is_empty() || by.issuers.contains(issuer);
        let is_itself = links.len() == 1
            && by.names.contains(&links[0].id)
            && is_ours(&links[0].issuer);
        let verified_by = if is_itself {
            "caller"
        } else if Acting::is_carried(&links, by) {
            "token"
        } else if on.actor_assertions
            && Acting::is_asserted(&mut links, &by.asserted)
        {
            "assertion"
        } else {
            return Err(refused(
                codes::STS_AUTHZEN_0154,
                "The caller's credential does not authorize the actor chain \
                 in client.actor.",
            ));
        };
        let local: Vec<usize> = (0..links.len())
            .filter(|i| is_ours(&links[*i].issuer))
            .collect();
        let chain: Vec<Value> = links
            .into_iter()
            .map(|link| {
                let mut one = json!({ "id": link.id });
                if !link.issuer.is_empty() {
                    one["issuer"] = json!(link.issuer);
                }
                if !link.kind.is_empty() {
                    one["type"] = json!(link.kind);
                }
                one
            })
            .collect();
        Ok(Acting {
            actor: Some(json!({ "chain": chain, "verifiedBy": verified_by,
                                "local": local })),
            source,
        })
    }

    fn is_carried(links: &[Link], by: &Vouched) -> bool {
        let chain = chain_of(by.act.as_ref());
        chain.len() == links.len()
            && chain.iter().zip(links).all(|(token, link)| {
                let iss = match text(&token["iss"]) {
                    none if none.is_empty() => by.token_issuer.clone(),
                    iss => iss,
                };
                token["sub"].as_str() == Some(link.id.as_str())
                    && (link.issuer.is_empty() || link.issuer == iss)
            })
    }

    // The issuer of each link is then the assertion's, said or not.
    fn is_asserted(links: &mut [Link], by: &[(String, String)]) -> bool {
        let is_same = !by.is_empty()
            && by.len() == links.len()
            && by.iter().zip(links.iter()).all(|((id, issuer), link)| {
                *id == link.id
                    && (link.issuer.is_empty() || link.issuer == *issuer)
            });
        if is_same {
            for (link, (_, issuer)) in links.iter_mut().zip(by) {
                link.issuer.clone_from(issuer);
            }
        }
        is_same
    }
}

/// The chain an actor assertion states, each link with its issuer; `None`
/// where it is not one of at most the depth allowed.
#[tracing::instrument(level = "debug", skip(claims))]
pub fn asserted_chain(
    claims: &Value,
    iss: &str,
) -> Option<Vec<(String, String)>> {
    let mut chain = Vec::new();
    let mut at = Some(claims);
    while let Some(one) = at {
        let sub = one["sub"].as_str().filter(|sub| !sub.is_empty())?;
        if chain.len() == MAX_ACT_DEPTH {
            return None;
        }
        // The assertion's own `iss` is its first link's.
        let by = one["iss"].as_str().filter(|by| !by.is_empty());
        chain.push((sub.to_string(), by.unwrap_or(iss).to_string()));
        at = one.get("act").filter(|act| act.is_object());
    }
    Some(chain)
}

/// How often a callback is tried and how long it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tries {
    pub attempts: i64,
    pub backoff_s: i64,
}

impl Tries {
    /// Both held to what they may be.
    // Hot path: no span.
    pub fn of(attempts: i64, backoff_s: i64) -> Tries {
        Tries {
            attempts: attempts.clamp(1, 20),
            backoff_s: backoff_s.clamp(60, 86_400),
        }
    }

    /// `policyFor()`: the endpoint's own line of what the administrator
    /// wrote, over the realm's.
    #[tracing::instrument(level = "debug", skip(configs))]
    pub fn at(self, endpoint: &str, configs: &[String]) -> Tries {
        let mut out = self;
        let said = |word: &str, name: &str| {
            let n = word.strip_prefix(name)?;
            let is_number =
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
            is_number.then(|| n.parse().unwrap_or(i64::MAX))
        };
        for word in line_of(endpoint, configs).unwrap_or("").split_whitespace()
        {
            if let Some(n) = said(word, "attempts=") {
                out = Tries::of(n, out.backoff_s);
            }
            if let Some(n) = said(word, "backoff=") {
                out = Tries::of(out.attempts, n);
            }
        }
        out
    }
}

/// What follows the endpoint on the first line that is about it.
fn line_of<'a>(endpoint: &str, configs: &'a [String]) -> Option<&'a str> {
    let after = |line: &'a String| {
        line.strip_prefix(endpoint)
            .and_then(|rest| rest.strip_prefix(' '))
    };
    configs.iter().find_map(after)
}

/// What an administrator registered for a caller.
#[derive(Debug, Clone, Default)]
pub struct Registered {
    pub is_application: bool,
    pub name: String,
    pub callbacks: Vec<String>,
    pub configs: Vec<String>,
}

impl Registered {
    /// `standingCallbackOf()`: the callback of an application that
    /// subscribed to every request it makes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn standing(&self, tries: Tries) -> Option<Value> {
        let subscribes = |url: &&String| {
            self.configs.iter().any(|line| {
                line.strip_prefix(url.as_str())
                    .and_then(|rest| rest.strip_prefix(' '))
                    .is_some_and(|rest| {
                        rest.split_whitespace().any(|word| word == "subscribe")
                    })
            })
        };
        let mut urls = self.callbacks.iter().filter(|_| self.is_application);
        let endpoint = urls.find(subscribes)?;
        let tries = tries.at(endpoint, &self.configs);
        Some(json!({ "endpoint": endpoint, "attempts": tries.attempts,
                     "backoffS": tries.backoff_s, "events": super::events(),
                     "standing": true }))
    }

    /// `callbackOf()`: the callback a submission names, which must be one
    /// registered for its caller. `bulk` adds a bundle's own state.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn callback(
        &self,
        given: Option<&Value>,
        bulk: bool,
        tries: Tries,
    ) -> Result<Option<Value>, Refusal> {
        let Some(asked) = given else {
            return Ok(None);
        };
        // One code for a callback, whichever part of it is wrong.
        let shape = |path: &str, value: Option<&Value>| match model::field(
            "access-request",
            path,
            value,
        ) {
            Some(why) => Err(refused(codes::STS_AUTHZEN_0079, why.message)),
            None => Ok(()),
        };
        shape("callback", given)?;
        let endpoint = text(&asked["endpoint"]);
        let is_https = endpoint
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
        if !is_https || !self.callbacks.contains(&endpoint) {
            return Err(refused(
                codes::STS_AUTHZEN_0079,
                "callback.endpoint must be an https URL an administrator \
                 registered for this caller; this service never dials one \
                 taken from a request alone.",
            ));
        }
        shape("callback.events", asked.get("events"))?;
        let mut known = super::events();
        if bulk {
            known.push("partial");
        }
        let events: Vec<String> = match asked.get("events") {
            None => known.iter().map(|one| (*one).to_string()).collect(),
            Some(said) => {
                let mut said = texts(said);
                said.retain(|one| known.contains(&one.as_str()));
                said
            }
        };
        let tries = tries.at(&endpoint, &self.configs);
        let mut out = json!({ "endpoint": endpoint });
        if let Some(state) = asked.get("state") {
            out["state"] = json!(js_slice(&super::said(state), MAX_TEXT));
        }
        out["attempts"] = json!(tries.attempts);
        out["backoffS"] = json!(tries.backoff_s);
        out["events"] = json!(events);
        Ok(Some(out))
    }
}

/// The client a submission names, as a task keeps it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_of(given: &Value) -> Value {
    let client = &given["client"];
    if !client.is_object() {
        return Value::Null;
    }
    let part = |name: &str, most: usize| {
        let held = client.get(name).filter(|one| !one.is_null());
        js_slice(&held.map(super::said).unwrap_or_default(), most)
    };
    json!({ "id": part("id", MAX_ID), "name": part("name", MAX_TEXT) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn everything() -> Switches {
        Switches::of(|_| true)
    }

    #[test]
    fn an_emergency_needs_the_policys_leave_and_a_reason() {
        let given = json!({ "requested_access": { "emergency": true } });
        let read = |given: &Value, terms: Value| {
            Asked::read(given, &terms, &everything(), false, 1)
        };
        let code = codes::STS_AUTHZEN_0083;
        assert_eq!(read(&given, json!({})).unwrap_err().code, code);
        let allowed = json!({ "emergency": true });
        assert_eq!(read(&given, allowed.clone()).unwrap_err().code, code);
        let given = json!({ "requested_access": { "emergency": true },
            "context": { "business_justification": " the pager " } });
        let asked = read(&given, allowed).unwrap();
        assert_eq!(asked.justification, "the pager");
    }

    #[test]
    fn an_actor_is_believed_only_as_far_as_the_caller_is_vouched_for() {
        let by = Vouched {
            names: vec!["app".into()],
            issuers: vec!["https://here".into(), "https://idp".into()],
            token_issuer: "https://idp".into(),
            act: Some(json!({ "sub": "agent",
                              "act": { "sub": "tool" } })),
            asserted: Vec::new(),
        };
        let read = |actor: Value| {
            let client = json!({ "actor": actor });
            Acting::read(Some(&client), &by, &everything())
        };
        let own = read(json!({ "id": "app" })).unwrap().actor.unwrap();
        assert_eq!(own["verifiedBy"], "caller");
        let chain = json!({ "id": "agent", "act": { "sub": "tool" } });
        let carried = read(chain).unwrap().actor.unwrap();
        assert_eq!(carried["verifiedBy"], "token");
        assert_eq!(carried["local"], json!([0, 1]));
        for other in [
            json!({ "id": "agent" }),
            json!({ "id": "app", "issuer": "https://elsewhere" }),
        ] {
            let code = codes::STS_AUTHZEN_0154;
            assert_eq!(read(other).unwrap_err().code, code);
        }
    }

    #[test]
    fn a_chain_past_the_depth_is_none() {
        let mut act = json!({ "sub": "x" });
        for _ in 0..7 {
            act = json!({ "sub": "x", "act": act });
        }
        assert_eq!(asserted_chain(&act, "i").unwrap().len(), 8);
        act = json!({ "sub": "x", "act": act });
        assert_eq!(asserted_chain(&act, "i"), None);
    }

    #[test]
    fn a_callback_is_one_registered_for_the_caller() {
        let held = Registered {
            is_application: true,
            name: "app".into(),
            callbacks: vec!["https://a/cb".into(), "https://b/cb".into()],
            configs: vec!["https://b/cb attempts=99 backoff=1 subscribe".into()],
        };
        let tries = Tries::of(5, 60);
        let read = |url: &str| {
            let given = json!({ "endpoint": url });
            held.callback(Some(&given), false, tries)
        };
        assert!(read("https://c/cb").is_err());
        assert!(read("http://a/cb").is_err());
        assert_eq!(read("https://a/cb").unwrap().unwrap()["attempts"], 5);
        let standing = held.standing(tries).unwrap();
        assert_eq!(standing["endpoint"], "https://b/cb");
        assert_eq!(standing["attempts"], 20);
        assert_eq!(standing["backoffS"], 60);
    }
}
