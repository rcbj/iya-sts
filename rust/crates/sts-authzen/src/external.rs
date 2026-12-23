// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN EXTERNAL PDP ASKED BEFORE A TOKEN EXCHANGE, as its messages
//! (`authzen/authzen_external_pdp.ts`): the batch sent, and what the answer
//! makes of the exchange. The sending is the caller's.
//!
//! **IT CAN ONLY NARROW.** Every way the question can fail is a refusal, a
//! scope is only ever dropped, and a lifetime only ever capped, so a PDP
//! that is wrong or somebody else's can stop an exchange and never widen
//! one. The answer is read strictly: as many decisions as were asked, each a
//! boolean, and none carrying an error.

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_xacml::js::js_words;
use url::Url;

use crate::exchange::{act_depth, Party, Type, GATE_RESOURCE, SCOPE_RESOURCE};

const GATE_ACTION: &str = "issue:access_token:token_exchange";
const REFUSED: &str =
    "The authorization server's policy refused this token exchange.";
const FAULT: &str = "The authorization server could not complete this token \
                     exchange. Try again shortly.";

/// The exchange asked about.
#[derive(Debug, Clone, Default)]
pub struct Question {
    pub subject: Party,
    pub party: Option<Party>,
    /// The targets the client named; none is `default_target`.
    pub audiences: Vec<String>,
    pub default_target: String,
    pub scopes: Vec<String>,
    pub client_id: String,
    pub subject_token_type: String,
    pub actor_token_type: String,
    /// The subject token's claims, which this service verified.
    pub subject_claims: Value,
    pub act: Value,
    pub may_act: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    Subject,
    Party,
    Scope,
}

/// What one evaluation of the batch asked.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    kind: ItemKind,
    scope: String,
    is_named_target: bool,
}

/// What the exchange may still be.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Narrowed {
    /// The scope where it changed.
    pub scope: Option<String>,
    pub lifetime_cap_s: Option<i64>,
}

/// The exchange refused, as the token endpoint answers it.
#[derive(Debug, Clone, PartialEq)]
pub struct Stopped {
    pub code: ErrorCode,
    pub status: u16,
    pub error: &'static str,
    pub description: &'static str,
}

/// The exchange that could not be asked about, or was not answered: 503.
#[tracing::instrument(level = "debug")]
pub fn fault(code: ErrorCode) -> Stopped {
    Stopped {
        code,
        status: 503,
        error: "temporarily_unavailable",
        description: FAULT,
    }
}

fn refusal(is_target: bool) -> Stopped {
    Stopped {
        code: codes::STS_AUTHZEN_0125,
        status: 400,
        error: if is_target {
            "invalid_target"
        } else {
            "invalid_grant"
        },
        description: REFUSED,
    }
}

/// `urlProblem()`: why `authzen.externalPdpUrl` is not dialled.
#[tracing::instrument(level = "debug", skip_all)]
pub fn url_problem(raw: &str) -> Option<&'static str> {
    let Ok(target) = Url::parse(raw) else {
        return Some("unparseable");
    };
    if target.scheme() != "https" {
        Some("not-https")
    } else if !target.username().is_empty()
        || target.password().is_some_and(|one| !one.is_empty())
    {
        Some("userinfo")
    } else if target.query().is_some_and(|one| !one.is_empty()) {
        Some("query")
    } else if target.fragment().is_some_and(|one| !one.is_empty()) {
        Some("fragment")
    } else {
        None
    }
}

/// `batchOf()`: a gate for the subject, one for the actor where it is
/// somebody else, and each scope, for every target.
#[tracing::instrument(level = "debug", skip_all)]
pub fn batch_of(question: &Question) -> (Value, Vec<Item>) {
    let of = |party: &Party| Party {
        kind: if party.kind.is_empty() {
            "user".to_string()
        } else {
            party.kind.clone()
        },
        id: party.id.clone(),
    };
    let subject = of(&question.subject);
    let party = question.party.as_ref().map(of).filter(|p| *p != subject);
    let is_named = !question.audiences.is_empty();
    let audiences = if is_named {
        question.audiences.clone()
    } else {
        vec![question.default_target.clone()]
    };
    let mut items = Vec::new();
    let mut evaluations = Vec::new();
    for (index, audience) in audiences.iter().enumerate() {
        let parties = [
            (Some(&subject), ItemKind::Subject),
            (party.as_ref(), ItemKind::Party),
        ];
        for (who, kind) in parties {
            let Some(who) = who else {
                continue;
            };
            let mut one = json!({
                "subject": { "type": who.kind, "id": who.id },
                "action": { "name": GATE_ACTION },
            });
            // The first target's resource is the batch's default.
            if index > 0 {
                one["resource"] =
                    json!({ "type": GATE_RESOURCE, "id": audience });
            }
            evaluations.push(one);
            items.push(Item {
                kind,
                scope: String::new(),
                is_named_target: is_named,
            });
        }
        for scope in question.scopes.iter().filter(|one| !one.is_empty()) {
            evaluations.push(json!({
                "subject": { "type": subject.kind, "id": subject.id },
                "action": { "name": scope },
                "resource": { "type": SCOPE_RESOURCE, "id": audience },
            }));
            items.push(Item {
                kind: ItemKind::Scope,
                scope: scope.clone(),
                is_named_target: is_named,
            });
        }
    }
    let body = json!({
        "resource": { "type": GATE_RESOURCE, "id": audiences[0] },
        "context": context_of(question),
        "evaluations": evaluations,
        "options": { "evaluations_semantic": "execute_all" },
    });
    (body, items)
}

// `contextOf()`: what is known, each member only where it is of the type the
// profile gives it. The token itself is never sent.
fn context_of(question: &Question) -> Value {
    let claims = &question.subject_claims;
    let mut context = Map::new();
    let put = |into: &mut Map<String, Value>,
               key: &str,
               kind: Type,
               value: &Value| {
        let is_empty = match (kind, value) {
            (Type::Text | Type::TextOrTexts, Value::String(text)) => {
                text.is_empty()
            }
            (Type::Texts, Value::Array(all)) => all.is_empty(),
            _ => false,
        };
        if !is_empty && kind.fits(value) {
            into.insert(key.to_string(), value.clone());
        }
    };
    for (key, value) in [
        ("client_id", &question.client_id),
        ("subject_token_type", &question.subject_token_type),
        ("actor_token_type", &question.actor_token_type),
    ] {
        put(&mut context, key, Type::Text, &json!(value));
    }
    let mut token = Map::new();
    for (key, kind) in [
        ("aud", Type::TextOrTexts),
        ("client_id", Type::Text),
        ("azp", Type::Text),
        ("scope", Type::Text),
        ("exp", Type::Integer),
    ] {
        put(&mut token, key, kind, &claims[key]);
    }
    if !token.is_empty() {
        context.insert("subject_token".to_string(), Value::Object(token));
    }
    if question.act.is_object() && act_depth(&question.act).is_some() {
        context.insert("act".to_string(), question.act.clone());
    }
    if question.may_act["sub"].is_string() {
        context.insert("may_act".to_string(), question.may_act.clone());
    }
    for (key, kind) in [
        ("acr", Type::Text),
        ("amr", Type::Texts),
        ("auth_time", Type::Integer),
        ("cnf", Type::Object),
        ("jti", Type::Text),
    ] {
        put(&mut context, key, kind, &claims[key]);
    }
    Value::Object(context)
}

/// `outcomeOf()` of an answer that arrived with a 2xx.
#[tracing::instrument(level = "debug", skip_all)]
pub fn outcome_of(body: &[u8], items: &[Item]) -> Result<Narrowed, Stopped> {
    let bad = |why: String| {
        tracing::error!("{}{why}", tag(codes::STS_AUTHZEN_0126));
        fault(codes::STS_AUTHZEN_0126)
    };
    let text = String::from_utf8_lossy(body);
    let answer: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    if !answer.is_object() && !answer.is_array() {
        return Err(bad("the external AuthZEN PDP's answer was not \
                        JSON."
            .to_string()));
    }
    let given = answer["evaluations"].as_array();
    let Some(all) = given.filter(|all| all.len() == items.len()) else {
        return Err(bad(format!(
            "the external AuthZEN PDP answered {} evaluation(s) for {} \
             asked.",
            given.map_or("no".to_string(), |all| all.len().to_string()),
            items.len()
        )));
    };
    let mut refused = false;
    let mut refused_target = false;
    let mut dropped: Vec<&str> = Vec::new();
    let mut grants: Vec<Vec<String>> = Vec::new();
    let mut lifetime: Option<i64> = None;
    for (asked, one) in items.iter().zip(all) {
        let Some(is_yes) = one["decision"].as_bool() else {
            return Err(bad("an external AuthZEN evaluation was not a \
                            decision."
                .to_string()));
        };
        let error = &one["context"]["error"];
        if error.is_object() || error.is_array() {
            return Err(bad("the external AuthZEN PDP did not decide an \
                            item."
                .to_string()));
        }
        if asked.kind == ItemKind::Scope {
            if !is_yes {
                dropped.push(&asked.scope);
            }
            continue;
        }
        if !is_yes {
            refused = true;
            refused_target |= asked.is_named_target;
        }
        let issuance = &one["context"]["issuance"];
        if asked.kind != ItemKind::Subject || !issuance.is_object() {
            continue;
        }
        let life = crate::exchange::whole(&issuance["token_lifetime"]);
        if let Some(life) = life.filter(|life| *life > 0) {
            lifetime = Some(lifetime.map_or(life, |held| held.min(life)));
        }
        grants.extend(grant_of(&issuance["granted_scope"]));
    }
    if refused {
        tracing::info!("authzen: the external PDP refused a token exchange.");
        return Err(refusal(refused_target));
    }
    let mut sent: Vec<&str> = Vec::new();
    for one in items.iter().filter(|one| one.kind == ItemKind::Scope) {
        if !sent.contains(&one.scope.as_str()) {
            sent.push(&one.scope);
        }
    }
    let (kept, lost): (Vec<&str>, Vec<&str>) =
        sent.into_iter().partition(|scope| {
            !dropped.contains(scope)
                && grants.iter().all(|all| all.iter().any(|g| g == scope))
        });
    let scope = (!lost.is_empty()).then(|| {
        tracing::info!(
            "authzen: the external PDP dropped {} from a token exchange.",
            lost.join(" ")
        );
        kept.join(" ")
    });
    if let Some(life) = lifetime {
        tracing::info!(
            "authzen: the external PDP capped a token exchange's \
             access-token lifetime at {life} seconds."
        );
    }
    Ok(Narrowed {
        scope,
        lifetime_cap_s: lifetime,
    })
}

// `grantOf()`: a string of scopes, or a list of such strings.
fn grant_of(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(text) => Some(js_words(text)),
        Value::Array(all) => {
            let each: Option<Vec<&str>> =
                all.iter().map(Value::as_str).collect();
            each.map(|all| all.into_iter().flat_map(js_words).collect())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question() -> Question {
        let who = |id: &str| Party {
            kind: String::new(),
            id: id.to_string(),
        };
        Question {
            subject: who("alice"),
            party: Some(who("gateway")),
            audiences: vec!["https://a".into(), "https://b".into()],
            scopes: vec!["read".into(), "write".into()],
            subject_claims: json!({ "aud": "", "scope": "read write",
                                    "exp": 1.5, "secret": "x" }),
            ..Question::default()
        }
    }

    fn answer(items: &[Item], no: &[usize]) -> Vec<Value> {
        (0..items.len())
            .map(|i| json!({ "decision": !no.contains(&i) }))
            .collect()
    }

    fn read(items: &[Item], all: &[Value]) -> Result<Narrowed, Stopped> {
        let body = json!({ "evaluations": all }).to_string();
        outcome_of(body.as_bytes(), items)
    }

    #[test]
    fn a_batch_asks_each_party_and_scope_for_each_target() {
        let (body, items) = batch_of(&question());
        assert_eq!(items.len(), 8);
        assert_eq!(body["evaluations"].as_array().unwrap().len(), 8);
        assert!(body["evaluations"][0].get("resource").is_none());
        assert_eq!(body["evaluations"][4]["resource"]["id"], "https://b");
        assert_eq!(
            body["context"],
            json!({ "subject_token": { "scope": "read write" } })
        );
    }

    #[test]
    fn an_answer_only_narrows() {
        let (_, items) = batch_of(&question());
        assert_eq!(read(&items, &answer(&items, &[])), Ok(Narrowed::default()));
        // `write` refused at one of the two targets is gone.
        let mut all = answer(&items, &[7]);
        all[0]["context"] = json!({ "issuance": {
            "token_lifetime": 60, "granted_scope": "read write admin" } });
        let narrowed = read(&items, &all).unwrap();
        assert_eq!(narrowed.scope.as_deref(), Some("read"));
        assert_eq!(narrowed.lifetime_cap_s, Some(60));
        // Nothing granted is nothing kept.
        all[4]["context"] = json!({ "issuance": { "granted_scope": "" } });
        assert_eq!(read(&items, &all).unwrap().scope.as_deref(), Some(""));
    }

    #[test]
    fn whatever_is_not_a_whole_answer_stops_the_exchange() {
        let (_, items) = batch_of(&question());
        let bad = codes::STS_AUTHZEN_0126;
        let good = answer(&items, &[]);
        assert_eq!(read(&items, &good[1..]).unwrap_err().code, bad);
        for one in [
            json!({ "decision": "true" }),
            json!(null),
            json!({ "decision": true, "context": { "error": {} } }),
        ] {
            let mut all = good.clone();
            all[3] = one;
            assert_eq!(read(&items, &all).unwrap_err().code, bad);
        }
        assert_eq!(outcome_of(b"no", &items).unwrap_err().status, 503);
        let refused = read(&items, &answer(&items, &[1])).unwrap_err();
        assert_eq!((refused.status, refused.error), (400, "invalid_target"));
    }

    #[test]
    fn only_a_plain_https_address_is_dialled() {
        assert_eq!(url_problem("https://pdp.example/access"), None);
        for (url, why) in [
            ("http://pdp.example/", "not-https"),
            ("https://a:b@pdp.example/", "userinfo"),
            ("https://pdp.example/?a=b", "query"),
            ("https://pdp.example/#a", "fragment"),
            ("", "unparseable"),
        ] {
            assert_eq!(url_problem(url), Some(why));
        }
    }
}
