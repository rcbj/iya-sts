// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ANSWER OF THE AUTHZEN API STANDS ON: the realm's policies and
//! registers, and for a token exchange the same questions this service's own
//! token endpoint asks. Whatever cannot be read permits nothing.

use serde_json::{json, Map, Value as Json};
use sts_authzen::access_request::shown::{Unused, Verified};
use sts_authzen::caller::{Caller, API_OBJECT};
use sts_authzen::exchange::{
    DetailDecision, DetailQuestion, ExchangeDecision, ExchangeQuestion,
    ExchangeWorld, PartyFacts, ScopeRefused, ScopeStage,
};
use sts_authzen::map::{Enforced, Evaluation, Outcome};
use sts_authzen::search::{Candidates, SearchedApplication};
use sts_authzen::service::{
    Decided, DecidedBy, Recorded, Requestable, Settings, Unusable, World,
};
use sts_core::errors::{codes, known};
use sts_core::realm;
use sts_core::settings::SettingValue;
use sts_directory::Directory;
use sts_oauth::authorization_details::covers;
use sts_oauth::authorize::IssuanceSubject;
use sts_oauth::delegation_policy::{self, values_of, DelegationPolicy};
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::scopes::{audience_scopes, protocol_scopes};
use sts_pdp::fga;
use sts_pdp::ports::Fault;
use sts_pdp::root::{self, Bias};
use sts_pdp::vocabulary::issuance as attribute;
use sts_xacml::model::{category, types};
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::Request;

use super::Authzen;

/// The grant an exchange's questions are asked as.
const GRANT: &str = "token exchange";
const RESOURCE_SERVER: &str = "oauth2-resource-server";
/// How many people are read before the directory is let go of.
const PEOPLE_PAGE: usize = 1000;
const NOBODY: &str = "the delegation policy is not available";

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn strings(value: &Json) -> Vec<String> {
    let all = value.as_array().into_iter().flatten();
    all.map(text).filter(|one| !one.is_empty()).collect()
}

fn fact(id: &str, value: bool) -> Json {
    json!({ "category": category::RESOURCE, "id": id, "values": [value],
            "type": types::BOOLEAN })
}

/// `fgaStateOf()`, for the policy that decides.
#[tracing::instrument(level = "debug", skip(apps))]
pub(crate) fn fga_state(
    apps: &sts_registers::applications::ApplicationRegistry,
    identifier: &str,
) -> fga::State {
    let said = apps.fga_state_of(identifier);
    fga::State {
        is_known: said["known"] == json!(true),
        is_enforced: said["enforced"] == json!(true),
        policy: text(&said["policy"]),
    }
}

impl Authzen {
    fn delegation(&self) -> Option<&DelegationPolicy> {
        self.shared.deps.oauth.tokens.delegation.as_deref()
    }

    fn decided(&self, made: root::Decided) -> Decided {
        let said = root::enforce(&made.answer, Bias::Deny);
        Decided {
            fault: made.code.map(|code| code.as_str()),
            enforced: Enforced {
                allowed: said.allowed,
                why: said.why,
                discharged: said.discharged,
                undischargeable: said.undischargeable,
            },
            answer: made.answer,
        }
    }

    /// The attributes of a gate tuple reach the policy as they are; those of
    /// `authzen` are named by the binding.
    fn exchange_question(
        asked: &ExchangeQuestion,
    ) -> delegation_policy::Question {
        delegation_policy::Question {
            protocol: "OAuth 2.0".to_string(),
            requested: String::new(),
            actor: asked.actor.clone(),
            subject: asked.subject.clone(),
            source: asked.source.clone(),
            targets: asked.targets.clone(),
            target_kind: "audience".to_string(),
            may_act_present: asked.may_act_present,
            may_act_names_actor: asked.may_act_names_actor,
        }
    }
}

impl ExchangeWorld for Authzen {
    fn now_s(&self) -> i64 {
        self.shared.deps.oauth.tokens.clock.now_s()
    }

    fn declared_types(&self) -> Result<Json, String> {
        Ok(Json::Object(self.shared.registers.apps.access_types()))
    }

    fn may_act_names(
        &self,
        may_act: &Json,
        sub: &str,
        aliases: &[String],
    ) -> bool {
        delegation_policy::may_act_names(may_act, sub, "", aliases)
    }

    // The realm's issuance policy, over the facts the token endpoint gathers
    // and what the request itself says.
    fn decide_exchange(&self, asked: &ExchangeQuestion) -> ExchangeDecision {
        let Some(delegation) = self.delegation() else {
            return ExchangeDecision {
                enforced: true,
                refusal: "policy".to_string(),
                why: NOBODY.to_string(),
                ..ExchangeDecision::default()
            };
        };
        let question = Authzen::exchange_question(asked);
        let made = delegation.decide_by(&question, &|facts, mode, settings| {
            let mut facts = facts.clone();
            facts["authzen"] = asked.authzen.clone();
            self.shared.issuance.check_exchange(&json!({
                "facts": facts, "mode": mode,
                "protocol": question.protocol, "settings": settings,
            }))
        });
        ExchangeDecision {
            allowed: made.allowed,
            enforced: made.enforced,
            refusal: made.refusal,
            why: made.why,
            semantics: made.semantics,
            authorized_by: made.authorized_by,
            decided_by: made.decided_by,
        }
    }

    fn party_facts(&self, name: &str) -> PartyFacts {
        let facts = self
            .delegation()
            .map_or(Json::Null, |policy| policy.party_facts(name));
        PartyFacts {
            id: text(&facts["id"]),
            is_application: facts["kind"] == "application",
        }
    }

    fn access_token_ttl_s(&self, client: &str) -> i64 {
        let key = "oauth2.accessTokenTtlS";
        let own = self.shared.registers.clients.setting_for(client, key);
        own.and_then(|own| own.as_i64())
            .unwrap_or_else(|| self.shared.deps.settings.value_of(key).as_int())
    }

    // The exchange stage of the scope question.
    fn scopes_refused(&self, asked: &ScopeStage<'_>) -> Vec<ScopeRefused> {
        let registers = &self.shared.registers;
        let reserved = protocol_scopes(
            &self.shared.deps.settings,
            &registers.scopes.credential_scopes,
        );
        let named = audience_scopes(
            registers.clients.as_ref(),
            &reserved,
            &asked.asked.join(" "),
            asked.client,
        );
        let granted = asked.granted.unwrap_or(&[]);
        let facts: Vec<Json> = asked
            .asked
            .iter()
            .map(|one| {
                let permission =
                    named.permissions.iter().find(|p| p.scope == *one);
                let is_in = granted.contains(one)
                    || permission
                        .is_some_and(|p| granted.contains(&p.permission));
                let mut attributes = vec![
                    fact(
                        attribute::SUBJECT_TOKEN_HAS_SCOPE,
                        asked.granted.is_some(),
                    ),
                    fact(attribute::SCOPE_IN_SUBJECT_TOKEN, is_in),
                ];
                if let Some(permission) = permission {
                    attributes.push(fact(attribute::SCOPE_DELEGATED, true));
                    attributes.push(fact(
                        attribute::SCOPE_GRANTED,
                        permission.granted,
                    ));
                }
                json!({ "scope": one, "attributes": attributes })
            })
            .collect();
        let answer = self.shared.issuance.check_scopes(&json!({
            "subject": { "kind": "application", "name": asked.client,
                         "authenticated": true },
            "client": asked.client,
            "protocol": "OAuth 2.0",
            "mode": self.shared.deps.mode.current(),
            "stage": "exchange",
            "grantType": GRANT,
            "requested": asked.asked,
            "facts": facts,
        }));
        let verdicts = answer["verdicts"].as_array();
        // A scope nobody answered for is refused, and not kept unasked.
        asked
            .asked
            .iter()
            .filter_map(|one| {
                let said = verdicts
                    .into_iter()
                    .flatten()
                    .find(|v| v["scope"].as_str() == Some(one));
                let verdict =
                    said.map_or("refuse".to_string(), |v| text(&v["verdict"]));
                let is_kept = !["refuse", "drop"].contains(&verdict.as_str());
                (!is_kept).then(|| ScopeRefused {
                    scope: one.clone(),
                    verdict,
                    code: said.and_then(|v| known(&text(&v["code"]))),
                })
            })
            .collect()
    }

    fn undeclared_scopes(&self, client: &str, asked: &[String]) -> Vec<String> {
        let scopes = &self.shared.registers.scopes;
        let judged = scopes.judge(&asked.join(" "), client);
        let mut out = judged.protected_refused;
        out.extend(judged.undeclared_refused);
        out
    }

    fn unauthorized_scopes(
        &self,
        who: &PartyFacts,
        client: &str,
        asked: &[String],
    ) -> (Vec<String>, String) {
        let gated = &self.shared.deps.oauth.tokens.gated;
        let subject = IssuanceSubject {
            application: who.is_application,
            name: who.id.clone(),
            authenticated: true,
        };
        let scope = asked.join(" ");
        if !gated.asks_for(&scope, &subject) {
            return (Vec::new(), String::new());
        }
        let said = gated.would_narrow(&scope, &subject, client, GRANT);
        // Where the roles cannot be read nothing is left of the scope, and
        // no scope is named as removed.
        let kept = text(&said["scope"]);
        let kept: Vec<&str> = kept.split_whitespace().collect();
        let gone = asked.iter().filter(|one| !kept.contains(&one.as_str()));
        (gone.cloned().collect(), text(&said["why"]))
    }

    fn own_issuer(&self, as_base: &str) -> String {
        JwtAccessTokens::new(self.shared.deps.settings.clone())
            .issuer_for(as_base)
    }

    fn enforces_fga(&self, identifier: &str) -> Result<bool, String> {
        Ok(fga_state(&self.shared.registers.apps, identifier).is_enforced)
    }

    fn is_covered(&self, cell: &Json, details: Option<&Json>) -> bool {
        let held = details.and_then(Json::as_array);
        held.is_some_and(|all| all.iter().any(|one| covers(one, cell)))
    }

    fn decide_detail(&self, asked: &DetailQuestion<'_>) -> DetailDecision {
        let apps = &self.shared.registers.apps;
        let types = apps.access_types();
        let named = asked.cell["type"].as_str().unwrap_or("");
        let Some(definition) = types.get(named).and_then(Json::as_object)
        else {
            return DetailDecision::Denied;
        };
        if definition["fgaEnforced"] != json!(true) {
            return DetailDecision::Permitted;
        }
        let application =
            definition["identifier"].as_str().unwrap_or("").to_string();
        let state = fga_state(apps, &application);
        let answer = self.shared.engines.fga().decide(&fga::Question {
            realm: &realm::current_id(),
            application: &application,
            state: &state,
            detail: asked.cell,
            definition,
            stage: "exchange",
            client: asked.client,
            subject: fga::Who {
                id: &asked.subject.id,
                kind: if asked.subject.is_application {
                    "application"
                } else {
                    "user"
                },
            },
            grant_type: GRANT,
            is_dry_run: false,
        });
        match (answer.outcome, answer.code) {
            (fga::Outcome::Permit, _) => DetailDecision::Permitted,
            (fga::Outcome::Deny, _) => DetailDecision::Denied,
            (fga::Outcome::Failure, code) => DetailDecision::Unusable(
                code.unwrap_or(sts_core::errors::codes::STS_FGA_0015)
                    .as_str(),
            ),
        }
    }
}

impl Candidates for Authzen {
    // `personNamesUpTo()`: the first by the entry's name, a page at a time,
    // so nobody past the last one asked for is read.
    fn people(&self, most: usize) -> Vec<String> {
        let (mut names, mut after) = (Vec::new(), String::new());
        while names.len() < most {
            let count = (most - names.len()).min(PEOPLE_PAGE);
            let page = self.shared.door.read(|t, r| {
                let entries = &t.realms()[r].entries;
                let keys = entries.people(&after, count);
                let people: Vec<String> = keys
                    .iter()
                    .filter_map(|key| entries.get(key))
                    .filter(|e| t.is_person_dn(r, &e.dn))
                    .map(Directory::person_name_of)
                    .filter(|name| !name.is_empty())
                    .collect();
                (people, keys.last().cloned())
            });
            let Some((people, Some(last))) = page else {
                break;
            };
            names.extend(people);
            after = last;
        }
        names
    }

    fn applications(&self) -> Vec<SearchedApplication> {
        let read = |row: &Json| SearchedApplication {
            identifier: text(&row["identifier"]),
            is_resource_server: strings(&row["kinds"])
                .iter()
                .any(|one| one == RESOURCE_SERVER),
            delegates_to: values_of(
                row["fields"].get("appAllowedToDelegateTo"),
            ),
        };
        self.shared.registers.apps.list().iter().map(read).collect()
    }

    fn permissions_of(&self, identifier: &str) -> Vec<String> {
        let entry = self.shared.registers.apps.get(identifier);
        entry.map_or_else(Vec::new, |one| {
            values_of(one["fields"].get("oauthPermission"))
        })
    }

    fn policies(&self) -> Vec<std::sync::Arc<PolicyNode>> {
        let engines = &self.shared.engines;
        let held = match engines.engine.snapshot(&realm::current_id()) {
            Ok(held) => held,
            Err(fault) => {
                tracing::warn!("authzen: the policies were not read: {fault}");
                return Vec::new();
            }
        };
        let repository = engines.store.repository(&held);
        let mut named: Vec<_> = repository.iter().collect();
        named.sort_by_key(|(id, _)| *id);
        let mut out: Vec<std::sync::Arc<PolicyNode>> = named
            .into_iter()
            .map(|(_, one)| std::sync::Arc::new(one.clone()))
            .collect();
        if let Some(root) = held.root() {
            match engines.store.parsed(&root.document) {
                Ok(root) => out.push(root),
                Err(why) => {
                    tracing::warn!("authzen: the root does not parse: {why}");
                }
            }
        }
        out
    }
}

/// The subject types a realm resolves to its people.
// Hot path, a setting's reading: no span.
pub(super) fn person_types(
    settings: &sts_core::settings::Settings,
) -> Vec<String> {
    let types = match settings.value_of("authzen.resolveSubjectTypes") {
        SettingValue::List(all) => all,
        SettingValue::Text(all) => all.split(',').map(str::to_string).collect(),
        _ => Vec::new(),
    };
    let types = types.iter().map(|one| one.trim().to_string());
    types.filter(|one| !one.is_empty()).collect()
}

impl World for Authzen {
    fn realm(&self) -> String {
        realm::current_id()
    }

    fn approval(
        &self,
        presented: &Json,
        body: &Json,
        caller: &str,
        application: &str,
    ) -> Result<Verified, Unused> {
        self.requests()
            .approval(presented, body, caller, application)
    }

    fn requestable(&self, asked: Requestable<'_>) -> Option<Map<String, Json>> {
        self.requests().requestable(&asked)
    }

    fn settings(&self) -> Settings {
        let settings = &self.shared.deps.settings;
        let most = |key: &str| {
            usize::try_from(settings.value_of(key).as_int()).unwrap_or(0)
        };
        Settings {
            obligations_profile: self.is_on("authzen.obligationsProfile"),
            return_reasons: self.is_on("authzen.returnReasons"),
            token_exchange: self.is_on("authzen.tokenExchange"),
            resolve_subject_types: person_types(settings),
            max_body_bytes: most("authzen.maxBodyBytes"),
            max_evaluations: most("authzen.maxEvaluations"),
            search_max_candidates: most("authzen.searchMaxCandidates"),
            search_page_size: most("authzen.searchPageSize"),
        }
    }

    fn catalogue(&self) -> Vec<Json> {
        let object = self.shared.registers.apps.get(API_OBJECT);
        object.map_or_else(Vec::new, |one| {
            values_of(one["fields"].get("authzenAttribute"))
                .into_iter()
                .map(Json::String)
                .collect()
        })
    }

    fn scope_of(&self, caller: &Caller) -> Vec<String> {
        Authzen::scope_of(self, caller)
    }

    fn decide(&self, request: &mut Request, resolve: bool) -> Decided {
        let engine = &self.shared.engines.engine;
        let made = engine
            .decide_root(&realm::current_id(), request, resolve)
            .unwrap_or_else(|fault: Fault| root::Decided::unread(&fault));
        self.decided(made)
    }

    fn decide_own(
        &self,
        application: &str,
        request: &mut Request,
        resolve: bool,
    ) -> Result<(Decided, DecidedBy), Unusable> {
        let state = fga_state(&self.shared.registers.apps, application);
        let made = self.shared.engines.fga().decide_access(
            &realm::current_id(),
            application,
            &state,
            request,
            resolve,
        );
        let (made, by) = made.map_err(|unusable| Unusable {
            code: unusable.code.as_str(),
            policy: unusable.policy,
        })?;
        let by = DecidedBy {
            policy: by.name,
            policy_id: by.id,
            version: by.version,
        };
        Ok((self.decided(made), by))
    }

    fn audit(&self, row: &Recorded) {
        let mut said = json!({
            "action": row.action, "actor": row.actor,
            "protocol": "AuthZEN", "detail": row.detail,
        });
        if let Some(code) = row.code {
            said["errorCode"] = json!(code);
        }
        self.shared.deps.audit.audit(&said);
    }

    fn decide_uma(
        &self,
        asked: &Evaluation,
        application: &str,
    ) -> (Outcome, Option<&'static str>) {
        match self.shared.deps.oauth.uma.family() {
            Some(uma) => uma.evaluate(asked, application),
            // Nobody to ask is no answer, and never "no such resource".
            None => {
                let outcome = Outcome {
                    fault: true,
                    xacml_decision: "Indeterminate".to_string(),
                    why: "User-Managed Access is not there".to_string(),
                    ..Outcome::default()
                };
                (outcome, Some(codes::STS_AUTHZEN_0028.as_str()))
            }
        }
    }

    fn count(&self, decision: &str) {
        self.shared.deps.watch.monitor.record(
            &realm::current_id(),
            "authzen",
            decision,
            decision == "Permit",
        );
    }

    fn fingerprint(&self, text: &str) -> String {
        let digest = sts_crypto::content_hash::sha256_hex(text.as_bytes());
        digest.chars().take(16).collect()
    }

    fn batch_id(&self) -> Result<String, String> {
        use base64::Engine as _;
        let drawn = sts_crypto::random::random_bytes(12);
        let drawn = drawn.map_err(|why| why.to_string())?;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        Ok(format!("authzen-{}", engine.encode(drawn)))
    }
}
