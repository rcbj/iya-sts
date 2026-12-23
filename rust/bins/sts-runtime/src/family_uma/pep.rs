// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHETHER ONE SCOPE OF ONE RESOURCE IS PERMITTED (`uma/uma_pep.ts`): the
//! realm's policy, then the owner's document, then, where the resource
//! server enforces fine-grained authorization, its own policy. Each is asked
//! of the shared engine and each may only narrow: the first that does not
//! permit is the answer.
//!
//! **THE OWNER'S DOCUMENT IS EVALUATED BOUNDED**: a person wrote it, so it
//! reaches no other policy and reads of the requesting party only what
//! `uma.requestingPartyAttributes` lists.

use std::sync::{Arc, LazyLock};

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_pdp::store::Snapshot;
use sts_uma::claims::Claims;
use sts_uma::js;
use sts_uma::owner_policy;
use sts_uma::properties::PROTOCOL;
use sts_uma::verdict::{self, Layer, Outcome, Verdict};
use sts_xacml::builder::{
    vocabulary as v, AuthorizationRequest, Fact, UmaFacts, UmaParty,
    UmaResource,
};
use sts_xacml::model::Decision;
use sts_xacml::policy::PolicyNode;
use sts_xacml::request::{Request, Response};

use super::Uma;

const REALM_POLICY: &str = "uma-authorization";

/// Somebody who asks for what is not theirs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Party {
    /// The person's subject.
    pub id: String,
    pub username: String,
    /// How they are known: `pct`, `session` or `claim_token`.
    pub source: &'static str,
    pub issuer: String,
    pub acr: String,
    pub groups: Vec<String>,
}

/// One scope of one resource, asked for by a client for somebody.
pub struct Question<'a> {
    pub resource: &'a Json,
    pub scope: &'a str,
    pub party: Option<&'a Party>,
    pub client: &'a str,
    pub is_client_declared: bool,
    pub claims: &'a Claims,
    pub ticket_age_s: i64,
    pub has_rpt: bool,
    /// `assess`, or `upgrade` for what an older token held.
    pub stage: &'static str,
    /// The console's question of what would be decided: nothing is counted
    /// or recorded of it.
    pub is_dry: bool,
}

/// The whole answer, and each layer's.
pub struct Decided {
    pub verdict: Verdict,
    pub layers: Vec<Verdict>,
}

/// A layer's policy and what it was asked.
struct Asked {
    policy: String,
    answer: Result<Response, (ErrorCode, String)>,
}

// The policy of a realm that stored none under the name in force.
fn built_in() -> Result<&'static PolicyNode, String> {
    static BUILT: LazyLock<Result<PolicyNode, String>> = LazyLock::new(|| {
        sts_pap::templates::build(REALM_POLICY, &json!({}), REALM_POLICY)
    });
    BUILT.as_ref().map_err(Clone::clone)
}

fn not_applicable() -> Response {
    Response {
        decision: Decision::NotApplicable,
        status: sts_xacml::request::Status {
            code: sts_xacml::model::StatusCode::Ok,
            message: None,
            missing: None,
        },
        obligations: Vec::new(),
        advice: Vec::new(),
        policy_identifiers: Vec::new(),
    }
}

/// One request's questions, all of what one owner holds: the realm's
/// policies as they stand, and the owner's document read once.
pub struct Pep<'a> {
    uma: &'a Uma,
    held: Result<Arc<Snapshot>, String>,
    owner: String,
    document: Result<Option<PolicyNode>, ()>,
}

impl<'a> Pep<'a> {
    #[tracing::instrument(level = "debug", skip(uma))]
    pub(super) fn of(uma: &'a Uma, owner: &str) -> Pep<'a> {
        let here = realm::current_id();
        let held = uma.shared.engines.engine.snapshot(&here);
        let row = uma.stores.policy(owner);
        let text = row.map(|row| js::member(&row, "document"));
        let parse = |text: String| {
            sts_xacml::xml::parse_policy(&text).map_err(|e| {
                tracing::debug!("uma: an owner's document: {}", e.message);
            })
        };
        Pep {
            uma,
            held: held.map_err(|why| {
                format!("the policies could not be read: {why:?}")
            }),
            owner: owner.to_string(),
            document: text.filter(|t| !t.is_empty()).map(parse).transpose(),
        }
    }

    /// Whether an application is declared for this protocol.
    fn is_declared(&self, application: &str) -> bool {
        let apps = &self.uma.shared.registers.apps;
        let all = apps.applications_declared_for("uma");
        all.iter().any(|one| one == application)
    }

    // `requestFor()`.
    fn request_for(&self, q: &Question<'_>, layer: Layer) -> Request {
        let said = |name: &str| js::member(q.resource, name);
        let settings = &self.uma.shared.deps.settings;
        let server = said("resourceServer");
        let party = q.party.map_or_else(UmaParty::default, |one| UmaParty {
            id: one.id.clone(),
            kind: Some("user".to_string()),
            known: true,
            is_owner: one.id == said("owner"),
            claim_source: one.source.to_string(),
            claim_issuer: one.issuer.clone(),
            claim_issuer_declared: Some(true),
            acr: one.acr.clone(),
            groups: one.groups.clone(),
        });
        let partial = "uma.partialRpt";
        let facts = UmaFacts {
            realm: realm::current_id(),
            layer: layer.name().to_string(),
            stage: q.stage.to_string(),
            resource: UmaResource {
                id: said("_id"),
                resource_type: said("type"),
                resource_server_declared: self.is_declared(&server),
                resource_server: server.clone(),
                owner: said("owner"),
                owner_kind: said("ownerKind"),
            },
            scope: q.scope.to_string(),
            requesting_party: party,
            client_id: q.client.to_string(),
            client_grant_declared: q.is_client_declared,
            claims: q.claims.clone(),
            ticket_age_s: Some(q.ticket_age_s as f64),
            rpt_presented: q.has_rpt,
            mode: settings.value_of("global.mode").as_str().to_string(),
            settings: [(
                partial.to_string(),
                Some(Fact::Boolean(self.uma.is_on(partial))),
            )]
            .into(),
        };
        let mut built = AuthorizationRequest::default();
        built.uma(&facts);
        if layer == Layer::Fga {
            built.resource(v::FGA_APPLICATION, [server.as_str()]);
            built.environment(v::FGA_STAGE, ["uma"]);
        }
        built.build()
    }

    fn ask_realm(&self, mut request: Request, held: &Snapshot) -> Asked {
        let engine = &self.uma.shared.engines.engine;
        let here = realm::current_id();
        let set = self
            .uma
            .shared
            .deps
            .settings
            .value_of("uma.authorizationPolicy");
        let name = match set.as_str() {
            "" => REALM_POLICY,
            name => name,
        };
        let mut decide = |policy: &PolicyNode| {
            engine
                .decide_policy(&here, policy, &mut request, held)
                .answer
        };
        let Some(row) = held.read(name) else {
            return Asked {
                policy: format!("built-in {REALM_POLICY}"),
                answer: built_in()
                    .map(decide)
                    .map_err(|why| (codes::STS_UMA_0208, why)),
            };
        };
        let answer = if row.enabled {
            engine
                .parsed(&row.document)
                .map(|policy| decide(&policy))
                .map_err(|why| (codes::STS_UMA_0208, why))
        } else {
            Err((
                codes::STS_UMA_0211,
                format!(
                    "the policy \"{name}\" is disabled, and a disabled \
                     policy does not fall back to the built-in one"
                ),
            ))
        };
        Asked {
            policy: name.to_string(),
            answer,
        }
    }

    fn ask_owner(&self, request: &Request) -> Asked {
        let engine = &self.uma.shared.engines.engine;
        let answer = match &self.document {
            Ok(None) => Ok(not_applicable()),
            Ok(Some(policy)) => {
                let listed = self.party_attributes();
                let here = realm::current_id();
                Ok(engine.evaluate_bounded(&here, policy, request, &listed))
            }
            Err(()) => Err((
                codes::STS_UMA_0213,
                "the owner's document does not parse".to_string(),
            )),
        };
        Asked {
            policy: owner_policy::policy_id(&self.owner),
            answer,
        }
    }

    // What an owner's document may read of a requesting party.
    fn party_attributes(&self) -> Vec<String> {
        let settings = &self.uma.shared.deps.settings;
        let listed = settings.value_of("uma.requestingPartyAttributes");
        listed.as_list().to_vec()
    }

    // The resource server's own policy (`FgaPolicies.resolve()`), whose every
    // fault refuses: what is enforced and cannot be asked permits nothing.
    fn ask_server(
        &self,
        server: &str,
        mut request: Request,
        held: &Snapshot,
    ) -> Asked {
        let state = self.uma.shared.registers.apps.fga_state_of(server);
        let name = js::member(&state, "policy");
        let row = held.read(&name).filter(|_| !name.is_empty());
        let is_its_own = row.is_some_and(|row| {
            row.application.as_deref() == Some(server)
                && row.orphaned_at.as_deref().unwrap_or("").is_empty()
        });
        let engine = &self.uma.shared.engines.engine;
        let found = match row {
            _ if state["known"] != true => Err(codes::STS_FGA_0009),
            _ if name.is_empty() => Err(codes::STS_FGA_0003),
            None => Err(codes::STS_FGA_0004),
            Some(_) if !is_its_own => Err(codes::STS_FGA_0005),
            Some(row) if !row.enabled => Err(codes::STS_FGA_0006),
            Some(row) => engine.parsed(&row.document).map_err(|why| {
                tracing::warn!(
                    "{}fga: the policy \"{name}\" of \"{server}\" does not \
                     parse: {why}",
                    tag(codes::STS_FGA_0007)
                );
                codes::STS_FGA_0007
            }),
        };
        let here = realm::current_id();
        let answer = found
            .map(|policy| {
                engine
                    .decide_policy(&here, &policy, &mut request, held)
                    .answer
            })
            .map_err(|code| {
                (
                    code,
                    "the resource server's fine-grained policy cannot be used"
                        .to_string(),
                )
            });
        Asked {
            policy: name,
            answer,
        }
    }

    // `ask()`: one layer, recorded.
    fn ask(&self, q: &Question<'_>, layer: Layer, held: &Snapshot) -> Verdict {
        let request = self.request_for(q, layer);
        let asked = match layer {
            Layer::Owner => self.ask_owner(&request),
            Layer::Fga => {
                let server = js::member(q.resource, "resourceServer");
                self.ask_server(&server, request, held)
            }
            Layer::Realm | Layer::Protocol => self.ask_realm(request, held),
        };
        let mut said = match &asked.answer {
            Ok(answer) => verdict::read(answer, layer),
            Err((code, why)) => Verdict::fault(layer, *code, why.clone()),
        };
        said.policy = asked.policy;
        if let Ok(answer) = &asked.answer {
            said.decision = answer.decision.external().as_str().to_string();
        }
        if !q.is_dry {
            self.record(q, &said);
        }
        said
    }

    fn record(&self, q: &Question<'_>, said: &Verdict) {
        let of = |name: &str| js::member(q.resource, name);
        let layer = said.layer.name();
        let (did, outcome) = match said.outcome {
            Outcome::Permit => ("permitted", "success"),
            Outcome::Need => ("needs claims for", "refused"),
            Outcome::Fault => ("could not decide", "error"),
            Outcome::Refuse => ("refused", "refused"),
        };
        let shown: String = q.scope.chars().take(200).collect();
        let policy = match said.policy.as_str() {
            "" => String::new(),
            name => format!(", policy \"{name}\""),
        };
        let decision = match said.decision.as_str() {
            "" => String::new(),
            said => format!(" (XACML {said})"),
        };
        let code = said.code.map(|code| code.to_string());
        let code = code.unwrap_or_default();
        let party = q.party.cloned().unwrap_or_default();
        self.uma.audit(json!({
            "action": "uma.decision", "protocol": PROTOCOL,
            "actor": q.client, "target": of("_id"), "outcome": outcome,
            "errorCode": code,
            "summary": format!(
                "The UMA {layer} layer {did} the scope \"{shown}\" of the \
                 resource {}{policy}{decision}.",
                of("_id")
            ),
            "detail": {
                "layer": layer, "policy": said.policy, "resource": of("_id"),
                "resourceType": of("type"),
                "resourceServer": of("resourceServer"), "scope": q.scope,
                "client": q.client, "requestingParty": party.id,
                "claimSource": party.source, "stage": q.stage,
                "decision": said.decision, "outcome": said.outcome.name(),
                "approval": said.approval, "code": code,
            },
        }));
        let asker = match said.layer {
            Layer::Fga => "fga",
            _ => "uma",
        };
        self.uma.shared.deps.watch.monitor.record(
            &realm::current_id(),
            asker,
            &said.decision,
            said.outcome == Outcome::Permit,
        );
    }

    /// `decide()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn decide(&self, q: &Question<'_>) -> Decided {
        let held = match &self.held {
            Ok(held) => held,
            Err(why) => {
                let code = codes::STS_UMA_0208;
                tracing::error!("{}uma: {why}", tag(code));
                let verdict = Verdict::fault(Layer::Realm, code, why.clone());
                return Decided {
                    layers: vec![verdict.clone()],
                    verdict,
                };
            }
        };
        let server = js::member(q.resource, "resourceServer");
        let mut layers = Vec::new();
        for layer in [Layer::Realm, Layer::Owner, Layer::Fga] {
            if layer == Layer::Fga {
                let state =
                    self.uma.shared.registers.apps.fga_state_of(&server);
                if state["enforced"] != true {
                    break;
                }
            }
            let said = self.ask(q, layer, held);
            let is_over = said.outcome != Outcome::Permit;
            layers.push(said.clone());
            if is_over {
                return Decided {
                    verdict: said,
                    layers,
                };
            }
        }
        // The owner's own word stands for all of them: only it asks for an
        // approval.
        let owner = layers.iter().find(|one| one.layer == Layer::Owner);
        let verdict = owner.cloned().unwrap_or_else(|| {
            let why = "the owner's layer was not asked".to_string();
            Verdict::fault(Layer::Owner, codes::STS_UMA_0208, why)
        });
        Decided { verdict, layers }
    }
}
