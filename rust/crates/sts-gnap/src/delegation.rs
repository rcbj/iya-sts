// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who may be given a token for somebody else (`gnap/gnap_delegation.ts`):
//! a trusted client for the person its assertion names, and a resource
//! server deriving a token from the one it was handed (RFC 9767 section 4).

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};

use crate::access::{self, Actor};
use crate::application::Application;
use crate::refusal::Refusal;

/// Which act is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Impersonation,
    Derivation,
}

impl Act {
    /// The kind of the delegation register's row.
    pub const fn row_type(self) -> &'static str {
        match self {
            Act::Impersonation => "gnap-impersonation",
            Act::Derivation => "gnap-derivation",
        }
    }

    /// The semantics the policy is asked for.
    pub const fn requested(self) -> &'static str {
        match self {
            Act::Impersonation => "impersonation",
            Act::Derivation => "delegation",
        }
    }

    /// The code of a refusal, by the rule that refused.
    fn code(self, rule: &str) -> ErrorCode {
        let of = |impersonation, derivation| match self {
            Act::Impersonation => impersonation,
            Act::Derivation => derivation,
        };
        match rule {
            "relationship"
            | "target"
            | "intermediary"
            | "unregistered-target"
            | "no-target"
            | "targets" => of(codes::STS_GNAP_0770, codes::STS_GNAP_0776),
            "subject" => of(codes::STS_GNAP_0771, codes::STS_GNAP_0777),
            "semantics" => of(codes::STS_GNAP_0772, codes::STS_GNAP_0778),
            "authority" => of(codes::STS_GNAP_0773, codes::STS_GNAP_0779),
            "may-act" => of(codes::STS_GNAP_0774, codes::STS_GNAP_0780),
            _ => of(codes::STS_GNAP_0775, codes::STS_GNAP_0781),
        }
    }
}

/// An act somebody asks for.
#[derive(Debug, Clone)]
pub struct ActQuestion {
    pub act: Act,
    pub actor: Application,
    pub subject: String,
    pub targets: Vec<String>,
    /// The `may_act` claim of the assertion, when it is an object.
    pub may_act: Option<Json>,
    /// The formats of the assertions presented.
    pub format: String,
    /// What was presented: its kind, identifier and a note.
    pub consumed: (String, String, String),
    pub grant: String,
}

/// The names an actor goes by in a `may_act` claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorNames {
    pub sub: String,
    pub aliases: Vec<String>,
}

/// One question to the delegation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub requested: &'static str,
    pub actor: String,
    pub subject: String,
    /// The application the presented token was for, in a derivation.
    pub source: Option<String>,
    pub target: String,
    pub may_act_present: bool,
    pub may_act_names_actor: bool,
}

/// What the policy answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    /// Whether a refusal stands, or is only observed.
    pub enforced: bool,
    /// The rule that refused.
    pub refusal: String,
    pub why: String,
    /// What authorized it, as the register says it (`rowText()`).
    pub authorized_by: String,
}

/// A decision about one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    pub target: String,
    pub decision: Decision,
}

/// A row of the delegation register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActRow {
    pub kind: &'static str,
    pub issued: bool,
    pub subject: String,
    pub subject_is: String,
    pub actor: String,
    pub actor_is: &'static str,
    pub target: String,
    pub target_is: &'static str,
    pub authorized_by: String,
    pub reason: String,
    pub consumed: (String, String, String),
    /// The tokens issued: their `jti` and a note.
    pub produced: Vec<(String, String)>,
    pub note: String,
}

/// The delegation policy and its register.
pub trait DelegationPorts: Send + Sync {
    /// `delegationPolicy.decide()`, for the protocol `GNAP` and a target
    /// that is an audience.
    fn decide(&self, asked: &Asked) -> Decision;
    /// `delegationPolicy.mayActNames()`.
    fn may_act_names(&self, may_act: &Json, actor: &ActorNames) -> bool;
    /// `delegations.record()`.
    fn record(&self, row: &ActRow);
    /// `gnap.maxDerivationDepth`.
    fn max_depth(&self) -> i64;
}

/// `actorNames()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn actor_names(app: &Application) -> ActorNames {
    let mut aliases: Vec<String> = Vec::new();
    let mut names = app.values("oauthClientId");
    names.push(app.identifier.clone());
    for one in names {
        for name in [one.clone(), format!("urn:sts:client:{one}")] {
            if name != app.identifier && !aliases.contains(&name) {
                aliases.push(name);
            }
        }
    }
    ActorNames {
        sub: app.identifier.clone(),
        aliases,
    }
}

/// Every target's decision, and the refusal when one of them stands.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub decided: Vec<Decided>,
    pub refused: Option<Refusal>,
}

/// `decide(question)`: ask the policy about each target, stopping at the
/// first refusal that stands.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decide(ports: &impl DelegationPorts, q: &ActQuestion) -> Outcome {
    let actor = &q.actor.identifier;
    let mut targets: Vec<String> = Vec::new();
    for one in &q.targets {
        if !one.is_empty() && !targets.contains(one) {
            targets.push(one.clone());
        }
    }
    if targets.is_empty() {
        targets.push(actor.clone());
    }
    let may_act = q.may_act.as_ref().filter(|m| m.is_object() || m.is_array());
    let names_actor =
        may_act.is_some_and(|m| ports.may_act_names(m, &actor_names(&q.actor)));
    let mut decided = Vec::new();
    for target in targets {
        let decision = ports.decide(&Asked {
            requested: q.act.requested(),
            actor: actor.clone(),
            subject: q.subject.clone(),
            source: (q.act == Act::Derivation).then(|| actor.clone()),
            target: target.clone(),
            may_act_present: may_act.is_some(),
            may_act_names_actor: names_actor,
        });
        let stands = !decision.allowed && decision.enforced;
        let refused = stands.then(|| {
            let what = match q.act {
                Act::Impersonation => {
                    "this client tokens for the person its assertion names"
                }
                Act::Derivation => "this derivation",
            };
            Refusal::new(
                q.act.code(&decision.refusal),
                format!(
                    "the delegation policy refused {what}: {}",
                    decision.why
                ),
            )
            .answered("request_denied")
            .status(403)
        });
        decided.push(Decided { target, decision });
        if refused.is_some() {
            return Outcome { decided, refused };
        }
    }
    Outcome {
        decided,
        refused: None,
    }
}

/// `record()`: the register's row for each target. `produced` is the `jti`
/// of each token issued, or `None` when the act was refused.
#[tracing::instrument(level = "debug", skip_all)]
pub fn record(
    ports: &impl DelegationPorts,
    q: &ActQuestion,
    decided: &[Decided],
    produced: Option<&[String]>,
) {
    let actor = &q.actor.identifier;
    let person = q.act == Act::Impersonation;
    for one in decided {
        if produced.is_none() && one.decision.allowed {
            continue;
        }
        let format = if q.format.is_empty() {
            "user"
        } else {
            &q.format
        };
        let itself = one.target == *actor;
        ports.record(&ActRow {
            kind: q.act.row_type(),
            issued: produced.is_some(),
            subject: q.subject.clone(),
            subject_is: if person {
                format!("the person the verified {format} assertion names")
            } else {
                "the subject of the token the resource server was handed"
                    .to_string()
            },
            actor: actor.clone(),
            actor_is: if person {
                "the client, trusted to skip interaction"
            } else {
                "the resource server deriving a token"
            },
            target: one.target.clone(),
            target_is: match (person, itself) {
                (true, true) => {
                    "the client itself: the rights asked for name no \
                     resource server"
                }
                (false, true) => {
                    "the deriving resource server itself: a narrower token \
                     for its own use"
                }
                (true, false) => {
                    "the resource server the requested rights resolve to"
                }
                (false, false) => "the downstream resource server",
            },
            authorized_by: one.decision.authorized_by.clone(),
            reason: if produced.is_some() {
                String::new()
            } else {
                one.decision.why.clone()
            },
            consumed: q.consumed.clone(),
            produced: produced
                .unwrap_or_default()
                .iter()
                .map(|jti| {
                    let note = if person {
                        "a GNAP access token about the person, naming no \
                         actor"
                            .to_string()
                    } else {
                        format!(
                            "a GNAP access token whose act chain names \
                             \"{actor}\""
                        )
                    };
                    (jti.clone(), note)
                })
                .collect(),
            note: format!("GNAP grant {}", q.grant),
        });
    }
}

/// `derivationWidens()`: the first right asked for that neither the
/// original covers nor its type may be derived from.
#[tracing::instrument(level = "debug", skip_all)]
pub fn derivation_widens<'r>(
    rights: &crate::rights::Rights,
    original: &[Json],
    requested: &'r [Json],
) -> Option<&'r Json> {
    requested.iter().find(|right| {
        !access::covers(original, std::slice::from_ref(*right))
            && rights.derivable(original, right).is_none()
    })
}

/// `actorChainFor()`: the `act` claim of a derived token.
#[tracing::instrument(level = "debug", skip_all)]
pub fn actor_chain_for(
    max_depth: i64,
    resource_server: &str,
    original_act: Option<&Json>,
    original_client: &str,
    issuer: &str,
) -> Result<Json, Refusal> {
    let entry = |identifier: &str| Actor {
        sub: format!("urn:sts:client:{identifier}"),
        iss: Some(issuer.to_string()),
    };
    let prior = access::actor_chain(original_act).ok_or_else(|| {
        // A chain nobody can read is one whose depth nobody knows.
        Refusal::new(
            codes::STS_GNAP_0782,
            "the token's act chain cannot be read, so it cannot be derived \
             from (RFC 9767 section 4).",
        )
        .answered("request_denied")
        .status(403)
    })?;
    let before = prior.len().saturating_sub(1);
    let max = max_depth.max(1);
    if before as i64 + 1 > max {
        return Err(Refusal::new(
            codes::STS_GNAP_0782,
            format!(
                "the token was itself derived {before} time(s), and a token \
                 may be derived at most {max} time(s) \
                 (gnap.maxDerivationDepth; RFC 9767 section 4)."
            ),
        )
        .answered("request_denied")
        .status(403));
    }
    let mut chain = vec![entry(resource_server)];
    if !prior.is_empty() {
        chain.extend(prior);
    } else if !original_client.is_empty() && original_client != resource_server
    {
        chain.push(entry(original_client));
    }
    Ok(access::nest_actors(&chain))
}
