// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A CLIENT INSTANCE MAY BE GRANTED (`gnap/gnap_rights.ts`): every
//! right a grant request names, put to the issuance policy with the facts
//! about it, at the request and again when its token is minted.
//!
//! The catalogue of access types, the issuance policy, the protected
//! scopes, the resources' owners and the authentication levels are other
//! parts of the service, and arrive through [`RightsPorts`]. A right the
//! policy says nothing of is refused.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};

use crate::access::ARRAY_DIMENSIONS;
use crate::refusal::Refusal;
use crate::{js, limits};

/// When the rights are judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The grant request: a refused right refuses it.
    Request,
    /// The issuance: a refused right is left out of its token.
    Issue,
}

impl Stage {
    /// Its name to the policy.
    // A hot path, one word per question: no span.
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Request => "request",
            Stage::Issue => "issue",
        }
    }
}

/// Which rule of the catalogue a right does not meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nonconformance {
    Definition,
    Location,
    LimitsUndeclared,
    Limits,
    LimitsValue,
}

impl Nonconformance {
    fn code(self) -> ErrorCode {
        match self {
            Nonconformance::Definition | Nonconformance::Location => {
                codes::STS_GNAP_0812
            }
            Nonconformance::LimitsUndeclared => codes::STS_GNAP_0813,
            Nonconformance::Limits => codes::STS_GNAP_0814,
            Nonconformance::LimitsValue => codes::STS_GNAP_0860,
        }
    }
}

/// What the policy says of one right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ruling {
    Grant,
    Narrow,
    Refuse,
}

/// The interaction a right asks for, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Interaction {
    None,
    Skippable,
    Always,
}

impl Interaction {
    /// Its name in the grant record.
    // A hot path, one word per answer: no span.
    pub fn as_str(self) -> &'static str {
        match self {
            Interaction::None => "none",
            Interaction::Skippable => "skippable",
            Interaction::Always => "always",
        }
    }
}

/// The policy's answer about one right.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub ruling: Ruling,
    pub code: Option<ErrorCode>,
    /// What a narrowing takes away, by dimension.
    pub drop: Json,
    pub interaction: Interaction,
    /// The authentication levels it asks for.
    pub acr: Vec<String>,
    pub max_lifetime_s: Option<f64>,
}

/// What the policy is asked (`issuance_gate.checkGnapRights()`).
#[derive(Debug, Clone)]
pub struct Question {
    /// `user` or `application`.
    pub subject_kind: &'static str,
    pub subject: String,
    pub stage: Stage,
    /// The facts about each right, in order.
    pub rights: Vec<Json>,
}

/// A right left out of a token, for the audit log.
#[derive(Debug, Clone)]
pub struct LeftOut {
    pub code: ErrorCode,
    pub client: String,
    /// The right's type, or the reference.
    pub right: String,
    pub summary: String,
    pub why: Option<String>,
    pub approval: String,
    pub acr: String,
}

/// What the rules here read of the service.
pub trait RightsPorts: Send + Sync {
    /// The catalogue's definition of an access type
    /// (`authorization_details.typeOf()`).
    fn type_of(&self, name: &str) -> Option<Json>;
    /// Whether a right is as its definition says
    /// (`authorization_details.conformance()`), with the sentence.
    fn conformance(
        &self,
        right: &Json,
        definition: &Json,
        at: &str,
    ) -> Option<(Nonconformance, String)>;
    /// Which of these types a type may be derived from.
    fn derivable_from(&self, name: &str, types: &[String]) -> Option<String>;
    /// A token's rights and claims as one resource server sees them.
    fn introspection_view(
        &self,
        access: &Json,
        resource_server: &str,
        username: &str,
    ) -> Json;
    /// Whether a name is one of this service's own protected scopes.
    fn is_protected(&self, name: &str) -> bool;
    /// Whether an application declares a protected scope.
    fn declares(&self, application: &str, scope: &str) -> bool;
    /// The configured Shared Signals read and write scopes.
    fn ssf_scopes(&self) -> (String, String);
    /// Whether a resource server registered this reference.
    fn reference_registered(&self, reference: &str) -> bool;
    /// Who owns what a right names (`gnap_ownership.facts()`).
    fn owner_facts(
        &self,
        right: &Json,
        targets: &[String],
        ctx: &Context,
    ) -> Json;
    /// The resource servers a set of rights is for.
    fn targets_of(&self, access: &[Json]) -> Vec<String>;
    /// The token format those rights are minted in.
    fn format_of(&self, access: &[Json], targets: &[String]) -> String;
    /// The issuance policy: one verdict for each right, in order.
    fn judge(&self, question: &Question) -> Vec<Verdict>;
    /// Whether a session's facts meet an authentication level.
    fn meets(&self, acr: &str, session: &Json) -> bool;
    /// The audit row of a right left out of its token.
    fn left_out(&self, what: &LeftOut);
}

/// The application record of a client instance, as the rules read it.
#[derive(Debug, Clone, Default)]
pub struct Client {
    pub identifier: String,
    pub allowed_access: Vec<String>,
    pub class_id: String,
    pub bearer_refused: bool,
}

/// What is known around the rights being judged.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub client: Client,
    /// The person approving, once there is one.
    pub approver: Option<String>,
    /// How it was approved: `pending`, `skipped`, `remembered`…
    pub approval: Option<String>,
    pub session: Option<Json>,
    pub device: Option<Json>,
    pub risk: Option<Json>,
    /// The owners looked up beforehand.
    pub owners: Json,
}

/// What a judgement leaves.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    /// The tokens with the rights they keep, and `maxLifetimeS`.
    pub tokens: Vec<Json>,
    pub narrowed: Vec<Json>,
    pub dropped: Vec<Json>,
    /// `interaction`, `acr`, `always` and `byRight`.
    pub requirement: Json,
}

/// The type of a right, or the reference it is.
fn name_of(right: &Json) -> String {
    match right {
        Json::String(reference) => reference.clone(),
        other => js::or_empty(other.get("type")),
    }
}

fn rights_of(token: &Json) -> &[Json] {
    token["access"].as_array().map_or(&[], Vec::as_slice)
}

fn refusal(code: ErrorCode, why: String) -> Refusal {
    let answer = [
        (codes::STS_GNAP_0111, "invalid_flag"),
        (codes::STS_GNAP_0812, "invalid_request"),
        (codes::STS_GNAP_0813, "invalid_request"),
        (codes::STS_GNAP_0814, "invalid_request"),
        (codes::STS_GNAP_0860, "invalid_request"),
    ]
    .into_iter()
    .find(|one| one.0 == code);
    match answer {
        Some((_, error)) => Refusal::new(code, why).answered(error).status(400),
        None => Refusal::new(code, why)
            .answered("request_denied")
            .status(403),
    }
}

/// An object of the members that are there.
fn object<const N: usize>(members: [(&str, Option<Json>); N]) -> Json {
    Json::Object(
        members
            .into_iter()
            .filter_map(|(name, value)| Some((name.to_string(), value?)))
            .collect::<Map<_, _>>(),
    )
}

/// The rules over the service's ports.
pub struct Rights<'a> {
    ports: &'a dyn RightsPorts,
}

struct Protected {
    any: bool,
    undeclared: Vec<String>,
}

impl<'a> Rights<'a> {
    /// The rules over these ports.
    // A hot path that only borrows its argument: no span.
    pub fn new(ports: &'a dyn RightsPorts) -> Rights<'a> {
        Rights { ports }
    }

    /// `entryOf(right)`: the catalogue's definition of an object's type.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn entry_of(&self, right: &Json) -> Option<Json> {
        self.ports.type_of(right.get("type")?.as_str()?)
    }

    fn built_in(entry: &Json) -> bool {
        js::truthy(&entry["builtIn"])
    }

    /// `conformanceRefusal(tokens)`: the first right that is not as its API
    /// defines it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn conforms(&self, tokens: &[Json]) -> Result<(), Refusal> {
        for (t, token) in tokens.iter().enumerate() {
            for (r, right) in rights_of(token).iter().enumerate() {
                let Some(entry) = self.entry_of(right) else {
                    continue;
                };
                let mut asked = right.clone();
                if Self::built_in(&entry) {
                    if right.get("limits").is_none() {
                        continue;
                    }
                    if let Some(map) = asked.as_object_mut() {
                        map.shift_remove("locations");
                    }
                }
                let index = if tokens.len() > 1 {
                    format!("[{t}]")
                } else {
                    String::new()
                };
                let at = format!("access_token{index}.access[{r}]");
                if let Some((kind, problem)) =
                    self.ports.conformance(&asked, &entry, &at)
                {
                    return Err(refusal(
                        kind.code(),
                        format!(
                            "{problem} (RFC 9635 section 8: an access right \
                             is read as its API defines it)."
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn protected(&self, client: &Client, right: &Json) -> Protected {
        let name = name_of(right);
        let mut wanted = Vec::new();
        if self.ports.is_protected(&name) {
            wanted.push(name);
        } else if !right.is_string() && name == "ssf" {
            let (read, write) = self.ports.ssf_scopes();
            let actions =
                right["actions"].as_array().filter(|list| !list.is_empty());
            let asks = |action: &str| {
                actions.is_none_or(|a| a.iter().any(|one| one == action))
            };
            if asks("read") {
                wanted.push(read);
            }
            if asks("write") {
                wanted.push(write);
            }
        }
        Protected {
            any: !wanted.is_empty(),
            undeclared: wanted
                .into_iter()
                .filter(|one| !self.ports.declares(&client.identifier, one))
                .collect(),
        }
    }

    fn facts(&self, ctx: &Context, right: &Json, token: &Json) -> Json {
        let client = &ctx.client;
        let name = name_of(right);
        let listed = client.allowed_access.contains(&name);
        let guarded = self.protected(client, right);
        let declared = guarded.undeclared.is_empty();
        let approver = ctx.approver.as_deref().unwrap_or("");
        let is_ref = right.is_string();
        let asked = if is_ref {
            json!({
                "id": name, "kind": "reference", "listed": listed,
                "referenceRegistered": self.ports.reference_registered(&name),
                "protected": guarded.any, "protectedDeclared": declared,
            })
        } else {
            let own = |member: &str| right.get(member).cloned();
            object([
                ("id", Some(json!(name))),
                ("kind", Some(json!("object"))),
                ("actions", own("actions")),
                ("locations", own("locations")),
                ("datatypes", own("datatypes")),
                ("identifier", own("identifier")),
                ("privileges", own("privileges")),
                ("listed", Some(json!(listed))),
                ("protected", Some(json!(guarded.any))),
                ("protectedDeclared", Some(json!(declared))),
                ("limits", Some(limit_facts(&right["limits"]))),
            ])
        };
        let owner = if is_ref {
            json!({ "known": false })
        } else {
            let targets = self.ports.targets_of(std::slice::from_ref(right));
            self.ports.owner_facts(right, &targets, ctx)
        };
        let catalogue = match self.entry_of(right) {
            _ if is_ref => json!({}),
            None => json!({ "catalogued": false }),
            Some(entry) => {
                let own = |member: &str| entry.get(member).cloned();
                object([
                    ("catalogued", Some(json!(true))),
                    ("owner", own("identifier")),
                    ("bearer", Some(json!(entry["bearer"].as_bool()))),
                    ("maxLifetimeS", own("maxLifetimeS")),
                    ("acr", own("acr")),
                    ("interaction", own("interaction")),
                    ("consentActions", own("consentActions")),
                    ("derivableFrom", own("derivableFrom")),
                    ("introspectionClaims", own("introspectionClaims")),
                ])
            }
        };
        let session = ctx.session.as_ref().map_or_else(
            || json!({}),
            |s| {
                let acr = &s["acr"];
                let amr = &s["amr"];
                json!({
                    "acr": if js::truthy(acr) { acr.clone() }
                           else { json!("") },
                    "amr": if amr.is_array() { amr.clone() }
                           else { json!([]) },
                })
            },
        );
        let risk = ctx.risk.as_ref().map_or_else(
            || json!({}),
            |r| {
                let signals = &r["signals"];
                object([
                    ("level", r.get("level").cloned()),
                    (
                        "signals",
                        Some(if js::truthy(signals) {
                            signals.clone()
                        } else {
                            json!([])
                        }),
                    ),
                ])
            },
        );
        let device = match &ctx.device {
            Some(d) => {
                let or = |member: &str, other: &str| {
                    Some(&d[member])
                        .filter(|v| js::truthy(v))
                        .cloned()
                        .unwrap_or_else(|| json!(other))
                };
                json!({
                    "recognized": true,
                    "status": or("status", "active"),
                    "compliance": or("compliance", "unknown"),
                    "attestation": or("attestation", "self-asserted"),
                    "ownerMatches": !approver.is_empty()
                        && d["ownerKind"] == "person"
                        && js::or_empty(d.get("ownerName")) == approver,
                })
            }
            None if approver.is_empty() => json!({}),
            None => json!({ "recognized": false }),
        };
        json!({
            "right": asked,
            "owner": owner,
            "catalogue": catalogue,
            "token": token,
            "client": {
                "id": client.identifier,
                "class": client.class_id,
                "hasAllowedAccess": !client.allowed_access.is_empty(),
                "bearerRefused": client.bearer_refused,
            },
            "approver": approver,
            "approval": ctx.approval.as_deref()
                .filter(|a| !a.is_empty()).unwrap_or("pending"),
            "session": session,
            "risk": risk,
            "device": device,
        })
    }

    /// `narrowed(right, drop)`: a right without what a narrowing takes
    /// away, or `None` when nothing would be left of a dimension.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn narrowed(&self, right: &Json, drop: &Json) -> Option<Json> {
        let mut out = right.as_object()?.clone();
        let entry = self.entry_of(right).unwrap_or(Json::Null);
        for dim in ARRAY_DIMENSIONS {
            let off = drop[dim].as_array().map_or(&[][..], |list| list);
            if off.is_empty() {
                continue;
            }
            // A dimension the right leaves open is its type's whole one.
            let whole = if dim == "locations" {
                "identifiers"
            } else {
                dim
            };
            let from =
                right[dim].as_array().or_else(|| entry[whole].as_array())?;
            let left: Vec<Json> = from
                .iter()
                .filter(|one| !off.contains(one))
                .cloned()
                .collect();
            if left.is_empty() {
                return None;
            }
            out.insert(dim.to_string(), Json::Array(left));
        }
        Some(Json::Object(out))
    }

    fn explain(
        &self,
        code: Option<ErrorCode>,
        right: &Json,
        client: &Client,
    ) -> String {
        let name = name_of(right);
        let resource = js::or_empty(right.get("identifier"));
        match code {
            Some(codes::STS_GNAP_0111) => "this client instance may not be \
                 issued bearer tokens (RFC 9635 section 2.1.1)."
                .to_string(),
            Some(codes::STS_GNAP_0719) => format!(
                "the access {} is this service's own protected scope, and \
                 the application \"{}\" does not declare it in its \
                 oauthAllowedScope — an administrator declares it on the \
                 application (POST /admin-api/applications/add).",
                self.protected(client, right)
                    .undeclared
                    .iter()
                    .map(|one| format!("\"{one}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                client.identifier
            ),
            Some(codes::STS_GNAP_0112)
                if right.is_string() && client.allowed_access.is_empty() =>
            {
                format!(
                    "the access reference \"{name}\" names nothing \
                     registered with this authorization server."
                )
            }
            Some(codes::STS_GNAP_0112) => format!(
                "the right \"{name}\" is not one this client instance may \
                 request."
            ),
            Some(codes::STS_GNAP_0810) => format!(
                "the right \"{name}\" is of a type no resource server here \
                 declares (the access-type catalogue, \
                 oauthAuthorizationDetailsType), and in product mode only a \
                 catalogued type is granted."
            ),
            Some(codes::STS_GNAP_0811) => format!(
                "a right of type \"{name}\" may be carried only by a \
                 key-bound token: the resource server that declares the \
                 type refuses a bearer token for it (RFC 9635 section \
                 2.1.1)."
            ),
            Some(codes::STS_GNAP_0861) => format!(
                "the right \"{name}\" names a resource \"{resource}\" whose \
                 owner is not the person this grant is for (RFC 9635 \
                 section 1.4: the resource owner authorizes access to their \
                 own resource)."
            ),
            Some(codes::STS_GNAP_0863) => format!(
                "the right \"{name}\" names a resource \"{resource}\" whose \
                 resource server declares an owner lookup that could not be \
                 answered, so who owns it is not known."
            ),
            Some(codes::STS_GNAP_0817) => format!(
                "the issuance policy narrowed the right \"{name}\" to \
                 nothing it could still grant."
            ),
            other => format!(
                "the issuance policy refused the right \"{name}\"{}.",
                other.map(|c| format!(" ({c})")).unwrap_or_default()
            ),
        }
    }

    /// `judge(tokens, ctx, stage)`: every right of every token, put to the
    /// policy in one question.
    #[tracing::instrument(level = "debug", skip(self, tokens, ctx))]
    pub fn judge(
        &self,
        tokens: &[Json],
        ctx: &Context,
        stage: Stage,
    ) -> Result<Judged, Refusal> {
        let mut rights = Vec::new();
        for token in tokens {
            let access = rights_of(token);
            let targets = self.ports.targets_of(access);
            let about = json!({
                "label": js::or_empty(token.get("label")),
                "bearer": js::truthy(&token["bearer"]),
                "format": self.ports.format_of(access, &targets),
                "targets": targets,
            });
            rights.extend(access.iter().map(|r| self.facts(ctx, r, &about)));
        }
        let nothing = rights.is_empty();
        let approver = ctx.approver.clone().filter(|a| !a.is_empty());
        let verdicts = self.ports.judge(&Question {
            subject_kind: if approver.is_some() {
                "user"
            } else {
                "application"
            },
            subject: approver.unwrap_or_else(|| ctx.client.identifier.clone()),
            stage,
            rights,
        });
        let mut verdicts = verdicts.into_iter();
        let mut sitting = Sitting::default();
        let mut out = Vec::new();
        for (t, token) in tokens.iter().enumerate() {
            let label = Some(js::or_empty(token.get("label")))
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| (t + 1).to_string());
            let mut kept: Vec<Json> = Vec::new();
            let mut cap: Option<f64> = None;
            for right in rights_of(token) {
                // A right nobody ruled on is refused.
                let verdict = verdicts.next().unwrap_or(Verdict {
                    ruling: Ruling::Refuse,
                    code: Some(codes::STS_GNAP_0816),
                    drop: Json::Null,
                    interaction: Interaction::Skippable,
                    acr: Vec::new(),
                    max_lifetime_s: None,
                });
                let Some(result) = self.rule(
                    right,
                    &verdict,
                    ctx,
                    stage,
                    &label,
                    &mut sitting,
                )?
                else {
                    continue;
                };
                if stage == Stage::Issue
                    && self.unmet(right, &verdict, ctx, &label, &mut sitting)
                {
                    continue;
                }
                sitting.interaction =
                    sitting.interaction.max(Some(verdict.interaction));
                if verdict.interaction == Interaction::Always {
                    sitting.always.push(name_json(right));
                }
                for one in &verdict.acr {
                    if !sitting.acr.contains(one) {
                        sitting.acr.push(one.clone());
                    }
                }
                cap = match (cap, verdict.max_lifetime_s) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                if !verdict.acr.is_empty() {
                    sitting.by_right.insert(
                        format!("t{t}r{}", kept.len()),
                        json!(verdict.acr),
                    );
                }
                kept.push(result);
            }
            let mut next = token.clone();
            next["access"] = Json::Array(kept);
            if let Some(cap) = cap {
                next["maxLifetimeS"] = js::num(cap);
            }
            out.push(next);
        }
        let interaction = if nothing {
            Interaction::Skippable
        } else {
            sitting.interaction.unwrap_or(Interaction::None)
        };
        Ok(Judged {
            tokens: out,
            narrowed: sitting.narrowed,
            dropped: sitting.dropped,
            requirement: json!({
                "interaction": interaction.as_str(),
                "acr": sitting.acr,
                "always": sitting.always,
                "byRight": sitting.by_right,
            }),
        })
    }

    /// The right as the policy leaves it: `None` when it is left out, and a
    /// refusal of the whole request at the request.
    fn rule(
        &self,
        right: &Json,
        verdict: &Verdict,
        ctx: &Context,
        stage: Stage,
        label: &str,
        sitting: &mut Sitting,
    ) -> Result<Option<Json>, Refusal> {
        let code = match verdict.ruling {
            Ruling::Grant => return Ok(Some(right.clone())),
            Ruling::Refuse => verdict.code,
            Ruling::Narrow => {
                let left = self.narrowed(right, &verdict.drop).filter(|left| {
                    self.entry_of(left).is_none_or(|entry| {
                        Self::built_in(&entry)
                            || self
                                .ports
                                .conformance(left, &entry, "the narrowed right")
                                .is_none()
                    })
                });
                if let Some(left) = left {
                    sitting.narrowed.push(json!({
                        "token": label,
                        "type": name_json(right),
                        "before": right,
                        "after": left,
                        "code": code_text(verdict.code),
                    }));
                    return Ok(Some(left));
                }
                Some(codes::STS_GNAP_0817)
            }
        };
        let why = self.explain(code, right, &ctx.client);
        let recorded = code.unwrap_or(codes::STS_GNAP_0816);
        if stage == Stage::Request {
            return Err(refusal(recorded, why));
        }
        sitting.dropped.push(json!({
            "token": label, "right": right, "code": code_text(code),
        }));
        self.ports.left_out(&LeftOut {
            code: recorded,
            client: ctx.client.identifier.clone(),
            right: name_of(right),
            summary: "The issuance policy refused a GNAP access right at \
                      issuance; it was left out of its token"
                .to_string(),
            why: Some(why),
            approval: String::new(),
            acr: String::new(),
        });
        Ok(None)
    }

    /// Whether the approval does not meet what the right asks at issuance,
    /// which leaves it out.
    fn unmet(
        &self,
        right: &Json,
        verdict: &Verdict,
        ctx: &Context,
        label: &str,
        sitting: &mut Sitting,
    ) -> bool {
        let approval = ctx.approval.as_deref().unwrap_or("");
        let session = ctx.session.clone().unwrap_or_else(|| json!({}));
        let missing = self.unmet_acr(&verdict.acr, &session);
        let (code, why) = if verdict.interaction == Interaction::Always
            && ["skipped", "remembered"].contains(&approval)
        {
            (
                codes::STS_GNAP_0890,
                format!(
                    "its type requires its resource owner to approve it on \
                     the page, and this approval was {approval}"
                ),
            )
        } else if !missing.is_empty() {
            let acr = js::or_empty(session.get("acr"));
            (
                codes::STS_GNAP_0891,
                format!(
                    "its type requires authentication level {}, which the \
                     approving session ({}) does not meet",
                    missing.join(" "),
                    if acr.is_empty() { "none" } else { &acr }
                ),
            )
        } else {
            return false;
        };
        sitting.dropped.push(json!({
            "token": label, "right": right, "code": code.as_str(),
        }));
        self.ports.left_out(&LeftOut {
            code,
            client: ctx.client.identifier.clone(),
            right: name_of(right),
            summary: format!(
                "A GNAP access right was left out of its token: {why}"
            ),
            why: None,
            approval: approval.to_string(),
            acr: verdict.acr.join(" "),
        });
        true
    }

    /// `unmetAcr(acrs, session)`: the levels a session does not meet.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn unmet_acr(&self, acrs: &[String], session: &Json) -> Vec<String> {
        acrs.iter()
            .filter(|one| !one.is_empty() && !self.ports.meets(one, session))
            .cloned()
            .collect()
    }

    /// `ownersOf(access)`: the resource servers whose types are named.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn owners_of(&self, access: &[Json]) -> Vec<String> {
        let mut out = Vec::new();
        for right in access {
            let owner = self
                .entry_of(right)
                .map(|entry| js::or_empty(entry.get("identifier")))
                .unwrap_or_default();
            if !owner.is_empty() && !out.contains(&owner) {
                out.push(owner);
            }
        }
        out
    }

    /// `derivable(original, right)`: the original type a right is derived
    /// from, when its definition allows one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn derivable(&self, original: &[Json], right: &Json) -> Option<String> {
        let name = right.get("type")?.as_str()?;
        let types: Vec<String> = original
            .iter()
            .filter(|one| one.is_object())
            .map(|one| js::string_of(one.get("type")))
            .collect();
        self.ports
            .derivable_from(name, &types)
            .filter(|from| !from.is_empty())
    }

    /// `introspection(record, rs)`: a token's rights and claims as one
    /// resource server sees them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn introspection(&self, record: &Json, resource_server: &str) -> Json {
        let access = Some(&record["access"])
            .filter(|a| js::truthy(a))
            .cloned()
            .unwrap_or_else(|| json!([]));
        self.ports.introspection_view(
            &access,
            resource_server,
            &js::or_empty(record.get("username")),
        )
    }
}

#[derive(Default)]
struct Sitting {
    narrowed: Vec<Json>,
    dropped: Vec<Json>,
    interaction: Option<Interaction>,
    acr: Vec<String>,
    always: Vec<Json>,
    by_right: Map<String, Json>,
}

fn name_json(right: &Json) -> Json {
    if right.is_string() {
        right.clone()
    } else {
        right["type"].clone()
    }
}

fn code_text(code: Option<ErrorCode>) -> &'static str {
    code.map_or("", ErrorCode::as_str)
}

fn limit_facts(value: &Json) -> Json {
    if !value.is_object() && !value.is_array() {
        return Json::Null;
    }
    let text = |v: &Json| v.as_str().unwrap_or("").to_string();
    let amount = value
        .get("amount")
        .and_then(limits::units)
        .and_then(|units| limits::decimal(units).parse::<f64>().ok());
    let window =
        |end: &str| js::or_empty(value.get("window").and_then(|w| w.get(end)));
    json!({
        "json": js::stringify(value),
        "amount": amount.map(js::num),
        "currency": text(&value["currency"]),
        "count": value["count"].as_f64().map(js::num),
        "receivers": limits::receivers_of(value).unwrap_or_default(),
        "interval": text(&value["interval"]),
        "notBefore": window("notBefore"),
        "notAfter": window("notAfter"),
    })
}

/// `limitsRaised(granted, requested)`: why a requested right asks for more
/// than was granted, if one does.
#[tracing::instrument(level = "debug", skip_all)]
pub fn limits_raised(granted: &[Json], requested: &[Json]) -> Option<String> {
    requested.iter().filter(|r| r.is_object()).find_map(|r| {
        let same: Vec<&Json> = granted
            .iter()
            .filter(|g| {
                g.is_object()
                    && g.get("type") == r.get("type")
                    && (g.get("identifier").is_none()
                        || g.get("identifier") == r.get("identifier"))
            })
            .collect();
        // One granted right that does not raise the limits is enough.
        let mut first = None;
        for g in same {
            let why = limits::raised(Some(g.get("limits")?), r.get("limits"))?;
            first.get_or_insert(why);
        }
        first.map(|why| {
            let identifier = js::or_empty(r.get("identifier"));
            let of = if identifier.is_empty() {
                String::new()
            } else {
                format!(" for \"{identifier}\"")
            };
            format!(
                "the right \"{}\"{of} asks for more than was granted: {why}",
                js::string_of(r.get("type"))
            )
        })
    })
}
