// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a person is asked to approve, and with what sign-in
//! (`gnap/gnap_approval.ts`): the digest of what was shown, the
//! authentication level it needs, and a grant waiting for a resource owner
//! who was not there when it was asked for.

use std::future::Future;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use crate::js;
use crate::refusal::Refusal;
use crate::request::interact_acr_demand;
use crate::store::{digest, list, Grant, Store, StorePorts, PENDING};

/// The settings of a resource owner's approval on the portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalSettings {
    /// `gnap.ownerApproval`.
    pub offered: bool,
    /// `gnap.ownerApprovalLifetimeS`.
    pub lifetime_s: i64,
    /// `gnap.ownerApprovalMaxPending`.
    pub max_pending: i64,
    /// `gnap.continueWaitS`.
    pub continue_wait_s: i64,
    /// `gnap.maxPolls`.
    pub max_polls: i64,
}

impl ApprovalSettings {
    fn lifetime(&self) -> i64 {
        if self.lifetime_s > 0 {
            self.lifetime_s
        } else {
            600
        }
    }
}

/// What a sign-in screen has to ask for to meet a level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Screen {
    pub force_mfa: bool,
    pub force_key: bool,
}

/// What the rules here need of the service.
pub trait ApprovalPorts: Send + Sync {
    fn approval_settings(&self) -> ApprovalSettings;
    /// `stepUp.meets(acr, session)`: whether a session's `acr` and `amr`
    /// meet a level.
    fn level_met(&self, acr: &str, session: &Json) -> bool;
    /// `stepUp.screenDemandFor([acr])`.
    fn screen_for(&self, acr: &str) -> Screen;
    /// Whether the directory knows the person.
    fn person_known(&self, username: &str) -> bool;
    /// Whether the person's portal is served by this cell; `true` where
    /// there is one cell.
    fn owner_is_here(
        &self,
        username: &str,
    ) -> impl Future<Output = bool> + Send;
    /// Tell them a request waits for them: the grant, its client, the
    /// rights as a sentence and the minutes left.
    fn notify_owner(
        &self,
        username: &str,
        grant: &str,
        client: &str,
        rights: &str,
        minutes: i64,
    ) -> Result<(), String>;
}

/// Whether a session is enough, and what to ask for when it is not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Assessed {
    pub met: bool,
    pub missing: Vec<String>,
    /// The missing levels, the strongest first.
    pub ask: Vec<String>,
    pub force_mfa: bool,
    pub force_key: bool,
    pub phishing_class: &'static str,
    /// The phishing resistance `interact.acr` asks for is what is missing.
    pub eap_unmet: bool,
}

/// `JSON.stringify` of what is shown, each object's members in order.
fn sorted(value: &Json) -> Json {
    match value {
        Json::Array(list) => list.iter().map(sorted).collect(),
        Json::Object(map) => {
            let mut names: Vec<&String> = map.keys().collect();
            names.sort_by(|a, b| js::compare(a, b));
            Json::Object(
                names
                    .into_iter()
                    .map(|name| (name.clone(), sorted(&map[name])))
                    .collect::<Map<_, _>>(),
            )
        }
        other => other.clone(),
    }
}

/// `interact.acr` as the request carries it.
// A hot path, one lookup: no span.
pub fn interact_acr(grant: &Json) -> Option<&Json> {
    grant["request"]["interact"].get("acr")
}

/// `requiredAcr()`: the levels a grant needs, or those of the ticked rights.
#[tracing::instrument(level = "debug", skip_all)]
pub fn required_acr(grant: &Json, ticked: Option<&[String]>) -> Vec<String> {
    let requirement = &grant["requirement"];
    let mut out: Vec<String> = Vec::new();
    match ticked {
        None => {
            out = list(&requirement["acr"]).iter().map(js::string).collect()
        }
        Some(ticked) => {
            for one in ticked {
                for acr in list(&requirement["byRight"][one.as_str()]) {
                    let acr = js::string(acr);
                    if !out.contains(&acr) {
                        out.push(acr);
                    }
                }
            }
        }
    }
    out
}

/// `rightsSentence()`: the rights asked for, in a line.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rights_sentence(grant: &Grant) -> String {
    let mut names: Vec<String> = Vec::new();
    for right in grant.asked().iter().flat_map(|t| list(&t["access"])) {
        let actions = list(&right["actions"]);
        let name = match right {
            Json::String(reference) => reference.clone(),
            _ if actions.is_empty() => js::or_empty(right.get("type")),
            _ => format!(
                "{} ({})",
                js::or_empty(right.get("type")),
                actions
                    .iter()
                    .map(js::string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    js::slice(&names.join("; "), 300).to_string()
}

/// The rules over the service's ports.
pub struct Approval<'a, P> {
    ports: &'a P,
    store: Store<'a, P>,
}

impl<'a, P: ApprovalPorts + StorePorts> Approval<'a, P> {
    /// The rules over these ports.
    // A hot path that only borrows its argument: no span.
    pub fn new(ports: &'a P) -> Self {
        Approval {
            ports,
            store: Store::new(ports),
        }
    }

    /// `shownDigest()`: everything the approval page shows of a grant, so an
    /// answer to a page that has changed since is told from one that has
    /// not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn shown_digest(&self, grant: &Grant) -> String {
        let references: Json = grant
            .asked()
            .iter()
            .map(|token| {
                list(&token["access"])
                    .iter()
                    .map(|right| {
                        right
                            .as_str()
                            .and_then(|r| self.store.resource(r))
                            .map_or(Json::Null, |row| {
                                json!([row["rsIdentifier"], row["access"]])
                            })
                    })
                    .collect::<Json>()
            })
            .collect();
        let mut shown = Map::new();
        let mut put = |name: &str, value: Option<&Json>| {
            if let Some(value) = value {
                shown.insert(name.to_string(), value.clone());
            }
        };
        let text = |v: &Json| json!(js::or_empty(Some(v)));
        put("page", Some(&text(&grant["interaction"]["approvalId"])));
        put("owner", Some(&text(&grant["ownerApproval"]["id"])));
        let client = &grant["client"];
        put("client", client.get("identifier"));
        put("classId", client.get("classId"));
        put("display", client.get("display"));
        put("tokens", Some(&Json::Array(grant.asked().to_vec())));
        put("references", Some(&references));
        put("subject", grant["request"].get("subject"));
        put("narrowed", grant.get("narrowed"));
        digest(&js::stringify(&sorted(&Json::Object(shown))))
    }

    fn strongest_first(&self, acrs: &[String]) -> Vec<String> {
        let score = |one: &String| {
            let session = json!({ "acr": one });
            acrs.iter()
                .filter(|other| self.ports.level_met(other, &session))
                .count()
        };
        let mut out = acrs.to_vec();
        out.sort_by_key(|one| std::cmp::Reverse(score(one)));
        out
    }

    /// `assess()`: a session against the levels a grant needs and the
    /// phishing resistance `interact.acr` asks for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assess(
        &self,
        acrs: &[String],
        session: &Json,
        interact_acr: Option<&Json>,
    ) -> Assessed {
        let demand = interact_acr_demand(interact_acr);
        let mut missing: Vec<String> = acrs
            .iter()
            .filter(|a| !a.is_empty() && !self.ports.level_met(a, session))
            .cloned()
            .collect();
        let floor = floor_of(demand.phishing_class);
        let eap_met = !demand.eap || self.ports.level_met(floor, session);
        if !eap_met && !missing.iter().any(|one| one == floor) {
            missing.push(floor.to_string());
        }
        if missing.is_empty() {
            return Assessed {
                met: true,
                ..Assessed::default()
            };
        }
        let mut out = Assessed {
            force_key: demand.eap,
            ask: self.strongest_first(&missing),
            phishing_class: if demand.eap {
                demand.phishing_class
            } else {
                ""
            },
            eap_unmet: !eap_met,
            ..Assessed::default()
        };
        for one in &missing {
            let screen = self.ports.screen_for(one);
            out.force_mfa |= screen.force_mfa;
            out.force_key |= screen.force_key;
        }
        out.missing = missing;
        out
    }

    /// `acrForPortal()`.
    fn portal_acr(&self, grant: &Grant) -> Vec<String> {
        let mut out = required_acr(grant, None);
        let demand = interact_acr_demand(interact_acr(grant));
        let floor = floor_of(demand.phishing_class);
        if demand.eap && !out.iter().any(|one| one == floor) {
            out.push(floor.to_string());
        }
        out
    }

    /// `available()`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn available(&self) -> bool {
        self.ports.approval_settings().offered
    }

    /// Whether a grant waits for its resource owner's answer.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn waiting(&self, grant: &Grant) -> bool {
        let owner = &grant["ownerApproval"];
        js::truthy(owner)
            && !js::truthy(&owner["answered"])
            && grant.state() == PENDING
            && !js::truthy(&grant["decision"])
            && js::number_or_zero(owner.get("expiresAt"))
                >= self.ports.now() as f64
    }

    /// `waitFor()`: how long a client waits between two questions, so that
    /// its polls last as long as the owner has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn wait_for(&self, grant: &Grant) -> Option<i64> {
        let owner = &grant["ownerApproval"];
        if !js::truthy(owner) || js::truthy(&owner["answered"]) {
            return None;
        }
        let settings = self.ports.approval_settings();
        let polls = match settings.max_polls {
            0 => 60,
            n => n,
        };
        let between = (polls - 1).max(1);
        let stretched = (settings.lifetime() + between - 1) / between;
        Some(settings.continue_wait_s.max(0).max(stretched))
    }

    /// `queue()`: ask the resource owner on their portal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn queue(
        &self,
        grant: &mut Grant,
        username: &str,
        requested_by: &str,
        via: &str,
    ) -> Result<(), Refusal> {
        if !self.ports.person_known(username) {
            return Err(Refusal::new(
                codes::STS_GNAP_0901,
                "the user the request names is not known to this \
                 authorization server (RFC 9635 section 2.4).",
            )
            .answered("unknown_user")
            .status(400));
        }
        let settings = self.ports.approval_settings();
        let max = match settings.max_pending {
            0 => 5,
            n => n,
        };
        let held = self
            .store
            .grants()
            .iter()
            .filter(|one| {
                self.waiting(one)
                    && one["ownerApproval"]["username"] == username
            })
            .count();
        if held as i64 >= max {
            return Err(Refusal::new(
                codes::STS_GNAP_0897,
                format!(
                    "the resource owner already has {max} requests waiting \
                     for their approval (gnap.ownerApprovalMaxPending); try \
                     again later (RFC 9635 section 1.4)."
                ),
            )
            .answered("request_denied")
            .status(403));
        }
        if !self.ports.owner_is_here(username).await {
            return Err(Refusal::new(
                codes::STS_GNAP_0898,
                "the resource owner is homed in another cell than the one \
                 holding this client instance, so a request waiting here \
                 could never reach their portal; ask without an instance \
                 identifier, or with interaction.",
            )
            .answered("request_denied")
            .status(403));
        }
        let lifetime = settings.lifetime();
        let now = self.ports.now();
        grant["ownerApproval"] = json!({
            "id": self.store.handle(18),
            "username": username,
            "requestedAt": now,
            "expiresAt": now + lifetime,
            "requestedBy": requested_by,
            "via": via,
            "answered": false,
        });
        grant["userHint"] = json!(username);
        grant["state"] = json!(PENDING);
        grant["expiresAt"] = json!(now + lifetime);
        self.store
            .save(grant, "waiting for its resource owner on the portal");
        let minutes = ((lifetime as f64 / 60.0).round() as i64).max(1);
        if let Err(why) = self.ports.notify_owner(
            username,
            grant.id(),
            grant.client(),
            &rights_sentence(grant),
            minutes,
        ) {
            tracing::warn!(
                code = %codes::STS_GNAP_0900,
                grant = grant.id(),
                why,
                "gnap: the access request notice could not be queued"
            );
        }
        Ok(())
    }

    fn waits_for(&self, grant: &Grant, username: &str) -> bool {
        self.waiting(grant)
            && js::string(&grant["ownerApproval"]["username"]).to_lowercase()
                == username.to_lowercase()
    }

    /// `pendingFor()`: what waits for a person, as their portal shows it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pending_for(&self, username: &str) -> Vec<Json> {
        self.store
            .grants()
            .iter()
            .filter(|grant| self.waits_for(grant, username))
            .map(|grant| {
                let owner = &grant["ownerApproval"];
                let display = &grant["client"]["display"];
                let named = js::or_empty(display.get("name"));
                let subject = &grant["request"]["subject"];
                let asks = |member: &str| !list(&subject[member]).is_empty();
                json!({
                    "id": owner["id"],
                    "client": grant.client(),
                    "display": if named.is_empty() {
                        grant.client().to_string()
                    } else {
                        named
                    },
                    "declared": list(&display["declared"])
                        .iter()
                        .any(|one| one == "name"),
                    "tokens": grant["request"]["tokens"],
                    "subject": asks("subIdFormats")
                        || asks("assertionFormats"),
                    "requestedBy": js::or_empty(owner.get("requestedBy")),
                    "expiresAt": owner["expiresAt"],
                    "acr": self.portal_acr(grant),
                    "narrowed": list(&grant["narrowed"]),
                    "shown": self.shown_digest(grant),
                })
            })
            .collect()
    }

    /// `find()`: a request waiting for this person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn find(&self, username: &str, id: &str) -> Option<Grant> {
        if id.is_empty() {
            return None;
        }
        self.store.grants().into_iter().find(|grant| {
            grant["ownerApproval"]["id"] == id
                && self.waits_for(grant, username)
        })
    }
}

fn floor_of(class: &str) -> &'static str {
    if class == "phrh" {
        "phrh"
    } else {
        "phr"
    }
}
