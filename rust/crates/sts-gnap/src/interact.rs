// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The resource owner's side of a grant (`gnap/gnap_interact.ts` and
//! `gnap/gnap_approval.ts`'s `answer()`; RFC 9635 section 4): how an
//! interaction is started, what the approval page asks, and the answer.
//!
//! What stays with the routes: the page itself, its cross-site checks, the
//! limit on user codes tried, and the single-use transaction an act is made
//! with, which [`Grants::answer`] awaits at the place it belongs.

use std::future::Future;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;

use crate::approval::{interact_acr, required_acr, Assessed};
use crate::grants::{Finished, Grants, Selection};
use crate::limits_form::{self, PostedForm, Ticked};
use crate::refusal::Refusal;
use crate::request::{interact_acr_demand, AcrDemand};
use crate::rights::Rights;
use crate::service::{Service, TokenMint};
use crate::store::{list, question_of, Claim, Grant, Once, PENDING};
use crate::{grants, js, limits};

const LIMIT_VALUE_MAX: usize = 256;
const LIMIT_VALUES_MAX: usize = 64;
const DIMENSIONS: [&str; 4] =
    ["actions", "datatypes", "locations", "privileges"];

/// The two ways a browser is sent to start an interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Redirect,
    App,
}

impl Start {
    const fn name(self) -> &'static str {
        match self {
            Start::Redirect => "redirect",
            Start::App => "app",
        }
    }
}

/// What the approval page does next.
#[derive(Debug, Clone, PartialEq)]
pub enum Next {
    /// Load the page itself: something there has to happen first.
    Page,
    /// Nobody is signed in: sign in, with what `interact.acr` asks for.
    SignIn(AcrDemand),
    /// The session is not enough: sign in once more.
    StepUp(Assessed),
    /// Ask.
    Ask,
    /// The request went to its resource owner's portal.
    Sent,
    /// It is over, approved or not.
    Over { finished: Finished, approved: bool },
}

/// An answer to the approval page.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Posted {
    pub approve: bool,
    pub ticked: Vec<String>,
    pub subject: bool,
    /// The digest of what the page showed.
    pub shown: String,
    form: Fields,
}

/// The fields of a posted document.
#[derive(Debug, Clone, Default, PartialEq)]
struct Fields(Map<String, Json>);

impl PostedForm for Fields {
    fn value(&self, name: &str) -> Option<String> {
        self.0.get(name)?.as_str().map(str::to_string)
    }

    fn values(&self, name: &str) -> Vec<String> {
        listed(self.0.get(name))
    }
}

/// `listOf()`: one value, or several.
fn listed(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::Array(all)) => all.iter().map(js::string).collect(),
        Some(Json::String(one)) if !one.is_empty() => vec![one.clone()],
        _ => Vec::new(),
    }
}

/// `lim_t<token>r<right>_<member>`.
fn is_limit_field(name: &str) -> bool {
    let digits = |text: &str| {
        (1..=3).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_digit())
    };
    let parts = || {
        let rest = name.strip_prefix("lim_t")?;
        let (at, member) = rest.split_once('_')?;
        let (token, right) = at.split_once('r')?;
        Some(
            digits(token)
                && digits(right)
                && (1..=32).contains(&member.len())
                && member.bytes().all(|b| b.is_ascii_alphabetic()),
        )
    };
    parts().unwrap_or(false)
}

fn is_limit_value(value: &Json) -> bool {
    let short = |one: &Json| {
        one.as_str().is_some_and(|t| js::len(t) <= LIMIT_VALUE_MAX)
    };
    match value {
        Json::Array(all) => {
            all.len() <= LIMIT_VALUES_MAX && all.iter().all(short)
        }
        one => short(one),
    }
}

impl Posted {
    /// Read the document the page posts. Nothing in it that the page does
    /// not send is accepted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(body: &Json) -> Result<Posted, Refusal> {
        let bad = |why: String| Refusal::new(codes::STS_GNAP_0408, why);
        let empty = Map::new();
        let map = body.as_object().unwrap_or(&empty);
        let limit_fields = |name: &&String| name.starts_with("lim_");
        let strange: Vec<&str> = map
            .iter()
            .filter(|(name, value)| {
                limit_fields(name)
                    && !(is_limit_field(name) && is_limit_value(value))
            })
            .map(|(name, _)| js::slice(name, 100))
            .take(3)
            .collect();
        if !strange.is_empty() {
            return Err(bad(format!(
                "A limit control is not one this page draws, or carries \
                 more than a limit can: {}.",
                strange.join(", ")
            )));
        }
        let known = ["action", "subject", "right", "shown"];
        if let Some(name) = map
            .keys()
            .find(|n| !limit_fields(n) && !known.contains(&n.as_str()))
        {
            return Err(bad(format!(
                "\"{}\" is not a member of this answer.",
                js::slice(name, 100)
            )));
        }
        let approve = match map.get("action").and_then(Json::as_str) {
            Some("allow") => true,
            Some("deny") => false,
            _ => {
                return Err(bad(
                    "action must be \"allow\" or \"deny\".".to_string()
                ))
            }
        };
        let subject = match map.get("subject") {
            None => false,
            Some(Json::String(text)) if text.is_empty() => false,
            Some(Json::String(text)) if text == "yes" => true,
            Some(_) => {
                return Err(bad(
                    "subject must be \"yes\" or left out.".to_string()
                ))
            }
        };
        let shown = match map.get("shown") {
            None => String::new(),
            Some(Json::String(text)) => text.clone(),
            Some(_) => return Err(bad("shown must be text.".to_string())),
        };
        Ok(Posted {
            approve,
            ticked: listed(map.get("right")),
            subject,
            shown,
            form: Fields(map.clone()),
        })
    }
}

/// What a person's portal sends (`Approval.answer()`).
pub struct PortalAnswer<'p> {
    pub approve: bool,
    pub ticked: &'p [String],
    pub subject: bool,
    pub shown: &'p str,
    /// The limits as lowered, where the page offered to.
    pub form: Option<&'p dyn PostedForm>,
}

/// What came of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalAnswered {
    Recorded {
        approved: bool,
        client: String,
    },
    /// The session is not enough: sign in with one of these, then approve.
    StepUp {
        ask: Vec<String>,
        refusal: Refusal,
    },
}

fn changed() -> Refusal {
    Refusal::new(
        codes::STS_GNAP_0912,
        "This request changed after it was shown to you, so your answer was \
         not recorded. Read what it asks for now, and answer again.",
    )
    .status(409)
}

fn answered_already(code: sts_core::errors::ErrorCode) -> Refusal {
    Refusal::new(
        code,
        "An answer to this request has already been recorded — on this page \
         in another tab, or by a second submission of it. It is answered \
         once.",
    )
}

fn link_used(code: sts_core::errors::ErrorCode) -> Refusal {
    Refusal::new(
        code,
        "Each interaction link works once (RFC 9635 section 4).",
    )
}

fn unknown_code(code: sts_core::errors::ErrorCode) -> Refusal {
    Refusal::new(code, "That code is not recognised, or it has expired.")
}

fn truths(of: &Json, name: &str) -> String {
    js::or_empty(of.get(name))
}

impl<S: Service, M: TokenMint> Grants<'_, S, M> {
    fn until(&self, asked: &Json) -> i64 {
        js::number_or_zero(asked.get("expiresAt")) as i64 - self.service.now()
    }

    /// `activeForInteraction()`.
    fn is_active_for(&self, grant: &Grant) -> bool {
        let interaction = &grant["interaction"];
        grant.state() == PENDING
            && js::truthy(interaction)
            && !js::truthy(&interaction["decided"])
            && self.until(interaction) >= 0
    }

    // -- starting ------------------------------------------------------------

    /// A browser followed an interaction link (sections 4.1.1 and 4.1.4).
    /// What is answered is the approval page's identifier.
    #[tracing::instrument(level = "debug", skip(self, id))]
    pub async fn start_by(
        &self,
        how: Start,
        id: &str,
    ) -> Result<String, Refusal> {
        let mode = how.name();
        let key = format!("{mode}:{id}");
        let mut grant = self
            .store
            .by_interaction(&key)
            .filter(|grant| self.is_active_for(grant))
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_GNAP_0400,
                    "The link does not belong to a request that is still \
                     waiting for approval — it may have expired, been used \
                     already, or been answered.",
                )
            })?;
        let one = &grant["interaction"]["modes"][mode];
        if !js::truthy(one) || js::truthy(&one["used"]) || one["id"] != id {
            return Err(link_used(codes::STS_GNAP_0401));
        }
        let until = self.until(&grant["interaction"]);
        let claim = self
            .store
            .spend(Once::Interaction, &key, until)
            .await
            .map_err(|spent| link_used(spent.code))?;
        self.service.release_on_rollback(&claim);
        grant["interaction"]["modes"][mode]["used"] = json!(true);
        self.store.drop_interaction(&key);
        Ok(self.started(&mut grant, mode))
    }

    /// A person typed a user code (sections 4.1.2 and 4.1.3).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn start_by_code(&self, typed: &str) -> Result<String, Refusal> {
        const MODES: [&str; 2] = ["user_code", "user_code_uri"];
        let code = grants::normal_code(typed);
        let unknown = || unknown_code(codes::STS_GNAP_0405);
        let mut grant = Some(&code)
            .filter(|code| !code.is_empty())
            .and_then(|code| self.store.by_user_code(code))
            .filter(|grant| self.is_active_for(grant))
            .ok_or_else(unknown)?;
        let modes = &grant["interaction"]["modes"];
        let mode = MODES
            .into_iter()
            .find(|mode| modes[*mode]["code"] == code.as_str())
            .ok_or_else(unknown)?;
        let until = self.until(&grant["interaction"]);
        let claim = self
            .store
            .spend(Once::UserCode, grant.id(), until)
            .await
            .map_err(|spent| unknown_code(spent.code))?;
        self.service.release_on_rollback(&claim);
        for mode in MODES {
            if js::truthy(&grant["interaction"]["modes"][mode]) {
                grant["interaction"]["modes"][mode]["used"] = json!(true);
            }
        }
        self.store.drop_user_code(&code);
        Ok(self.started(&mut grant, mode))
    }

    fn started(&self, grant: &mut Grant, mode: &str) -> String {
        if !js::truthy(&grant["interaction"]["started"]) {
            grant["interaction"]["started"] = json!(mode);
        }
        self.store
            .save(grant, &format!("interaction started by {mode}"));
        truths(&grant["interaction"], "approvalId")
    }

    // -- the approval page ---------------------------------------------------

    /// `approvalGrant()`: the request an approval page is for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn awaiting(&self, page: &str) -> Result<Grant, Refusal> {
        self.store
            .by_interaction(&format!("approve:{page}"))
            .filter(|grant| {
                self.is_active_for(grant)
                    && js::truthy(&grant["interaction"]["started"])
                    && grant["interaction"]["approvalId"] == page
            })
            .ok_or_else(|| {
                Refusal::new(
                    codes::STS_GNAP_0406,
                    "There is no request waiting for approval at this \
                     address, or it was already answered or has expired.",
                )
            })
    }

    /// `noteAccountFor()`: the account a page was last answered with, where
    /// a browser may hold several.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn note_account(&self, grant: &mut Grant, session: &Json) {
        let id = truths(session, "id");
        if grant["interaction"]["accountSid"] != id.as_str() {
            grant["interaction"]["accountSid"] = json!(id);
            self.store.save(grant, "");
        }
    }

    /// `claimDecision()`: win the right to answer. The grant is read again,
    /// so what is decided is what stands once the answer is this one's.
    async fn win(&self, grant: Grant) -> Result<(Grant, Claim), Refusal> {
        let page = truths(&grant["interaction"], "approvalId");
        let value = format!("{}:{page}", grant.id());
        let until = self.until(&grant["interaction"]);
        match self.store.spend(Once::Decision, &value, until).await {
            Ok(claim) => {
                self.service.release_on_rollback(&claim);
                match self.awaiting(&page) {
                    Ok(now) => Ok((now, claim)),
                    Err(_) => {
                        self.service.release(&claim).await;
                        Err(changed())
                    }
                }
            }
            Err(spent) => {
                let now = if spent.used {
                    self.service
                        .answered(grant.id(), &question_of(&grant))
                        .await
                } else {
                    None
                };
                let now = now.unwrap_or_else(|| (*grant).clone());
                let interaction = &now["interaction"];
                if js::truthy(interaction)
                    && interaction["approvalId"] != page.as_str()
                {
                    return Err(changed());
                }
                Err(answered_already(spent.code))
            }
        }
    }

    async fn over(
        &self,
        claim: &Claim,
        grant: &Grant,
        finished: Result<Finished, Refusal>,
    ) -> Result<Next, Refusal> {
        match finished {
            Ok(finished) => Ok(Next::Over {
                finished,
                approved: js::truthy(&grant["decision"]["approved"]),
            }),
            Err(e) => {
                self.service.release(claim).await;
                Err(e)
            }
        }
    }

    fn assessed(
        &self,
        grant: &Grant,
        session: &Json,
        ticked: Option<&[String]>,
    ) -> Assessed {
        self.approval().assess(
            &required_acr(grant, ticked),
            session,
            interact_acr(grant),
        )
    }

    /// Whether the person here is not the one the request names, who can be
    /// asked instead.
    fn is_for_another(&self, grant: &Grant, session: &Json) -> bool {
        let named = truths(grant, "userHint").to_lowercase();
        !named.is_empty()
            && named != truths(&session["user"], "username").to_lowercase()
            && self.approval().available()
    }

    async fn owned(&self, grant: &Grant, who: &str) -> Result<(), Refusal> {
        self.may_approve(grant, who).await.map_err(|e| {
            Refusal::new(
                codes::STS_GNAP_0862,
                format!(
                    "It asks for access to a resource that is not yours to \
                     give: {} Only its owner can approve it.",
                    e.why
                ),
            )
        })
    }

    /// The sign-in the approval page asked for was given up.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn sign_in_given_up(&self, page: &str) -> Result<Next, Refusal> {
        let (mut grant, claim) = self.win(self.awaiting(page)?).await?;
        let finished = self.cancelled(&mut grant, &claim);
        self.over(&claim, &grant, finished).await
    }

    /// A browser loaded the approval page: whether the person has to sign
    /// in, or be asked, or neither. `stepped_up` when it comes back from the
    /// one sign-in this asked for.
    #[tracing::instrument(level = "debug", skip(self, page, session))]
    pub async fn open(
        &self,
        page: &str,
        session: Option<&Json>,
        stepped_up: bool,
    ) -> Result<Next, Refusal> {
        let grant = self.awaiting(page)?;
        let Some(session) = session else {
            return Ok(Next::SignIn(interact_acr_demand(interact_acr(&grant))));
        };
        if self.is_for_another(&grant, session) {
            let (mut grant, claim) = self.win(grant).await?;
            return match self.forward(&mut grant, session, &claim).await {
                Ok(Some((true, Finished::Here))) => Ok(Next::Sent),
                Ok(Some((_, finished))) => {
                    self.over(&claim, &grant, Ok(finished)).await
                }
                // It is this person's after all.
                Ok(None) => {
                    self.service.release(&claim).await;
                    Ok(Next::Page)
                }
                Err(e) => self.over(&claim, &grant, Err(e)).await,
            };
        }
        let assessed = self.assessed(&grant, session, None);
        if !assessed.met {
            if !stepped_up {
                return Ok(Next::StepUp(assessed));
            }
            let (mut grant, claim) = self.win(grant).await?;
            let finished = self.refuse_step_up(
                &mut grant,
                session,
                &assessed.missing,
                assessed.eap_unmet,
                &claim,
            );
            return self.over(&claim, &grant, finished).await;
        }
        let who = grants::person_at(session);
        self.owned(&grant, &who).await?;
        if !self.remembered_for(&grant, &who) {
            return Ok(Next::Ask);
        }
        let shown = self.approval().shown_digest(&grant);
        let (mut grant, claim) = self.win(grant).await?;
        if shown != self.approval().shown_digest(&grant) {
            self.service.release(&claim).await;
            return Ok(Next::Page);
        }
        let selection = Selection {
            approve: true,
            tokens: grant.asked().to_vec(),
            subject: false,
            remembered: true,
        };
        let finished = self.decide(&mut grant, session, &selection, &claim);
        self.over(&claim, &grant, finished).await
    }

    /// What the page asks, when it is to ask at all.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn question(
        &self,
        page: &str,
        session: Option<&Json>,
    ) -> Result<Option<Json>, Refusal> {
        let grant = self.awaiting(page)?;
        let Some(session) = session.filter(|session| {
            !self.is_for_another(&grant, session)
                && self.assessed(&grant, session, None).met
                && !self.remembered_for(&grant, &grants::person_at(session))
        }) else {
            return Ok(None);
        };
        self.owned(&grant, &grants::person_at(session)).await?;
        Ok(Some(self.approval_view(&grant, session)))
    }

    /// The tokens as the person left them.
    fn lowered(
        &self,
        grant: &Grant,
        ticked: &[Ticked],
        form: &dyn PostedForm,
    ) -> Result<Vec<Json>, Refusal> {
        let server = truths(grant, "as");
        let ports = self.policies(&server, grant.client());
        limits_form::lowered(ticked, form, &Rights::new(&ports))
    }

    /// The answer of the person at the approval page. `redeem` is the
    /// transaction the act is made with: it is awaited once nothing else
    /// can refuse the answer, and an answer it refuses is not recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answer(
        &self,
        page: &str,
        session: Option<&Json>,
        posted: &Posted,
        redeem: impl Future<Output = Result<(), Refusal>> + Send,
    ) -> Result<Next, Refusal> {
        let grant = self.awaiting(page)?;
        let Some(session) = session else {
            return Ok(Next::Page);
        };
        let approve = posted.approve;
        let is_shown =
            |grant: &Grant| posted.shown == self.approval().shown_digest(grant);
        if approve && !is_shown(&grant) {
            return Err(changed());
        }
        let ticked = limits_form::ticked(grant.asked(), &posted.ticked);
        let anything =
            ticked.iter().any(|one| !one.rights.is_empty()) || posted.subject;
        let mut tokens = limits_form::as_asked(&ticked);
        if approve {
            let of = Some(posted.ticked.as_slice());
            if !self.assessed(&grant, session, of).met {
                return Ok(Next::Page);
            }
            tokens =
                self.lowered(&grant, &ticked, &posted.form).map_err(|e| {
                    let why = format!(
                        "These limits could not be accepted: {}",
                        e.why
                    );
                    Refusal { why, ..e }
                })?;
            self.owned(&grant, &grants::person_at(session)).await?;
        }
        redeem.await?;
        let (mut grant, claim) = self.win(grant).await?;
        if approve && !is_shown(&grant) {
            self.service.release(&claim).await;
            return Err(changed());
        }
        let selection = Selection {
            approve: approve && anything,
            tokens,
            subject: posted.subject,
            remembered: false,
        };
        let finished = self.decide(&mut grant, session, &selection, &claim);
        self.over(&claim, &grant, finished).await
    }

    /// `Approval.answer()`: the answer of a resource owner on their portal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answer_as_owner(
        &self,
        username: &str,
        session: &Json,
        id: &str,
        answer: &PortalAnswer<'_>,
    ) -> Result<PortalAnswered, Refusal> {
        let approval = self.approval();
        let grant = approval.find(username, id).ok_or_else(|| {
            Refusal::new(
                codes::STS_PORTAL_0243,
                "That request is not waiting for you: it was answered, it \
                 ran out, or it is somebody else's.",
            )
        })?;
        let is_shown =
            |grant: &Grant| answer.shown == approval.shown_digest(grant);
        let ticked = limits_form::ticked(grant.asked(), answer.ticked);
        let mut tokens = limits_form::as_asked(&ticked);
        if answer.approve {
            if !is_shown(&grant) {
                return Err(changed());
            }
            let assessed = self.assessed(&grant, session, Some(answer.ticked));
            if !assessed.met {
                let refusal = Refusal::new(
                    codes::STS_PORTAL_0244,
                    format!(
                        "This request needs sign-in level {}, more than this \
                         session proved. Sign in again with it, then approve.",
                        assessed.missing.join(" ")
                    ),
                );
                return Ok(PortalAnswered::StepUp {
                    ask: assessed.ask,
                    refusal,
                });
            }
            self.owned(&grant, username).await?;
            if let Some(form) = answer.form {
                tokens = self.lowered(&grant, &ticked, form)?;
            }
        }
        let value = format!("{}:{id}", grant.id());
        let until = self.until(&grant["ownerApproval"]);
        let spent = self.store.spend(Once::OwnerDecision, &value, until).await;
        let claim = match spent {
            Ok(claim) => claim,
            Err(spent) => {
                let now = if spent.used {
                    self.service
                        .answered(grant.id(), &question_of(&grant))
                        .await
                } else {
                    None
                };
                let now = now.unwrap_or_else(|| (*grant).clone());
                if now["ownerApproval"]["id"] != id {
                    return Err(changed());
                }
                return Err(Refusal::new(
                    spent.code,
                    "An answer to this request has already been recorded.",
                ));
            }
        };
        self.service.release_on_rollback(&claim);
        // What is decided is what stands once the answer is this one's.
        let now = approval
            .find(username, id)
            .filter(|now| !answer.approve || is_shown(now));
        let Some(mut grant) = now else {
            self.service.release(&claim).await;
            return Err(changed());
        };
        let anything = answer.subject
            || tokens
                .iter()
                .any(|token| !list(&token["access"]).is_empty());
        let approved = answer.approve && anything;
        let selection = Selection {
            approve: approved,
            tokens,
            subject: answer.subject,
            remembered: false,
        };
        self.decide_as_owner(&mut grant, session, &selection, &claim);
        Ok(PortalAnswered::Recorded {
            approved,
            client: grant.client().to_string(),
        })
    }

    // -- what the page shows -------------------------------------------------

    fn right_facts(&self, right: &Json, client: &str) -> Json {
        if let Some(reference) = right.as_str() {
            let registered = self.store.resource(reference).map(|row| {
                let access: Vec<String> = list(&row["access"])
                    .iter()
                    .map(|one| js::string(one.get("type").unwrap_or(one)))
                    .collect();
                json!({ "rs": truths(&row, "rsIdentifier"), "access": access })
            });
            return json!({ "reference": reference, "registered": registered });
        }
        let texts = |name: &str| -> Vec<String> {
            list(&right[name]).iter().map(js::string).collect()
        };
        let dimensions: Vec<Json> = DIMENSIONS
            .into_iter()
            .filter(|name| !list(&right[*name]).is_empty())
            .map(|name| json!({ "name": name, "values": texts(name) }))
            .collect();
        let named = truths(right, "type");
        let mut facts = json!({
            "type": named, "dimensions": dimensions,
            "identifier": truths(right, "identifier"),
        });
        if !named.is_empty() {
            let mut preferred = vec![client.to_string()];
            preferred.extend(texts("locations"));
            let said = self.service.type_presentation(&named, &preferred);
            if js::truthy(&said["description"]) {
                facts["description"] = said["description"].clone();
            }
            if !list(&said["descriptions"]).is_empty() {
                facts["descriptions"] = said["descriptions"].clone();
            }
        }
        facts
    }

    /// `approvalView()`: what the page asks, as facts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn approval_view(&self, grant: &Grant, session: &Json) -> Json {
        let client = &grant["client"];
        let display = &client["display"];
        let declared =
            |name: &str| list(&display["declared"]).iter().any(|d| d == name);
        let logo = truths(display, "logoUri");
        let own_logo = !declared("logoUri")
            && logo
                .get(..11)
                .is_some_and(|at| at.eq_ignore_ascii_case("data:image/"));
        let name = Some(truths(display, "name"))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| grant.client().to_string());
        let many = grant.asked().len() > 1;
        let tokens: Vec<Json> = grant
            .asked()
            .iter()
            .enumerate()
            .map(|(t, token)| {
                let label = truths(token, "label");
                let rights: Vec<Json> = list(&token["access"])
                    .iter()
                    .enumerate()
                    .map(|(r, right)| {
                        let held = &right["limits"];
                        let limited = held.is_object();
                        json!({
                            "field": format!("t{t}r{r}"),
                            "token": t,
                            "index": r,
                            "right": self.right_facts(right, grant.client()),
                            "limits": held,
                            "limitRows": if limited {
                                limits::rows(held)
                            } else {
                                Vec::new()
                            },
                        })
                    })
                    .collect();
                json!({
                    "label": label,
                    "number": t + 1,
                    "bearer": js::truthy(&token["bearer"]),
                    "heading": many || !label.is_empty(),
                    "rights": rights,
                })
            })
            .collect();
        let subject = &grant["request"]["subject"];
        let (ids, assertions) = (
            list(&subject["subIdFormats"]),
            list(&subject["assertionFormats"]),
        );
        let asks = !ids.is_empty() || !assertions.is_empty();
        let finish = &grant["interaction"]["finish"];
        json!({
            "kind": "approve",
            "id": truths(&grant["interaction"], "approvalId"),
            "username": truths(&session["user"], "username"),
            "client": {
                "identifier": grant.client(),
                "name": name,
                "nameDeclared": declared("name"),
                "uri": truths(display, "uri"),
                "uriDeclared": declared("uri"),
                "logo": if own_logo { logo } else { String::new() },
                "proof": truths(client, "proof"),
                "classId": truths(client, "classId"),
                "classIdDeclared": js::truthy(&client["classIdDeclared"]),
            },
            "tokens": tokens,
            "narrowed": list(&grant["narrowed"])
                .iter()
                .map(narrowing)
                .collect::<Vec<_>>(),
            "subject": asks.then(|| {
                json!({ "ids": ids, "assertions": assertions })
            }),
            "finish": js::truthy(finish).then(|| {
                json!({
                    "method": js::string(&finish["method"]),
                    "uri": truths(finish, "uri"),
                })
            }),
            "grantEndpoint": truths(grant, "grantEndpoint"),
            "shown": self.approval().shown_digest(grant),
        })
    }

    /// `doneView()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn done_view(&self, grant: &Grant) -> Json {
        let name = truths(&grant["client"]["display"], "name");
        json!({
            "kind": "done",
            "approved": js::truthy(&grant["decision"]["approved"]),
            "pushed": null,
            "name": if name.is_empty() {
                grant.client().to_string()
            } else {
                name
            },
        })
    }
}

/// What a policy left out of a right, and what it held it to.
fn narrowing(one: &Json) -> Json {
    let changes: Vec<Json> =
        ["actions", "locations", "datatypes", "privileges"]
            .into_iter()
            .filter_map(|dimension| {
                let now = list(&one["after"][dimension]);
                let (how, values): (&str, Vec<&Json>) =
                    match one["before"][dimension].as_array() {
                        Some(was) => (
                            "removed",
                            was.iter().filter(|v| !now.contains(v)).collect(),
                        ),
                        None => ("limited", now.iter().collect()),
                    };
                let values: Vec<String> =
                    values.into_iter().map(js::string).collect();
                (!values.is_empty()).then(|| {
                    json!({
                        "how": how, "dimension": dimension, "values": values,
                    })
                })
            })
            .collect();
    json!({ "type": truths(one, "type"), "changes": changes })
}
