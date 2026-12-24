// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What becomes of an assessment once the sign-in is decided (`settle()`),
//! and the sessions that are there, looked at again (`rescoreSession()`),
//! as the person (`feedback()`) and the credentials
//! (`noteAuthenticatorCompromise()`) do.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cache::{BoundedMap, Counter, Policy};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::{realm, unit};
use sts_credentials::js;
use sts_store::risk::{
    AssessmentFilter, AssessmentRow, FailureFilter, Move, Settled, StandingRow,
};

use super::signals::{Raised, MODEL};
use super::{
    lock, not_password_doors, rank, Alert, Assessment, Change, Context, Engine,
    LiveSession, Rescored, Risk, SignIn, TLS_STACK,
};
use crate::properties::{PENDING_TLS_KEPT, TLS_LEARNED_MS};
use crate::refusal::Refusal;

/// The TLS clients of sign-ins that are not decided yet, by assessment, and
/// the assessments whose client has been learned. A sign-in is decided at
/// the node that assessed it or carries its client along
/// ([`Assessment::tls_pending`]).
pub(super) struct TlsStacks {
    pending: Mutex<BoundedMap<String, (String, String)>>,
    learned: Mutex<BoundedMap<String, i64>>,
}

impl Default for TlsStacks {
    fn default() -> TlsStacks {
        let (name, policy) = ("risk.pending-tls", Policy::EvictOldest);
        TlsStacks {
            pending: Mutex::new(BoundedMap::new(
                name,
                policy,
                Counter::detached(),
            )),
            learned: Mutex::new(BoundedMap::new(
                name,
                policy,
                Counter::detached(),
            )),
        }
    }
}

impl TlsStacks {
    fn hold(&self, id: &str, subject: &str, stack: &str) {
        let row = (subject.to_string(), stack.to_string());
        lock(&self.pending).insert(id.into(), row, PENDING_TLS_KEPT, None);
    }

    /// Whose client to count, once: one sign-in settles more than once.
    fn learn(
        &self,
        id: &str,
        carried: Option<(String, String)>,
        succeeded: bool,
        now: i64,
    ) -> Option<(String, String)> {
        let held = lock(&self.pending).remove(&id.to_string());
        let mut learned = lock(&self.learned);
        learned.eject(|_, at| now - at >= TLS_LEARNED_MS);
        if learned.remove(&id.to_string()).is_some() || !succeeded {
            return None;
        }
        let found = carried.or(held)?;
        learned.insert(id.into(), now, PENDING_TLS_KEPT, None);
        Some(found)
    }
}

/// How a sign-in ended.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// `permit`, `deny`, `step-up`, or one of them after `observe:`.
    pub decision: String,
    pub policy: String,
    pub error_code: String,
    /// The session it started.
    pub session_id: String,
    pub username: String,
}

/// What a person said of a sign-in in their name.
#[derive(Clone, Debug, Default)]
pub struct Said {
    pub subject: String,
    pub username: String,
    pub assessment: String,
    /// "Not me".
    pub denied: bool,
    /// The session it was said from, and the level of its risk.
    pub from_session: String,
    pub from_level: String,
}

/// `feedback()`'s answer: whether it was taken, why not, and the level the
/// person's standing moved to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    pub ok: bool,
    pub why: &'static str,
    pub moved: &'static str,
}

/// A security key that was found to be somebody else's too.
#[derive(Clone, Debug, Default)]
pub struct ClonedKey {
    pub subject: String,
    pub username: String,
    pub evidence: String,
    /// The partners have been told already.
    pub announced: bool,
}

impl Engine {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn hold_stack(&self, assessment: &Assessment) {
        let row = &assessment.row;
        let stack = &assessment.tls_pending;
        self.stacks.hold(&row.id, &row.subject, stack);
    }

    /// `settle()`: what was decided is written on the assessment, and a
    /// sign-in that succeeded is known by its TLS client and told of where
    /// it was unusual. In the ambient realm; nobody waits for it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn settle(
        self: &Arc<Self>,
        id: &str,
        outcome: Outcome,
        assessment: Option<&Assessment>,
    ) {
        if id.is_empty() {
            return;
        }
        let succeeded = !outcome.session_id.is_empty()
            || (outcome.error_code.is_empty()
                && (outcome.decision == "permit"
                    || outcome.decision.starts_with("observe:")));
        let now = self.ports.now_ms();
        let carried = assessment
            .filter(|a| !a.tls_pending.is_empty())
            .map(|a| (a.row.subject.clone(), a.tls_pending.clone()));
        let stack = self.stacks.learn(id, carried, succeeded, now);
        let started = assessment
            .filter(|_| !outcome.session_id.is_empty())
            .cloned();
        if let Some(a) = &started {
            self.signed_in(a, &outcome.username);
        }
        let context = started.map(|a| a.context_of(&outcome.session_id));
        let settled = Settled {
            realm: realm::current_id(),
            id: id.to_string(),
            decision: outcome.decision,
            policy_id: outcome.policy,
            error_code: outcome.error_code,
            session_id: outcome.session_id,
        };
        let engine = self.clone();
        unit::background(
            "the record of a sign-in's risk is no part of the sign-in",
            realm::run(realm::current(), async move {
                let history = engine.history();
                let told = |what: &str, e: sts_store::StoreError| {
                    tracing::debug!("risk: {what} not recorded: {}", e.message);
                };
                if let Some((subject, value)) = stack {
                    let feature = TLS_STACK.to_string();
                    let moves = [Move {
                        subject,
                        feature,
                        value,
                    }];
                    let realm = &settled.realm;
                    let done = history.increment_counts(realm, &moves, now);
                    if let Err(e) = done.await {
                        told("a TLS client", e);
                    }
                }
                if let Err(e) = history.settle_assessment(&settled).await {
                    told("a decision", e);
                }
                if let Some(row) = context {
                    if let Err(e) = history.put_session_context(&row).await {
                        told("a session's context", e);
                    }
                }
            }),
        );
    }

    /// `signedIn()`: the person is told of a sign-in that looked unusual.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn signed_in(&self, assessment: &Assessment, username: &str) {
        let row = &assessment.row;
        let wanted = self.settings.value_of("mail.signInAlertLevel");
        let wanted = rank(wanted.as_str());
        let line = if wanted == 0 { rank("MEDIUM") } else { wanted };
        let kinds = if rank(&row.level) >= line {
            assessment.alerts.clone()
        } else {
            let all = &assessment.alerts;
            let always = assessment.alerts_any_level.iter();
            always.filter(|kind| all.contains(kind)).cloned().collect()
        };
        if username.is_empty() || row.phase == "session" || kinds.is_empty() {
            return;
        }
        let alert = Alert {
            kinds,
            at: row.at,
            city: row.city.clone(),
            subdivision: row.subdivision.clone(),
            country: row.country.clone(),
            browser: row.ua_family.clone(),
            os: row.ua_os.clone(),
            method: row.credential_kind.clone(),
        };
        let sent = self
            .mail
            .as_ref()
            .map_or(Ok(()), |mail| mail.sign_in_alert(username, &alert));
        if let Err(why) = sent {
            tracing::warn!(
                "{}risk: the sign-in alert for {username} could not be \
                 queued: {why}",
                tag(codes::STS_MAIL_0031)
            );
        }
    }

    /// A live session seen from another browser, TLS client or network is
    /// assessed there in the background, and carries what that came to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assess_moved(self: &Arc<Self>, input: SignIn) {
        let engine = self.clone();
        unit::background(
            "a live session is assessed again, and its request does not wait",
            realm::run(realm::current(), async move {
                let id = input.session_id.clone();
                let assessed = engine.assess(input).await;
                if let Some(risk) = assessed.as_ref().map(Risk::of) {
                    engine.ports.adopt(&id, &risk);
                }
            }),
        );
    }

    /// `assess()` of a sign-in whose session is there already, waited for by
    /// nobody.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assess_after(self: &Arc<Self>, input: SignIn) {
        let engine = self.clone();
        unit::background(
            "a session that was not assessed before it began is recorded",
            realm::run(realm::current(), async move {
                engine.assess(input).await;
            }),
        );
    }

    /// `rescoreSession()`: what is known now of where a session was signed
    /// in from. It can only raise the session's risk; none: it did not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn rescore(
        self: &Arc<Self>,
        id: &str,
        session: &Json,
    ) -> Result<Option<Risk>, Refusal> {
        let events = session.get("events").and_then(Json::as_array);
        let last = events.and_then(|all| all.last()).unwrap_or(&Json::Null);
        let context = Context::read(&last["context"]);
        let user = &session["user"];
        let subject = js::string_or(user.get("sub"), "");
        let username = js::string_or(user.get("username"), "");
        let held = session.get("risk").and_then(Risk::read);
        let Some(risk) =
            held.filter(|_| !context.address.is_empty() && !subject.is_empty())
        else {
            return Ok(None);
        };
        let realm = realm::current_id();
        let sealing = self.ports.sealed();
        let known = self.datasets.lookup(&context.address, &realm).await?;
        let mut now: Vec<String> = self
            .counted_lists(&known, &context.address)
            .into_iter()
            .map(|(category, _)| category.to_string())
            .collect();
        let mine = FailureFilter {
            subject: subject.clone(),
            exclude_doors: not_password_doors(),
            ..FailureFilter::default()
        };
        if self.failures(mine).await?
            >= self.number("risk.accountFailureThreshold")
        {
            now.push("account-failures".into());
        }
        if self.replays(&subject).await? > 0 {
            now.push("totp-replay".into());
        }
        if !known.prefix.is_empty()
            && self.network_failures(&known.prefix).await?
                >= self.number("risk.networkFailureThreshold")
        {
            now.push("network-failures".into());
        }
        let aaguid = &context.credential.aaguid;
        if !aaguid.is_empty() {
            let listed = self.datasets.authenticator("aaguid", aaguid).await?;
            if listed.is_some_and(|m| m.row.compromised) {
                now.push("authenticator-compromised".into());
            }
        }
        let factors = self.factors();
        let fresh: Vec<&String> = now
            .iter()
            .filter(|id| !risk.signals.contains(id) && factors.of(id) > 1.0)
            .collect();
        let mut score = risk.score.unwrap_or(1.0);
        let all = || risk.signals.iter().chain(&now).map(String::as_str);
        if fresh.is_empty() && self.floored(score, all()) <= score {
            return Ok(None);
        }
        for id in &fresh {
            score *= factors.of(id);
        }
        if risk.known_context {
            let each = fresh.iter().map(|id| (id.as_str(), factors.of(id)));
            if let Some((held, _)) = self.capped(score, each) {
                score = held;
            }
        }
        let score = self.floored(score, all());
        let level = self.level_of(score);
        if rank(level) <= rank(&risk.level) {
            return Ok(None);
        }
        let raised =
            |id: &String, evidence: &str| Raised::of(id, &factors, evidence);
        let mut signals: Vec<Raised> =
            risk.signals.iter().map(|id| raised(id, "held")).collect();
        signals.extend(fresh.iter().map(|id| raised(id, "new")));
        let mut rows = vec![json!({ "signal": MODEL,
            "score": risk.score.map(js::num), "factors": null,
            "why": "the sign-in's score, re-checked" })];
        rows.extend(signals.iter().map(Raised::to_json));
        let at = self.ports.now_ms();
        let assessment = Assessment {
            tls_only: self.tls_only(score, &signals),
            row: AssessmentRow {
                id: sts_crypto::random::random_uuid()
                    .map_err(|e| crate::import::unread(&e.to_string()))?,
                at,
                phase: "rescore".into(),
                door: "the risk.rescore job".into(),
                subject: subject.clone(),
                session_id: id.to_string(),
                datasets: Engine::read_from(&known, None),
                signals: Json::Array(rows),
                score,
                level: level.to_string(),
                decision: "rescore".into(),
                subdivision: String::new(),
                city: String::new(),
                latitude: None,
                longitude: None,
                accuracy_km: 0,
                ..self.place(&known, &context.address, sealing)
            },
            ..Assessment::default()
        };
        let kept = self.history().record_assessment(&assessment.row).await;
        kept.map_err(Refusal::store)?;
        let mut next = Risk::of(&assessment);
        // Where it was signed in from has not changed.
        next.known_context = risk.known_context;
        next.device.clone_from(&risk.device);
        let standing = StandingRow {
            subject,
            score,
            level: level.to_string(),
            reason: super::assess::names(&signals),
            last_assessment: assessment.row.id.clone(),
            updated_at: at,
            ..StandingRow::default()
        };
        let change = self.change_of(&assessment, &next, &username, None);
        self.stand(&username, standing, next.clone(), change)
            .await?;
        tracing::info!(
            "risk: session {id} of {username} re-checked at {level} ({}).",
            if fresh.is_empty() {
                "held, still under the HIGH line".to_string()
            } else {
                let fresh: Vec<&str> =
                    fresh.iter().map(|id| id.as_str()).collect();
                fresh.join(", ")
            }
        );
        Ok(Some(next))
    }

    /// `rescoreLiveSessions()`, the `risk.rescore` job. A session that
    /// cannot be asked about does not keep the others from it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn rescore_all(self: &Arc<Self>) -> Result<Rescored, Refusal> {
        let mut out = Rescored {
            runs: 1,
            ..Rescored::default()
        };
        let mut failed = None;
        for one in self.ports.live_sessions() {
            let LiveSession { realm, id, session } = one;
            out.sessions += 1;
            let done = realm::run(realm, async {
                let raised = self.rescore(&id, &session).await?;
                Ok(raised.is_some_and(|risk| self.ports.adopt(&id, &risk)))
            });
            match done.await {
                Ok(raised) => out.raised += u64::from(raised),
                Err(e) => failed = Some(e),
            }
        }
        let mut tally = lock(&self.tally);
        tally.rescored.runs += 1;
        tally.rescored.sessions += out.sessions;
        tally.rescored.raised += out.raised;
        drop(tally);
        match failed {
            Some(e) => Err::<Rescored, Refusal>(e),
            None => Ok(out),
        }
    }

    /// `feedback()`: the person says a sign-in was theirs, or was not. "Not
    /// me" makes their standing HIGH. "It was me" makes it LOW, but only
    /// from a session that is itself unremarkable and is not the one asked
    /// about: a thief does not vouch for themselves.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn feedback(
        self: &Arc<Self>,
        said: Said,
    ) -> Result<Heard, Refusal> {
        let realm = realm::current_id();
        let history = self.history();
        let filter = AssessmentFilter {
            subject: said.subject.clone(),
            limit: 500,
            ..AssessmentFilter::default()
        };
        let held = history.list_assessments(&realm, &filter).await;
        let held = held.map_err(Refusal::store)?;
        let row = held.rows.into_iter().find(|a| a.id == said.assessment);
        let not = |why| Heard {
            why,
            ..Heard::default()
        };
        let Some(row) = row else {
            return Ok(not("That sign-in is not one of yours, or it is too \
                           old to answer."));
        };
        let at = self.ports.now_ms();
        let verdict = if said.denied { "denied" } else { "confirmed" };
        let answered =
            history.set_feedback(&realm, &row.id, &said.subject, verdict, at);
        if !answered.await.map_err(Refusal::store)? {
            return Ok(not("That sign-in has already been answered."));
        }
        let before = self.standing_row(&realm, &said.subject).await?;
        let had = before.as_ref().map_or(0.0, |b| b.score);
        let level = before.map(|b| b.level).unwrap_or_default();
        let vouches = said.from_session != row.session_id
            && matches!(said.from_level.as_str(), "LOW" | "UNSCORED" | "")
            && matches!(level.as_str(), "MEDIUM" | "HIGH");
        let (moved, score, reason) = if said.denied {
            ("HIGH", self.high().max(had), "reported-not-me")
        } else if vouches {
            ("LOW", had.min(0.5), "confirmed by the person")
        } else {
            ("", 0.0, "")
        };
        if !moved.is_empty() {
            let signals = match said.denied {
                true => vec![reason.to_string()],
                false => Vec::new(),
            };
            let assessment = format!("feedback:{}", row.id);
            self.stand_at(
                (&said.subject, &said.username),
                (moved, score, reason),
                signals,
                (&row.id, &assessment),
                false,
            )
            .await?;
        }
        let who = match said.username.as_str() {
            "" => &said.subject,
            name => name,
        };
        let was = if said.denied {
            "WAS NOT them"
        } else {
            "was them"
        };
        let now = match moved {
            "" => String::new(),
            level => format!("; their standing is now {level}"),
        };
        self.ports.audit(json!({
            "action": "risk.feedback", "actor": who,
            "protocol": "Risk scoring", "channel": "http",
            "target": row.id,
            "summary": format!("{who} said a sign-in ({}, {}) {was}{now}",
                               row.level, row.door),
            "detail": { "assessment": row.id, "verdict": verdict,
                        "level": row.level, "moved": moved }
        }));
        tracing::info!("risk: {who} said sign-in {} {was}{now}.", row.id);
        Ok(Heard {
            ok: true,
            why: "",
            moved,
        })
    }

    /// A standing nobody's sign-in made.
    async fn stand_at(
        self: &Arc<Self>,
        (subject, username): (&str, &str),
        (level, score, reason): (&str, f64, &str),
        signals: Vec<String>,
        (last, assessment): (&str, &str),
        announced: bool,
    ) -> Result<(), Refusal> {
        let at = self.ports.now_ms();
        let risk = Risk {
            level: level.to_string(),
            score: Some(score),
            signals: signals.clone(),
            assessment_id: last.to_string(),
            at,
            ..Risk::default()
        };
        let standing = StandingRow {
            subject: subject.to_string(),
            score,
            level: level.to_string(),
            reason: reason.to_string(),
            last_assessment: last.to_string(),
            updated_at: at,
            ..StandingRow::default()
        };
        let change = Change {
            score: Some(score),
            signals,
            compromise_announced: announced,
            assessment: assessment.to_string(),
            claim: assessment.to_string(),
            ..Change::default()
        };
        self.stand(username, standing, risk, change).await
    }

    /// `noteAuthenticatorCompromise()`: a security key's counter went
    /// backwards, so there are two of it. Whether it was recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn authenticator_compromised(
        self: &Arc<Self>,
        found: ClonedKey,
    ) -> bool {
        if found.subject.is_empty() || !self.assesses() {
            return false;
        }
        let who = match found.username.as_str() {
            "" => &found.subject,
            name => name,
        };
        let done = async {
            let realm = realm::current_id();
            let before = self.standing_row(&realm, &found.subject).await?;
            let had = before.map_or(0.0, |b| b.score);
            let id = sts_crypto::random::random_uuid()
                .map_err(|e| crate::import::unread(&e.to_string()))?;
            let id = format!("authenticator:{id}");
            const SIGNAL: &str = "authenticator-compromised";
            self.stand_at(
                (&found.subject, &found.username),
                ("HIGH", self.high().max(had), SIGNAL),
                vec![SIGNAL.to_string()],
                (&id, &id),
                found.announced,
            )
            .await
        };
        match done.await {
            Ok(()) => {
                let evidence = match found.evidence.as_str() {
                    "" => "counter went backwards",
                    said => said,
                };
                tracing::info!(
                    "risk: {who}'s standing is HIGH: a security key of \
                     theirs is a clone ({evidence})."
                );
                true
            }
            Err(e) => {
                tracing::warn!(
                    "{}risk: a cloned security key of {who} could not be \
                     recorded on their standing: {}",
                    tag(codes::STS_RISK_0044),
                    e.why
                );
                false
            }
        }
    }
}
