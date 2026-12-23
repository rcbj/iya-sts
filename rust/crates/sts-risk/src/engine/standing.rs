// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A person's standing, and what a policy is told (`standingOf()`,
//! `factsForIssuance()`).

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::{realm, unit};
use sts_credentials::js;
use sts_store::risk::StandingRow;

use super::signals::{signal, Raised};
use super::{Engine, Facts, Risk};
use crate::refusal::Refusal;

/// `satisfiedBy()`: which step-up an authentication already answers. A code
/// or a link by e-mail is no second factor here.
#[tracing::instrument(level = "debug")]
pub fn satisfied_by(
    amr: &[String],
    acr: &str,
    kinds: &[String],
) -> Vec<&'static str> {
    let by_email = kinds.iter().any(|kind| kind.starts_with("email-"));
    if amr.iter().any(|one| one == "hwk") {
        vec!["security-key", "second-factor"]
    } else if acr == "mfa" && !by_email {
        vec!["second-factor"]
    } else {
        Vec::new()
    }
}

fn texts(list: Option<&Json>) -> Vec<String> {
    let all = list.and_then(Json::as_array).into_iter().flatten();
    all.map(js::string).collect()
}

impl Engine {
    /// `factsOf()`: none where nothing was assessed, or nothing is now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn facts_of(
        &self,
        risk: Option<&Risk>,
        amr: &[String],
        acr: &str,
        kinds: &[String],
    ) -> Option<Facts> {
        let risk = risk.filter(|_| self.assesses())?;
        Some(Facts {
            level: risk.level.clone(),
            score: risk.score,
            signals: risk.signals.clone(),
            satisfied: satisfied_by(amr, acr, kinds),
            enforced: self.enforced(),
            assessment_id: risk.assessment_id.clone(),
            tls_only: risk.tls_only,
            country: risk.country.clone(),
        })
    }

    /// `factsForIssuance()`, in the ambient realm: the session's risk with
    /// what the session was signed in with, or a person's standing where
    /// the question has no session. One that is nobody's says nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn facts_for_issuance(&self, asked: &Json) -> Option<Facts> {
        let session = asked.get("session").unwrap_or(&Json::Null);
        if let Some(risk) = session.get("risk").and_then(Risk::read) {
            let events = session.get("events").and_then(Json::as_array);
            let kinds: Vec<String> = events
                .into_iter()
                .flatten()
                .map(|event| &event["context"]["credential"]["kind"])
                .map(|kind| js::string_or(Some(kind), ""))
                .filter(|kind| !kind.is_empty())
                .collect();
            let amr = texts(session.get("amr"));
            let acr = js::string_or(session.get("acr"), "");
            return self.facts_of(Some(&risk), &amr, &acr, &kinds);
        }
        let subject = asked.get("subject").unwrap_or(&Json::Null);
        let name = js::string_or(subject.get("name"), "");
        if subject.get("kind") != Some(&Json::from("user"))
            || name.is_empty()
            || subject.get("authenticated") == Some(&Json::Bool(false))
        {
            return None;
        }
        let standing = self.standing_of(&name);
        self.facts_of(standing.as_ref(), &[], "", &[])
    }

    /// `standingOf()`: the last assessed risk of a person of this realm,
    /// for as long as it is taken to hold.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn standing_of(&self, username: &str) -> Option<Risk> {
        let now = self.ports.now_ms();
        self.standings.of(&realm::current_id(), username, now)
    }

    /// Where a person of the ambient realm stands, read from the store where
    /// this process does not hold it; Node answers only what it holds. That
    /// it could not be read is an error, never that nothing is known.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn standing_now(
        &self,
        username: &str,
        subject: &str,
    ) -> Result<Option<Facts>, Refusal> {
        if self.standing_of(username).is_none() {
            let realm = realm::current_id();
            if let Some(row) = self.standing_row(&realm, subject).await? {
                self.hold_row(&realm, username, subject, row);
            }
        }
        // What is held is asked again: a standing holds for a time only.
        let standing = self.standing_of(username);
        Ok(self.facts_of(standing.as_ref(), &[], "", &[]))
    }

    /// `forgetStanding()`: the person's entry went or was renamed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_standing(&self, realm: &str, username: &str) -> bool {
        self.standings.forget(realm, username)
    }

    /// `noteStandingMoved()`: another node moved it. What is held is dropped
    /// now, and the new one read by nobody who waits.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn standing_moved(self: &Arc<Self>, realm: &str, subject: &str) {
        let Some(username) = self.standings.moved(realm, subject) else {
            return;
        };
        let (engine, subject) = (self.clone(), subject.to_string());
        let realm = realm.to_string();
        unit::background(
            "a standing another node moved is read again",
            async move {
                engine.load_standing(&realm, &username, &subject).await;
            },
        );
    }

    /// `loadStanding()`: a person's standing from the store.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn load_standing(
        &self,
        realm: &str,
        username: &str,
        subject: &str,
    ) -> Option<Risk> {
        let row = self.standing_row(realm, subject).await;
        let row = row
            .inspect_err(|e| {
                tracing::debug!("risk: a standing not read: {}", e.why);
            })
            .ok()??;
        self.hold_row(realm, username, subject, row)
    }

    fn hold_row(
        &self,
        realm: &str,
        username: &str,
        subject: &str,
        row: StandingRow,
    ) -> Option<Risk> {
        if row.level.is_empty() {
            return None;
        }
        let factors = self.factors();
        let signals: Vec<Raised> = row
            .reason
            .split(", ")
            .filter_map(signal)
            .map(|id| Raised::of(id, &factors, ""))
            .collect();
        let risk = Risk {
            tls_only: self.tls_only(row.score, &signals),
            signals: signals.into_iter().map(|s| s.signal).collect(),
            level: row.level,
            score: Some(row.score),
            assessment_id: row.last_assessment,
            at: row.updated_at,
            ..Risk::default()
        };
        self.standings.hold(realm, subject, username, risk.clone());
        Some(risk)
    }

    /// `standingFor()`: where a person of the ambient realm stands, for
    /// their page; null where nothing was assessed or the store cannot say.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn standing_for(&self, subject: &str) -> Json {
        match self.standing_row(&realm::current_id(), subject).await {
            Ok(Some(row)) => json!({
                "subject": subject, "level": row.level,
                "score": js::num(row.score),
                "previousLevel": row.previous_level, "reason": row.reason,
                "lastAssessment": row.last_assessment,
                "crossedAt": row.crossed_at, "updatedAt": row.updated_at,
            }),
            Ok(None) => Json::Null,
            Err(e) => {
                tracing::debug!("risk: a standing not read: {}", e.why);
                Json::Null
            }
        }
    }

    /// The row a standing is kept in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn standing_row(
        &self,
        realm: &str,
        subject: &str,
    ) -> Result<Option<StandingRow>, Refusal> {
        if subject.is_empty() {
            return Ok(None);
        }
        let row = self.history().standing(realm, subject).await;
        row.map_err(Refusal::store)
    }
}
