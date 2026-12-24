// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SCORING, MEASURED (`metrics()`, `calibrate()`, `view()`), and the
//! history that is old enough to go (`purge()`).

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_credentials::js;
use sts_store::risk::{
    AssessmentFilter, AssessmentRow, GeographyAsk, History, Metrics, Page,
    Place,
};

use super::assess::to_precision;
use super::signals::{Factors, SIGNALS};
use super::{lock, Engine};
use crate::properties::{
    DAY_MS, HOUR_MS, MINUTE_MS, MIN_ANSWERS_PER_SIGNAL,
    MIN_ASSESSMENTS_FOR_THRESHOLDS, PURGE_BATCH,
};
use crate::refusal::Refusal;

/// The score's decades, lowest first.
pub const BANDS: [&str; 6] = [
    "< 0.01",
    "0.01 – 0.1",
    "0.1 – 1",
    "1 – 10",
    "10 – 100",
    "≥ 100",
];

/// The realm's people by place.
#[derive(Clone, Debug, Default)]
pub struct Geography {
    pub rows: Vec<Place>,
    /// The oldest assessment counted; 0 where the live sessions were.
    pub since: i64,
    /// How many are live, where they were counted.
    pub live_sessions: Option<usize>,
    pub in_database: bool,
}

type Counts = BTreeMap<String, i64>;

/// A window's assessments, counted (`metricsOf()`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counted {
    metrics: Metrics,
    /// By what it is a count of, and its value.
    by: BTreeMap<String, Counts>,
    /// The same, for each signal.
    of_signals: BTreeMap<String, BTreeMap<String, Counts>>,
    /// The score at each fraction asked for, by the fraction.
    quantiles: Vec<(f64, Option<f64>)>,
}

impl Counted {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(metrics: Metrics, fractions: &[f64]) -> Counted {
        let mut out = Counted::default();
        for row in &metrics.groups {
            let split = row.v.split_once('\u{1}');
            let counts = match (split, row.k.starts_with("signal-")) {
                (Some((id, of)), true) => Some((
                    out.of_signals
                        .entry(row.k.clone())
                        .or_default()
                        .entry(id.to_string())
                        .or_default(),
                    of,
                )),
                (_, false) if !row.v.is_empty() => {
                    let by = out.by.entry(row.k.clone()).or_default();
                    Some((by, row.v.as_str()))
                }
                _ => None,
            };
            if let Some((counts, value)) = counts {
                *counts.entry(value.to_string()).or_default() += row.n;
            }
        }
        let scores = metrics.quantiles.iter().copied();
        out.quantiles = fractions.iter().copied().zip(scores).collect();
        out.metrics = metrics;
        out
    }

    fn at(&self, of: &str, value: &str) -> i64 {
        let counts = self.by.get(of).and_then(|counts| counts.get(value));
        counts.copied().unwrap_or(0)
    }

    fn of_signal(&self, of: &str, id: &str, value: &str) -> i64 {
        let table = self.of_signals.get(of).and_then(|all| all.get(id));
        table.and_then(|t| t.get(value)).copied().unwrap_or(0)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        let by = |of: &str| json!(self.by.get(of).cloned().unwrap_or_default());
        let pairs = |of: &str| {
            json!(self.of_signals.get(of).cloned().unwrap_or_default())
        };
        let mut series: BTreeMap<i64, Counts> = BTreeMap::new();
        for row in &self.metrics.series {
            let level = match row.level.as_str() {
                "" => "UNSCORED",
                level => level,
            };
            let held = series.entry(row.bucket).or_default();
            *held.entry(level.to_string()).or_default() += row.n;
            *held.entry("total".to_string()).or_default() += row.n;
        }
        let series: Vec<Json> = series
            .into_iter()
            .map(|(at, counts)| {
                let mut row = json!(counts);
                row["at"] = json!(at);
                row
            })
            .collect();
        let quantiles: Map<String, Json> = self
            .quantiles
            .iter()
            .filter_map(|(f, score)| {
                Some((js::number_text(*f), js::num((*score)?)))
            })
            .collect();
        let totals = &self.metrics.totals;
        json!({
            "total": totals.total, "subjects": totals.subjects,
            "bots": totals.bots, "meanScore": js::num(totals.mean_score),
            "maxScore": js::num(totals.max_score),
            "byLevel": by("level"), "byDoor": by("door"),
            "byDecision": by("decision"), "byPhase": by("phase"),
            "byCountry": by("country"), "byBand": by("band"),
            "bySignal": by("signal"),
            "bySignalLevel": pairs("signal-level"),
            "bySignalFeedback": pairs("signal-feedback"),
            "scoreQuantiles": quantiles,
            "feedback": { "confirmed": self.at("feedback", "confirmed"),
                          "denied": self.at("feedback", "denied") },
            "series": series
        })
    }

    /// `calibrate()`: how the levels and the factors compare with the
    /// shares asked for and with what people answered. It suggests, and
    /// changes nothing. `lines` and `targets` are MEDIUM's and HIGH's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn calibrate(
        &self,
        lines: (f64, f64),
        targets: (f64, f64),
        factors: &Factors,
    ) -> Json {
        let total = self.metrics.totals.total;
        let share = |levels: &[&str]| {
            let of: i64 = levels.iter().map(|l| self.at("level", l)).sum();
            if total == 0 {
                0.0
            } else {
                of as f64 / total as f64
            }
        };
        let enough = total >= MIN_ASSESSMENTS_FOR_THRESHOLDS;
        let suggested = |target: f64| {
            let asked = 1.0 - target;
            let all = self.quantiles.iter().filter(|_| enough);
            let found = all.into_iter().find(|(f, _)| *f == asked);
            found.and_then(|(_, score)| *score).map(js::num)
        };
        let (denied, confirmed) = (
            self.at("feedback", "denied"),
            self.at("feedback", "confirmed"),
        );
        let answered = denied + confirmed;
        let baseline = if answered == 0 {
            0.0
        } else {
            denied as f64 / answered as f64
        };
        let signals: Vec<Json> = SIGNALS
            .iter()
            .filter(|(id, _, _)| *id != "reported-not-me")
            .map(|(id, built_in, _)| {
                let answers = |of| self.of_signal("signal-feedback", id, of);
                let denied = answers("denied");
                let all = denied + answers("confirmed");
                let current = factors.of(id);
                let (suggested, advice) =
                    advise(denied, all, baseline, current);
                json!({ "signal": id, "factor": js::num(current),
                        "builtIn": js::num(*built_in),
                        "fired": self.at("signal", id),
                        "high": self.of_signal("signal-level", id, "HIGH"),
                        "answered": all, "notMe": denied,
                        "suggested": suggested.map(js::num),
                        "advice": advice })
            })
            .collect();
        json!({
            "assessments": total, "answered": answered,
            "notMeRate": js::num(baseline),
            "minimums": { "assessments": MIN_ASSESSMENTS_FOR_THRESHOLDS,
                          "answersPerSignal": MIN_ANSWERS_PER_SIGNAL },
            "thresholds": {
                "medium": { "current": js::num(lines.0),
                    "share": js::num(share(&["MEDIUM", "HIGH"])),
                    "target": js::num(targets.0),
                    "suggested": suggested(targets.0) },
                "high": { "current": js::num(lines.1),
                    "share": js::num(share(&["HIGH"])),
                    "target": js::num(targets.1),
                    "suggested": suggested(targets.1) }
            },
            "signals": signals,
            "invalidFactors": factors.invalid
        })
    }
}

/// What the answers say of one signal's factor.
fn advise(
    denied: i64,
    answered: i64,
    baseline: f64,
    current: f64,
) -> (Option<f64>, String) {
    if answered < MIN_ANSWERS_PER_SIGNAL {
        let short = format!(
            "not enough answers ({answered} of {MIN_ANSWERS_PER_SIGNAL})"
        );
        return (None, short);
    }
    if baseline <= 0.0 {
        let none = "nobody has answered \"not me\" yet: no baseline";
        return (None, none.into());
    }
    let lift = (denied as f64 / answered as f64) / baseline;
    let raw = (current * lift).clamp(0.1, 100.0);
    let suggested = js::number_of_text(&to_precision(raw, 2));
    let advice = if suggested > current * 1.25 {
        "raise"
    } else if suggested < current / 1.25 {
        "lower"
    } else {
        "keep"
    };
    (Some(suggested), advice.into())
}

/// The value at a fraction of a sorted list.
fn percentile(sorted: &[i64], p: f64) -> i64 {
    let at = (p * sorted.len() as f64).floor() as usize;
    let last = sorted.len().saturating_sub(1);
    sorted.get(at.min(last)).copied().unwrap_or(0)
}

/// The two pages of a realm's risk.
#[derive(Clone, Debug, Default)]
pub struct ViewAsk {
    pub level: String,
    pub subject: String,
    pub limit: i64,
    pub offset: i64,
    pub subjects_limit: i64,
    pub subjects_offset: i64,
}

/// What a purge removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Purged {
    pub assessments: u64,
    pub counts: u64,
    pub sessions: u64,
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Engine {
    /// Whether a history reaches the database.
    // Hot path: no span.
    pub fn in_database(&self) -> bool {
        self.store.in_database() && self.ports.sealed()
    }

    fn signals(&self, more: impl Fn(&str, f64) -> Json) -> Vec<Json> {
        let all = SIGNALS.iter().map(|(id, factor, what)| {
            let mut row = json!({ "signal": id, "what": what });
            if let (Some(row), Json::Object(more)) =
                (row.as_object_mut(), more(id, *factor))
            {
                row.extend(more);
            }
            row
        });
        all.collect()
    }

    /// `metrics(realm, windowMs)`, of the ambient realm. `breached` is the
    /// breached-password screening's own count.
    #[tracing::instrument(level = "debug", skip(self, breached))]
    pub async fn metrics(
        &self,
        window_ms: i64,
        breached: Json,
    ) -> Result<Json, Refusal> {
        let realm = realm::current_id();
        let span = window_ms.max(HOUR_MS);
        let bucket = if span <= HOUR_MS {
            5 * MINUTE_MS
        } else if span <= 2 * DAY_MS {
            HOUR_MS
        } else {
            DAY_MS
        };
        let since = self.ports.now_ms() - span;
        let targets = (
            self.line("risk.calibrationMediumPercent"),
            self.line("risk.calibrationHighPercent"),
        );
        let fractions: Vec<f64> = [1.0 - targets.0, 1.0 - targets.1]
            .into_iter()
            .filter(|f| *f > 0.0 && *f <= 1.0)
            .collect();
        let history = self.history();
        let counted = history.metrics(&realm, since, bucket, &fractions).await;
        let counted = Counted::of(counted.map_err(Refusal::store)?, &fractions);
        let standings = history.standing_levels(&realm).await;
        let standings = standings.map_err(Refusal::store)?;
        let factors = self.factors();
        let lines = (self.medium(), self.high());
        let signals = self.signals(|id, built_in| {
            json!({ "factor": js::num(factors.of(id)),
                    "builtIn": js::num(built_in),
                    "fired": counted.at("signal", id) })
        });
        Ok(json!({
            "realm": realm, "windowMs": span, "since": since,
            "bucketMs": bucket, "database": self.in_database(),
            "enforced": self.enforced(),
            "thresholds": { "medium": js::num(lines.0),
                            "high": js::num(lines.1) },
            "assessments": counted.to_json(),
            "calibration": counted.calibrate(lines, targets, &factors),
            "standings": standings, "signals": signals,
            "process": self.process(breached)
        }))
    }

    /// What this process has done since it started, whichever realm for.
    fn process(&self, breached: Json) -> Json {
        let tally = lock(&self.tally).clone();
        let mut sorted: Vec<i64> = tally.durations.into_iter().collect();
        sorted.sort_unstable();
        let samples = count(sorted.len());
        let mean = if samples == 0 {
            0.0
        } else {
            sorted.iter().sum::<i64>() as f64 / samples as f64
        };
        json!({
            "since": tally.since, "assessed": tally.assessed,
            "failed": tally.failed,
            "durationMs": { "samples": samples, "mean": js::num(mean),
                "p50": percentile(&sorted, 0.5),
                "p95": percentile(&sorted, 0.95),
                "p99": percentile(&sorted, 0.99),
                "max": sorted.last().copied().unwrap_or(0) },
            "reactions": { "taken": tally.taken, "observed": tally.observed,
                           "failed": tally.refused },
            "rescore": tally.rescored, "breachedPasswords": breached
        })
    }

    /// `view()`: a page of the realm's assessments of the last week, and
    /// one of its people's standings.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn view(&self, ask: &ViewAsk) -> Result<Json, Refusal> {
        let realm = realm::current_id();
        let filter = AssessmentFilter {
            since: self.ports.now_ms() - 7 * DAY_MS,
            level: ask.level.clone(),
            subject: ask.subject.clone(),
            limit: ask.limit,
            offset: ask.offset,
        };
        let history = self.history();
        let assessed = history.list_assessments(&realm, &filter).await;
        let mut assessed = json!(assessed.map_err(Refusal::store)?);
        for row in assessed["rows"].as_array_mut().into_iter().flatten() {
            // Kept for the engine: the address in full, though sealed, and
            // the keys a client proved are nobody's to read here.
            for own in ["addressSealed", "jkt", "certFingerprint"] {
                row.as_object_mut().map(|row| row.remove(own));
            }
        }
        let (limit, offset) = (ask.subjects_limit, ask.subjects_offset);
        let people = history.list_standings(&realm, limit, offset).await;
        let people = people.map_err(Refusal::store)?;
        Ok(json!({
            "assessments": assessed, "subjects": people.rows,
            "subjectsTotal": people.total, "inDatabase": self.in_database(),
            "signals": self.signals(|_, factor| {
                json!({ "factor": js::num(factor) })
            })
        }))
    }

    /// A page of one person's assessments of the last `days`, the newest
    /// first. A person with no subject has none: an empty one would ask for
    /// everybody's.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn sign_ins_of(
        &self,
        subject: &str,
        days: i64,
        limit: i64,
        offset: i64,
    ) -> Result<Page<AssessmentRow>, Refusal> {
        if subject.is_empty() {
            return Ok(Page::default());
        }
        let window = days.saturating_mul(DAY_MS);
        let filter = AssessmentFilter {
            since: self.ports.now_ms().saturating_sub(window),
            subject: subject.to_string(),
            limit,
            offset,
            ..AssessmentFilter::default()
        };
        let realm = realm::current_id();
        let found = self.history().list_assessments(&realm, &filter).await;
        found.map_err(Refusal::store)
    }

    /// `geography()`: the realm's people by place, of a window or of the
    /// sessions that are live.
    #[tracing::instrument(level = "debug", skip(self, continents))]
    pub async fn geography(
        &self,
        window_ms: Option<i64>,
        continents: Vec<(String, String)>,
    ) -> Result<Geography, Refusal> {
        let realm = realm::current_id();
        let now = self.ports.now_ms();
        let sessions = window_ms.is_none().then(|| {
            let all = self.ports.live_sessions().into_iter();
            let of_realm = all.filter(|one| one.realm.id == realm);
            of_realm.map(|one| one.id).collect::<Vec<String>>()
        });
        let live_sessions = sessions.as_ref().map(Vec::len);
        let since = window_ms.map_or(0, |ms| now - ms.max(HOUR_MS));
        let ask = GeographyAsk {
            since,
            sessions,
            continents,
        };
        let rows = self.history().geography(&realm, &ask).await;
        Ok(Geography {
            rows: rows.map_err(Refusal::store)?,
            since,
            live_sessions,
            in_database: self.in_database(),
        })
    }

    /// `purge()`: what is past its retention, a batch at a time.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn purge(&self) -> Result<Purged, Refusal> {
        let now = self.ports.now_ms();
        let history = self.history();
        let kept = "risk.historyRetentionDays";
        let gone = |of, key: &'static str| async move {
            let before = now - self.number(key) * DAY_MS;
            let mut total = 0;
            loop {
                let gone = history.purge_history(of, before, PURGE_BATCH);
                let gone = gone.await.map_err(Refusal::store)?;
                total += gone;
                if gone < PURGE_BATCH.unsigned_abs() {
                    return Ok::<u64, Refusal>(total);
                }
            }
        };
        let aged = "risk.assessmentRetentionDays";
        Ok(Purged {
            assessments: gone(History::Assessments, aged).await?,
            counts: gone(History::Counts, kept).await?,
            sessions: gone(History::Sessions, kept).await?,
        })
    }
}
