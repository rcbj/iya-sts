// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PEOPLE READ FROM THEIR SOURCES (`refreshPerson()`, `refreshAtSignIn()`,
//! `runScheduled()`).
//!
//! A person's sources are asked side by side, so a slow one is waited for
//! once and not after another. What a source last did is written where no
//! unit of work is open: it is told of the source and not of the sign-in,
//! and many sign-ins that fail together would each refuse the others over
//! that one row.

use futures_util::future::join_all;
use futures_util::StreamExt;
use serde_json::{json, Value as Json};
use sts_attribute_sources::definition::{host_allowed, host_problem};
use sts_attribute_sources::pool::Row;
use sts_attribute_sources::{person, status, Source, Unread};
use sts_authn_api::ports::{BoxFuture, SourceRefusal};
use sts_cluster::schedule::RunContext;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit::{self, Ended};
use sts_core::{realm, time};

use super::register::{write, Reading, Turns};
use super::{now_ms, AttributeSources, REFRESH_JOB};

/// How many people a scheduled run writes in one act. Whoever else writes
/// to the directory waits for one.
const TOGETHER: usize = 100;
/// How often a write that met somebody else's is made again.
const TRIES: usize = 3;

/// What somebody is read for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    SignIn,
    Schedule,
    OnDemand,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::SignIn => "sign-in",
            Mode::Schedule => "schedule",
            Mode::OnDemand => "on-demand",
        }
    }
}

/// One source to ask about one person.
#[derive(Clone)]
pub(super) struct Due {
    pub username: String,
    pub source: Source,
    pub key: String,
}

pub(super) type Asked = Result<Option<Row>, Unread>;

/// What came of it.
#[derive(Default)]
pub(super) struct Outcome {
    /// A source that could not be read refuses the sign-in.
    pub refused: bool,
    pub failures: Vec<(String, Unread)>,
    pub changed: Vec<String>,
}

impl AttributeSources {
    fn whole(&self, key: &str, default: i64, most: i64) -> usize {
        let given = self.shared.deps.settings.value_of(key).as_int();
        let n = if given == 0 { default } else { given };
        usize::try_from(n.clamp(1, most)).unwrap_or(1)
    }

    /// The sources a person is to be read from now, and by what; `None` for
    /// nobody. `only` is one source's id, or ''.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn due(
        &self,
        username: &str,
        mode: Mode,
        only: &str,
    ) -> Option<Vec<Due>> {
        let sources = self.sources();
        self.of_person(username, |entry| {
            sources
                .into_iter()
                .filter(|one| one.enabled())
                .filter(|one| only.is_empty() || one.id() == only)
                .filter(|one| match mode {
                    Mode::SignIn => {
                        one.has_mode("sign-in")
                            || (one.has_mode("once")
                                && !person::seen(entry, one.id()))
                    }
                    _ => one.has_mode(mode.name()) || !only.is_empty(),
                })
                .map(|source| Due {
                    username: username.to_string(),
                    key: person::key_of(entry, &source).to_string(),
                    source,
                })
                .filter(|due| !due.key.is_empty())
                .collect()
        })
    }

    /// `lookup()`: what a source holds under a key. Only a sign-in is
    /// answered from what another found a moment before.
    #[tracing::instrument(level = "debug", skip_all, fields(id = source.id()))]
    pub(super) async fn lookup(
        &self,
        source: &Source,
        key: &str,
        cached: bool,
    ) -> Asked {
        let here = realm::current_id();
        let settings = &self.shared.deps.settings;
        // Asked at each lookup and not only where a definition is stored: the
        // patterns may have changed since, and an LDAP client writes the
        // entry as it likes.
        let patterns = settings.text_named("attributeSources.hostPatterns");
        let host = source.text("host");
        if !host_allowed(&patterns, host) {
            let problem = host_problem(host);
            return Err(Unread::new(problem.code, problem.why));
        }
        let definition = source.stored();
        let now = now_ms();
        if cached {
            let held =
                self.lookups.get(&here, source.id(), key, &definition, now);
            if let Some(row) = held {
                self.counter.hit();
                return Ok(row);
            }
        }
        self.counter.miss();
        let size = self.whole("attributeSources.poolSize", 4, 64);
        let row = self.pools.lookup(&here, source, key, size).await?;
        self.lookups.put(
            &here,
            source.id(),
            key,
            definition,
            row.clone(),
            now_ms(),
        );
        Ok(row)
    }

    /// [`AttributeSources::lookup`], and what the source's row says of it
    /// (`noteStatus()`): a failure always, and a success where it is the end
    /// of a failure. For a caller with no unit of work open.
    #[tracing::instrument(level = "debug", skip_all)]
    // Boxed, with the one lifetime named: many of these are held side by
    // side, and the compiler cannot call that `Send` otherwise.
    pub(super) fn asked<'a>(
        &'a self,
        due: &'a Due,
        cached: bool,
    ) -> BoxFuture<'a, Asked> {
        Box::pin(async move {
            let answer = self.lookup(&due.source, &due.key, cached).await;
            self.note(due.source.id(), answer.as_ref().err());
            answer
        })
    }

    fn note(&self, id: &str, failure: Option<&Unread>) {
        let now = time::iso_now();
        let held = self.status.get(id);
        if failure.is_none() && !status::has_failed(held.as_ref()) {
            return;
        }
        let next = |was: Option<&Json>| match failure {
            Some(e) => status::failed(was, e, &now),
            None => status::cleared(was, &now),
        };
        // In place where there is a row, so two failures at once count two.
        if self
            .status
            .update(id, |row| *row = next(Some(&*row)))
            .is_none()
        {
            self.status.set(id, next(None));
        }
    }

    /// Asks each source, side by side. Never with anything held.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn ask_all(
        &self,
        due: &[Due],
        cached: bool,
    ) -> Vec<Asked> {
        join_all(due.iter().map(|one| self.asked(one, cached))).await
    }

    /// Writes what they answered, and says what came of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn settle(
        &self,
        turns: Turns,
        mode: Mode,
        due: Vec<Due>,
        answers: Vec<Asked>,
    ) -> Outcome {
        self.settle_while(turns, mode, due, answers, &|| true)
            .unwrap_or_default()
    }

    /// [`AttributeSources::settle`] for a run that may be another node's by
    /// now: `None`, with nothing written, where `mine` says so.
    fn settle_while(
        &self,
        turns: Turns,
        mode: Mode,
        due: Vec<Due>,
        answers: Vec<Asked>,
        mine: &dyn Fn() -> bool,
    ) -> Option<Outcome> {
        let mut out = Outcome::default();
        let mut readings = Vec::new();
        for (one, answer) in due.into_iter().zip(answers) {
            match answer {
                Ok(Some(row)) => readings.push(reading(one, row)),
                Ok(None) => {}
                Err(e) => out.failed(mode, &one.username, &one.source, e),
            }
        }
        if readings.is_empty() {
            return Some(out);
        }
        let written = write(&self.shared.door, turns, &readings, mine)?;
        for (one, done) in readings.iter().zip(written) {
            match done {
                Ok(changed) => out.changed.extend(changed),
                Err(e) => out.failed(mode, &one.username, &one.source, e),
            }
        }
        Some(out)
    }

    /// `refreshAtSignIn()`. A failure of the register itself costs the
    /// refresh and never the sign-in; one of a source that says `refuse`
    /// costs the sign-in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn sign_in(
        &self,
        username: &str,
        address: &str,
    ) -> Result<(), SourceRefusal> {
        let Some(me) = self.me.upgrade() else {
            return Ok(());
        };
        let who = username.to_string();
        let due = self.shared.waiting(address.to_string(), move || {
            me.due(&who, Mode::SignIn, "")
        });
        let due = match due.await {
            Ok(due) => due.unwrap_or_default(),
            Err(why) => {
                tracing::error!(
                    "{}attribute sources: the sources of {username} could \
                     not be looked up; the sign-in goes on: {why}",
                    tag(codes::STS_ATTR_0002)
                );
                return Ok(());
            }
        };
        if due.is_empty() {
            return Ok(());
        }
        let answers = unit::outside(self.ask_all(&due, true)).await;
        let answers = answers.map_err(|refusal| not_stored(&refusal))?;
        // Kept for where nobody is there to write them.
        let refuses = |(one, answer): (&Due, &Asked)| {
            (answer.is_err() && one.source.refuses())
                .then(|| one.source.id().to_string())
        };
        let mut lost: Vec<String> =
            due.iter().zip(&answers).filter_map(refuses).collect();
        if let Some(me) = self.me.upgrade() {
            let settled = self.shared.waiting(address.to_string(), move || {
                me.settle(Turns::Taken, Mode::SignIn, due, answers)
            });
            match settled.await {
                Ok(out) => lost = out.refusing(),
                Err(why) => tracing::error!(
                    "{}attribute sources: what the sources of {username} \
                     answered was not written: {why}",
                    tag(codes::STS_ATTR_0002)
                ),
            }
        }
        verdict(username, &lost)
    }

    /// The same for a caller that is on the blocking pool already and has
    /// the request's address on it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn sign_in_here(
        &self,
        rt: &tokio::runtime::Handle,
        username: &str,
    ) -> Result<(), SourceRefusal> {
        self.shared.door.refresh();
        let due = self.due(username, Mode::SignIn, "").unwrap_or_default();
        if due.is_empty() {
            return Ok(());
        }
        let asked = unit::outside(self.ask_all(&due, true));
        let answers =
            rt.block_on(asked).map_err(|refusal| not_stored(&refusal))?;
        self.shared.door.refresh();
        let out = self.settle(Turns::Taken, Mode::SignIn, due, answers);
        verdict(username, &out.refusing())
    }

    /// `runScheduled()`: for each source whose interval is due, or that was
    /// asked for, the next page of the realm's people.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn scheduled(
        &self,
        ctx: &RunContext,
    ) -> Result<Json, String> {
        let asked_for = ctx.params["source"].as_str().unwrap_or("");
        let batch = self.whole("attributeSources.refreshBatch", 200, 5000);
        let mut done: Vec<Json> = Vec::new();
        let stopped = |done: Vec<Json>| {
            Ok(json!({ "sources": done, "stopped": "no longer the owner" }))
        };
        let me = self.me.upgrade().ok_or("the service is stopping")?;
        let sources = self
            .shared
            .waiting(String::new(), move || me.sources())
            .await?;
        for source in sources {
            let id = source.id();
            let run_key = status::run_key(id);
            let was = status::run_of(
                self.status.get(&run_key).as_ref(),
                self.status.get(id).as_ref(),
            );
            let since = now_ms() as f64 - was.cycle_ended_at;
            let due = source.enabled()
                && source.has_mode("schedule")
                && since >= source.interval_ms();
            if !(id == asked_for || was.open || due) {
                continue;
            }
            if !(ctx.still_owner)() {
                return stopped(done);
            }
            let me = self.me.upgrade().ok_or("the service is stopping")?;
            let (named, after) = (id.to_string(), was.cursor.clone());
            let (people, next, page) = self
                .shared
                .waiting(String::new(), move || {
                    let (names, next) = me.page(&after, batch);
                    let page: Vec<Due> = names
                        .iter()
                        .filter_map(|n| me.due(n, Mode::Schedule, &named))
                        .flatten()
                        .collect();
                    (names.len(), next, page)
                })
                .await?;
            let failures = self.page_read(ctx, page).await?;
            let Some(failures) = failures else {
                return stopped(done);
            };
            if !(ctx.still_owner)() {
                return stopped(done);
            }
            let at = now_ms();
            let next = next.as_deref();
            let now = time::iso_now();
            let row = status::after_page(&was, next, people, at, &now);
            // One removed meanwhile has no row to be left behind.
            if self.sources().iter().any(|one| one.id() == id) {
                self.status.set(&run_key, row);
                if failures == 0 {
                    self.cleared(id, &now);
                }
            }
            done.push(json!({
                "source": id, "people": people, "ended": next.is_none(),
                "failures": failures,
            }));
        }
        Ok(json!({ "sources": done }))
    }

    // A page without a failure says so, whatever the row said.
    fn cleared(&self, id: &str, now: &str) {
        let row = self
            .status
            .update(id, |row| *row = status::cleared(Some(&*row), now));
        if row.is_none() {
            self.status.set(id, status::cleared(None, now));
        }
    }

    // The people of a page, asked for as many at a time as the source has
    // connections and written some at a time. How many failed; `None` where
    // the run is another node's meanwhile.
    async fn page_read(
        &self,
        ctx: &RunContext,
        page: Vec<Due>,
    ) -> Result<Option<usize>, String> {
        let at_once = self.whole("attributeSources.poolSize", 4, 64);
        let mut failures = 0;
        for some in page.chunks(TOGETHER) {
            if !(ctx.still_owner)() {
                return Ok(None);
            }
            let mut waits = Vec::with_capacity(some.len());
            for one in some {
                waits.push(self.asked(one, false));
            }
            let answers: Vec<Asked> = futures_util::stream::iter(waits)
                .buffered(at_once)
                .collect()
                .await;
            match self.stored(ctx, some.to_vec(), answers).await? {
                Some(failed) => failures += failed,
                None => return Ok(None),
            }
        }
        Ok(Some(failures))
    }

    // Some people's rows, in a unit of work of their own: what somebody else
    // wrote meanwhile is read, and the rows are put onto that. How many
    // failed; `None` where the run is another node's meanwhile.
    async fn stored(
        &self,
        ctx: &RunContext,
        due: Vec<Due>,
        answers: Vec<Asked>,
    ) -> Result<Option<usize>, String> {
        let shared = &self.shared;
        let mut why = String::new();
        for _ in 0..TRIES {
            let me = self.me.upgrade().ok_or("the service is stopping")?;
            let (due, answers) = (due.clone(), answers.clone());
            let mine = ctx.still_owner.clone();
            let work = shared.waiting(String::new(), move || {
                let (taken, mode) = (Turns::Taken, Mode::Schedule);
                me.settle_while(taken, mode, due, answers, &|| mine())
            });
            let units = &shared.deps.units;
            match units.run(REFRESH_JOB, work, Result::is_ok).await {
                Ended::Committed(out) | Ended::RolledBack(out) => {
                    return Ok(out?.map(|out| out.failures.len()));
                }
                Ended::Refused(_, refusal) if refusal.is_of_the_work() => {
                    why = refusal.to_string();
                }
                Ended::Refused(_, refusal) => return Err(refusal.to_string()),
            }
        }
        Err(why)
    }
}

fn reading(due: Due, row: Row) -> Reading {
    Reading {
        username: due.username,
        source: due.source,
        key: due.key,
        row,
    }
}

// What the sign-in had written could not be stored before a source was
// asked: there is no session to go on with.
fn not_stored(refusal: &unit::Refusal) -> SourceRefusal {
    tracing::warn!(
        "{}attribute sources: no source was asked: {refusal}",
        tag(refusal.code)
    );
    SourceRefusal {
        code: refusal.code,
        why: "The sign-in could not be stored. Try again.".to_string(),
    }
}

fn verdict(username: &str, lost: &[String]) -> Result<(), SourceRefusal> {
    if lost.is_empty() {
        return Ok(());
    }
    let failed = lost.join(", ");
    tracing::warn!(
        "{}attribute sources: the sign-in of {username} is refused: \
         {failed} could not be read and says refuse.",
        tag(codes::STS_ATTR_0012)
    );
    Err(SourceRefusal {
        code: codes::STS_ATTR_0012,
        why: format!(
            "An attribute source this sign-in depends on ({failed}) could \
             not be read."
        ),
    })
}

impl Outcome {
    fn failed(
        &mut self,
        mode: Mode,
        username: &str,
        source: &Source,
        e: Unread,
    ) {
        let refuses = source.refuses();
        tracing::warn!(
            "{}attribute sources: {} could not refresh {username} ({}); {} {}",
            tag(e.code),
            source.id(),
            mode.name(),
            if refuses && mode == Mode::SignIn {
                "the sign-in is refused."
            } else {
                "what the entry holds stands."
            },
            e.why
        );
        self.refused |= refuses;
        self.failures.push((source.id().to_string(), e));
    }

    /// The sources named in a refusal: every one that failed, as Node names
    /// them, where one of them refuses.
    fn refusing(&self) -> Vec<String> {
        if !self.refused {
            return Vec::new();
        }
        self.failures.iter().map(|(id, _)| id.clone()).collect()
    }
}
