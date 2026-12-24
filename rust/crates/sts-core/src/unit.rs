// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A unit of work: one operation's writes, private until all of them are
//! stored, then published at once (`rust/UNITS_OF_WORK.md`, section 5; what
//! `persistence/write_scope.js` does in Node with undo images and waits).
//!
//! * [`Units::run`] is the door: it runs an operation in a unit and ends it,
//!   by a commit or a rollback.
//! * Inside, a store finds its own write set through [`staged`], and the
//!   operation says the few things only it knows: [`savepoint`], [`step`],
//!   [`compensate`], [`after_commit`], [`within`], [`outside`], [`waiting`].
//! * What a commit does is the [`Committer`]'s: the store's
//!   (`sts-store/src/unit_commit.rs`), or [`InMemory`] where nothing is
//!   written down.
//!
//! **The unit is AMBIENT**, a task-local like the realm, so the stores keep
//! their methods. `tokio::spawn` does not carry it: a task started with a
//! bare spawn writes as nobody's, which is why there are [`within`] and
//! [`background`] and `sts-guards` refuses the bare one in a crate that
//! writes.
//!
//! **A unit is ended in a task of its own.** The caller is a request, and a
//! request whose client went away is dropped where it stands. Dropped before
//! its end, a unit is rolled back: the write set goes with it, and only its
//! compensations have work to do. Dropped during its commit, it finishes.
//!
//! **Off by default** (`persistence.atomicUnits`): [`Units::run`] then runs
//! the operation as it is, and every store writes to the shared copy at once.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use indexmap::{IndexMap, IndexSet};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Duration, Instant};

use crate::cells::{
    check, publish, Conflict, Kind, Opening, Part, Place, Publication, Staged,
};
use crate::errors::{codes, ErrorCode};
use crate::log::tag;
use crate::realm;
use crate::settings::{Settings, Source};

/// The keys one unit may write before it is told to declare steps
/// (`PersistenceProperties.MAX_IDS`).
pub const MOST_KEYS: usize = 100_000;

const SWITCH: &str = "persistence.atomicUnits";

pub type Later<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Effect = Box<dyn FnOnce() -> Later<()> + Send>;
type Undo = Box<dyn FnOnce() -> Later<Result<(), String>> + Send>;

/// Why an operation's unit was not committed. Nothing of it was kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    /// The same request sent again is refused again: no `Retry-After`.
    pub permanent: bool,
    pub conflict: Option<Box<Conflict>>,
    pub why: String,
}

impl Refusal {
    fn of(code: ErrorCode, why: impl Into<String>) -> Refusal {
        Refusal {
            code,
            permanent: false,
            conflict: None,
            why: why.into(),
        }
    }

    /// The store could not take it, and may take it later.
    // Hot path (a refusal is built, not entered): no span.
    pub fn not_stored(why: impl Into<String>) -> Refusal {
        Refusal::of(codes::STS_STORE_0066, why)
    }

    /// The store can never take it.
    // Hot path (a refusal is built, not entered): no span.
    pub fn permanent(why: impl Into<String>) -> Refusal {
        Refusal {
            permanent: true,
            ..Refusal::of(codes::STS_STORE_0183, why)
        }
    }

    /// Whether the work itself is why, and not a store that is briefly out:
    /// the next item of a bulk operation may do better, and another try at
    /// this one now would not.
    // Hot path (a refusal is read, not entered): no span.
    pub fn is_of_the_work(&self) -> bool {
        self.permanent || self.conflict.is_some()
    }

    /// Whether another unit's commit is why, and in which store.
    // Hot path (a refusal is built, not entered): no span.
    pub fn conflict_in(&self) -> Option<&str> {
        self.conflict.as_ref().map(|c| c.place.store.as_str())
    }
}

impl From<Conflict> for Refusal {
    fn from(c: Conflict) -> Refusal {
        let why = format!(
            "\"{}\" in realm \"{}\" {}",
            c.place.store,
            c.place.realm,
            if c.within {
                "was changed by two parts of the operation at once"
            } else {
                "was changed by another operation that committed first"
            }
        );
        Refusal {
            conflict: Some(Box::new(c)),
            ..Refusal::of(codes::STS_STORE_0217, why)
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// What became of a bulk operation ([`Units::in_steps`]).
#[derive(Debug, Default)]
pub struct Steps {
    /// Items left as they were, each refused alone: the store can never
    /// take it, or another operation changed the same row first.
    pub passed_over: usize,
    /// The refusal it stopped at, where the store took no more. The steps
    /// before stand.
    pub stopped: Option<Refusal>,
}

/// A row: the address of the rows it is among, and its key.
pub type At = (usize, String);

/// Whether what an operation was let act on still holds, of the committed
/// rows. It waits for nothing.
pub type Provided = Arc<dyn Fn() -> bool + Send + Sync>;

/// A unit handed over to be committed.
pub struct Work {
    pub name: String,
    pub parts: Vec<Arc<dyn Part>>,
    pub publication: Arc<Publication>,
    /// What it was let act on ([`provided`]), and of which row each is.
    pub provided: Vec<(At, Provided)>,
    pub time: Time,
}

/// HOW LONG AN OPERATION MAY STILL WAIT for a store that is busy.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    /// When it, or its step, began.
    began: Instant,
    /// When the first of the claims it won runs out ([`no_later_than`]).
    until: Option<Instant>,
}

impl Default for Time {
    fn default() -> Time {
        Time {
            began: Instant::now(),
            until: None,
        }
    }
}

/// What is left at the least of a request's own limit: one that has taken
/// long already may still ask the store once.
const ONCE_MORE: Duration = Duration::from_secs(5);
/// What a claim has to last beyond a wait: the write it is for.
const TO_WRITE: Duration = Duration::from_secs(2);

impl Time {
    /// What is left of `whole`, a request's limit. A claim is somebody
    /// else's once it has run out, so nobody waits past that.
    // Hot path (every operation whose standing is asked again): no span.
    pub fn left(&self, whole: Duration) -> Duration {
        let left = whole.saturating_sub(self.began.elapsed());
        let left = left.max(ONCE_MORE.min(whole));
        match self.until {
            Some(until) => {
                left.min(until.saturating_duration_since(Instant::now()))
            }
            None => left,
        }
    }

    /// No longer than `most` from now.
    // Hot path: no span.
    pub fn at_most(mut self, most: Duration) -> Time {
        let most = Instant::now() + most;
        self.until = Some(self.until.map_or(most, |until| until.min(most)));
        self
    }
}

impl Work {
    /// Step 1 of a commit: every write against what is committed by now
    /// ([`check`]), and whether the operation may still act.
    // Hot path (every commit): no span.
    pub fn check(&self) -> Result<(), Refusal> {
        check(&self.parts)?;
        match self.provided.iter().find(|(_, holds)| !holds()) {
            Some(((_, key), _)) => Err(Conflict {
                place: Place {
                    kind: Kind::Directory,
                    store: "who may act".to_string(),
                    realm: realm::current_id(),
                },
                key: key.clone(),
                within: false,
            }
            .into()),
            None => Ok(()),
        }
    }
}

/// Checks, stores and publishes a unit. `Err` means none of the three was
/// done for good: the store holds nothing of it and nothing was published.
pub trait Committer: Send + Sync {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>>;
}

/// The committer where nothing is written down: a check and a publication,
/// one unit at a time.
#[derive(Default)]
pub struct InMemory {
    turn: Arc<Mutex<()>>,
}

impl Committer for InMemory {
    fn commit(&self, work: Work) -> Later<Result<(), Refusal>> {
        let turn = self.turn.clone();
        Box::pin(async move {
            let _one = turn.lock().unwrap_or_else(PoisonError::into_inner);
            work.check()?;
            let late = publish(&work.publication, &work.parts);
            tell_overtaken(&work, &late);
            Ok(())
        })
    }
}

/// Says which keys a writer outside every unit changed during a commit, and
/// has each written again.
#[tracing::instrument(level = "debug", skip_all)]
pub fn tell_overtaken(work: &Work, late: &[(usize, String)]) {
    for (i, key) in late {
        let Some(part) = work.parts.get(*i) else {
            continue;
        };
        part.journal(key);
        tracing::warn!(
            "{}units: a write that is no operation's changed a key of \
             \"{}\" while \"{}\" was being committed; the two were settled \
             and the key is written again.",
            tag(codes::STS_STORE_0218),
            part.place().store,
            work.name
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Open,
    Committed,
    RolledBack,
}

struct Member {
    /// What ends it early; `None` for work on a thread of its own, which
    /// runs to its end.
    stop: Option<AbortHandle>,
    done: oneshot::Receiver<()>,
}

/// One unit, or one savepoint of it.
struct Unit {
    under: Option<Arc<Unit>>,
    phase: Mutex<Phase>,
    /// Its write sets, by the address of the rows each is over: a write set
    /// holds the rows, so the address is nobody else's while it lives.
    parts: Mutex<IndexMap<usize, Arc<dyn Part>>>,
    undo: Mutex<Vec<Undo>>,
    after: Mutex<Vec<Effect>>,
    members: Mutex<Vec<Member>>,
    /// Why it may not commit, found before its end.
    refused: Mutex<Option<Refusal>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Empties what a lock holds, and lets go of the lock.
fn take<T: Default>(m: &Mutex<T>) -> T {
    std::mem::take(&mut *lock(m))
}

impl Unit {
    fn new(under: Option<Arc<Unit>>) -> Arc<Unit> {
        Arc::new(Unit {
            under,
            phase: Mutex::new(Phase::Open),
            parts: Mutex::default(),
            undo: Mutex::default(),
            after: Mutex::default(),
            members: Mutex::default(),
            refused: Mutex::default(),
        })
    }

    fn staged<V>(
        &self,
        at: usize,
        opening: &dyn Fn() -> Opening<V>,
    ) -> Option<Arc<Staged<V>>>
    where
        V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
    {
        let known = lock(&self.parts).get(&at).cloned();
        let part = match known {
            Some(p) => p,
            None => {
                let under = match &self.under {
                    Some(u) => Some(u.staged(at, opening)?),
                    None => None,
                };
                let made: Arc<dyn Part> =
                    Arc::new(Staged::new(opening(), under));
                lock(&self.parts).entry(at).or_insert(made).clone()
            }
        };
        part.as_any().downcast::<Staged<V>>().ok()
    }

    /// The write set over the rows at `at`, if there is one at this level
    /// or below it.
    fn known(&self, at: usize) -> Option<Arc<dyn Part>> {
        let mine = lock(&self.parts).get(&at).cloned();
        mine.or_else(|| self.under.as_ref()?.known(at))
    }

    fn parts(&self) -> Vec<Arc<dyn Part>> {
        lock(&self.parts).values().cloned().collect()
    }

    /// Waits for what the operation started and left running. A part that
    /// panicked did not do its share, so the unit does not commit.
    async fn members_done(&self) -> Result<(), Refusal> {
        let mut failed = false;
        loop {
            let members = take(&self.members);
            if members.is_empty() {
                break;
            }
            for m in members {
                failed = m.done.await.is_err() || failed;
            }
        }
        if failed {
            return Err(Refusal::of(
                codes::STS_STORE_0201,
                "a part of the operation did not finish",
            ));
        }
        Ok(())
    }

    /// Undoes what no write set holds, the last thing done first.
    async fn compensate(&self) {
        for m in take(&self.members) {
            if let Some(stop) = m.stop {
                stop.abort();
            }
            if m.done.await.is_err() {
                tracing::debug!("units: a part of the operation was stopped.");
            }
        }
        let mut undo = take(&self.undo);
        while let Some(f) = undo.pop() {
            if let Err(e) = f().await {
                tracing::error!(
                    "{}units: an operation was rolled back and a \
                     compensation of it failed, so what it was to undo \
                     still stands: {}",
                    tag(codes::STS_STORE_0199),
                    e
                );
            }
        }
    }

    async fn roll_back(&self) {
        *lock(&self.phase) = Phase::RolledBack;
        self.compensate().await;
    }

    fn has_undo(&self) -> bool {
        !lock(&self.undo).is_empty() || !lock(&self.members).is_empty()
    }
}

/// The guards of an operation, dropped once it has ended.
#[derive(Default)]
struct Kept {
    guards: Mutex<Vec<Box<dyn Send>>>,
    /// The ones [`hold_once`] took, by what each is of.
    once: Mutex<IndexMap<usize, Box<dyn Send>>>,
    /// Its turns ([`hold_turn`]), by what each is at.
    turns: Mutex<IndexMap<usize, Arc<dyn Turn>>>,
    /// The scopes it won a claim of ([`won`]).
    // realm: only while one request runs.
    won: Mutex<IndexSet<String>>,
    /// How long it, or its step, may still wait ([`time`]).
    time: Mutex<Time>,
    /// What it was let act on ([`provided`]), through all of its steps.
    provided: Mutex<IndexMap<(At, String), Provided>>,
}

impl Kept {
    fn let_go(&self) {
        drop(take(&self.guards));
        drop(take(&self.once));
        drop(take(&self.turns));
        drop(take(&self.provided));
    }
}

/// What the task carries: which unit is the current one, which a
/// [`step`] replaces.
struct Scope {
    units: Arc<Units>,
    name: String,
    now: Mutex<Arc<Unit>>,
    savepoint: bool,
    /// What [`hold`] was handed, dropped once the operation has ended.
    held: Arc<Kept>,
    steps: AtomicU64,
}

tokio::task_local! {
    static SCOPE: Option<Arc<Scope>>;
    /// The turn of a request that is in no unit ([`in_turn`]).
    static TURN: Arc<dyn Turn>;
    /// Set while the operation waits for somebody outside ([`waiting`]):
    /// it has no turn to give up a second time.
    static AWAY: ();
    /// The work on another thread the caller is ([`carried`]).
    static MEMBERSHIP: Arc<Membership>;
}

/// A TURN AT SOMETHING ONE OPERATION AT A TIME WORKS ON, which it gives up
/// while it waits for anybody outside this process ([`waiting`]): a slow
/// peer is then waited for by whoever asked it, and by nobody else.
pub trait Turn: Send + Sync {
    /// What the operation did so far is its unit's, or everybody's where it
    /// has none, and no longer only in what the turn is at.
    fn settle(&self);
    /// Lets the next one in.
    fn give_up(&self);
    /// Waits for a turn again. A refusal is the operation's: somebody else
    /// changed, meanwhile, what it had written and not committed.
    fn take_back(self: Arc<Self>) -> Later<Result<(), Refusal>>;
}

/// Which operation it is, for what shows each its own writes and nobody
/// another's. Its savepoints and steps are the same one.
#[derive(Clone)]
pub struct Operation(Weak<Kept>);

impl Operation {
    /// Whether nobody can be working in it any more.
    // Hot path (every read of a shared copy may ask): no span.
    pub fn ended(&self) -> bool {
        self.0.strong_count() == 0
    }
}

impl PartialEq for Operation {
    fn eq(&self, other: &Operation) -> bool {
        // The address is nobody else's while a `Weak` of it lives.
        self.0.ptr_eq(&other.0)
    }
}

/// The caller's operation; `None` outside every unit.
// Hot path (every read of a shared copy): no span.
pub fn operation() -> Option<Operation> {
    let of = |s: &Option<Arc<Scope>>| {
        s.as_ref().map(|s| Operation(Arc::downgrade(&s.held)))
    };
    SCOPE.try_with(of).ok().flatten()
}

fn scope() -> Option<Arc<Scope>> {
    SCOPE.try_with(Clone::clone).ok().flatten()
}

impl Scope {
    /// A savepoint over the current unit.
    fn savepoint(&self) -> (Arc<Scope>, Abandoned) {
        let inner = Arc::new(Scope {
            units: self.units.clone(),
            name: self.name.clone(),
            now: Mutex::new(Unit::new(Some(self.unit()))),
            savepoint: true,
            held: self.held.clone(),
            steps: AtomicU64::new(0),
        });
        (inner.clone(), Abandoned(Some(inner)))
    }

    fn unit(&self) -> Arc<Unit> {
        lock(&self.now).clone()
    }
}

/// A unit nobody ended: its operation was dropped where it stood.
struct Abandoned(Option<Arc<Scope>>);

impl Drop for Abandoned {
    fn drop(&mut self) {
        let Some(scope) = self.0.take() else {
            return;
        };
        let unit = scope.unit();
        *lock(&unit.phase) = Phase::RolledBack;
        if !unit.has_undo() {
            return;
        }
        // Moved in whole: what the operation holds is let go of after its
        // compensations.
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    unit.compensate().await;
                    drop(scope);
                });
            }
            Err(e) => tracing::error!(
                "{}units: \"{}\" was dropped with no runtime to run its \
                 compensations, so what they were to undo still stands: {}",
                tag(codes::STS_STORE_0199),
                scope.name,
                e
            ),
        }
    }
}

/// How an operation ended, with what it answered.
#[derive(Debug)]
pub enum Ended<T> {
    /// Stored and published (or units are off).
    Committed(T),
    /// The operation's own answer said to keep nothing.
    RolledBack(T),
    /// It meant to commit and could not: nothing of it was kept.
    Refused(T, Refusal),
}

/// The units of one process.
pub struct Units {
    settings: Arc<Settings>,
    committer: Mutex<Arc<dyn Committer>>,
    publication: Arc<Publication>,
}

impl Units {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(settings: Arc<Settings>) -> Arc<Units> {
        Arc::new(Units {
            settings,
            committer: Mutex::new(Arc::new(InMemory::default())),
            publication: Arc::new(Publication::default()),
        })
    }

    /// Hands the commits to the store, once there is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn commit_through(&self, committer: Arc<dyn Committer>) {
        *lock(&self.committer) = committer;
    }

    /// `persistence.atomicUnits`, on only where somebody SET it: the row's
    /// own default is Node's, `true`, and this runtime ships it off until
    /// every door is converted.
    // Hot path (every request asks): no span.
    pub fn on(&self) -> bool {
        if matches!(
            self.settings.source_named(SWITCH),
            Source::Default | Source::Defaults
        ) {
            return cfg!(feature = "units-on");
        }
        self.settings.value_of(SWITCH).as_bool()
    }

    /// Several keys read as of one moment: nothing is published while `f`
    /// runs. It may not wait for anything.
    // Hot path: no span.
    pub fn view<R>(&self, f: impl FnOnce() -> R) -> R {
        self.publication.view(f)
    }

    /// What the units are published through, for what copies rows of a
    /// store and has to copy whole units.
    // Hot path (asked once, by a store): no span.
    pub fn publication(&self) -> Arc<Publication> {
        self.publication.clone()
    }

    /// Runs an operation in a unit of its own and ends it: committed when
    /// `keep` says so of its answer. An operation already in a unit is part
    /// of that one.
    // Hot path (every request): no span.
    pub async fn run<T>(
        self: &Arc<Self>,
        name: &str,
        work: impl Future<Output = T>,
        keep: impl FnOnce(&T) -> bool,
    ) -> Ended<T> {
        if !self.on() || scope().is_some() {
            return Ended::Committed(work.await);
        }
        // Not through `run_stored()`: every request's future is in here, and
        // one more around it doubles the time the compiler takes for it.
        let (scope, abandoned) = self.opened(name);
        let out = SCOPE.scope(Some(scope.clone()), work).await;
        let keep = keep(&out);
        self.closed(scope, abandoned, out, keep).await
    }

    /// [`Units::run`], AND WHATEVER THE SWITCH SAYS: what `work` wrote is
    /// stored before this answers, and nobody saw it earlier. Where the store
    /// refuses it, none of it is left in memory for a later flush to write.
    /// For what another node does as soon as it finds it not done, such as
    /// whatever is written under a claim.
    // Hot path (every request, where units are on): no span.
    pub async fn run_stored<T>(
        self: &Arc<Self>,
        name: &str,
        work: impl Future<Output = T>,
        keep: impl FnOnce(&T) -> bool,
    ) -> Ended<T> {
        if scope().is_some() {
            return Ended::Committed(work.await);
        }
        let (scope, abandoned) = self.opened(name);
        let out = SCOPE.scope(Some(scope.clone()), work).await;
        let keep = keep(&out);
        self.closed(scope, abandoned, out, keep).await
    }

    /// [`Units::run_stored`] for work on a thread that may wait, which
    /// `runtime` is asked to end it from.
    #[tracing::instrument(level = "debug", skip(self, runtime, work, keep))]
    pub fn run_stored_blocking<T>(
        self: &Arc<Self>,
        runtime: &tokio::runtime::Handle,
        name: &str,
        work: impl FnOnce() -> T,
        keep: impl FnOnce(&T) -> bool,
    ) -> Ended<T> {
        if scope().is_some() {
            return Ended::Committed(work());
        }
        let (scope, abandoned) = self.opened(name);
        let out = SCOPE.sync_scope(Some(scope.clone()), work);
        let keep = keep(&out);
        runtime.block_on(self.closed(scope, abandoned, out, keep))
    }

    fn opened(self: &Arc<Self>, name: &str) -> (Arc<Scope>, Abandoned) {
        let scope = Arc::new(Scope {
            units: self.clone(),
            name: name.to_string(),
            now: Mutex::new(Unit::new(None)),
            savepoint: false,
            held: Arc::default(),
            steps: AtomicU64::new(0),
        });
        (scope.clone(), Abandoned(Some(scope)))
    }

    async fn closed<T>(
        self: &Arc<Self>,
        scope: Arc<Scope>,
        mut abandoned: Abandoned,
        out: T,
        keep: bool,
    ) -> Ended<T> {
        let unit = scope.unit();
        if !keep {
            abandoned.0 = None;
            let whole = scope.clone();
            finish(async move {
                unit.roll_back().await;
                drop(whole);
            })
            .await;
            scope.held.let_go();
            return Ended::RolledBack(out);
        }
        abandoned.0 = None;
        let ended = self.end(&scope, unit).await;
        scope.held.let_go();
        match ended {
            Ok(()) => Ended::Committed(out),
            Err(refusal) => Ended::Refused(out, refusal),
        }
    }

    /// A BULK OPERATION THAT IS NOBODY'S REQUEST, such as a job's sweep:
    /// `most` items to a step, each step a unit of its own (5.7), so a store
    /// that fails half way leaves whole steps and the next run goes on from
    /// them. `each` writes for one item, reading the row again inside the
    /// step, and answers `None` where there is nothing to do any more.
    /// `stored` is told what it answered once the step is stored, with no
    /// unit open: an audit row, a notification or a counter belongs there,
    /// and is not made for an item that was put back.
    ///
    /// A step refused for one of its items is done again an item at a time,
    /// so that item loses only itself. A store that is out ends the
    /// operation: every further step would wait for it in vain.
    ///
    /// Not for a request: its steps are [`step`]. With units off each item
    /// is written at once, as before.
    #[tracing::instrument(level = "debug", skip(self, items, each, stored))]
    pub async fn in_steps<I, R>(
        self: &Arc<Self>,
        name: &str,
        items: &[I],
        most: usize,
        each: impl Fn(&I) -> Option<R>,
        mut stored: impl FnMut(R),
    ) -> Steps {
        let mut out = Steps::default();
        for step in items.chunks(most.max(1)) {
            let refused = match self.one_step(name, step, &each).await {
                Ok(done) => {
                    done.into_iter().for_each(&mut stored);
                    continue;
                }
                Err(refused) => refused,
            };
            if !refused.is_of_the_work() {
                out.stopped = Some(refused);
                return out;
            }
            if step.len() == 1 {
                out.passed_over += 1;
                continue;
            }
            for alone in step.chunks(1) {
                match self.one_step(name, alone, &each).await {
                    Ok(done) => done.into_iter().for_each(&mut stored),
                    Err(r) if r.is_of_the_work() => out.passed_over += 1,
                    Err(r) => {
                        out.stopped = Some(r);
                        return out;
                    }
                }
            }
        }
        out
    }

    async fn one_step<I, R>(
        self: &Arc<Self>,
        name: &str,
        items: &[I],
        each: &impl Fn(&I) -> Option<R>,
    ) -> Result<Vec<R>, Refusal> {
        let work = async { items.iter().filter_map(each).collect() };
        match self.run(name, work, |_| true).await {
            Ended::Committed(done) | Ended::RolledBack(done) => Ok(done),
            Ended::Refused(_, refusal) => Err(refusal),
        }
    }

    /// Commits a unit, in a task that outlives the caller.
    async fn end(
        self: &Arc<Self>,
        scope: &Arc<Scope>,
        unit: Arc<Unit>,
    ) -> Result<(), Refusal> {
        let me = self.clone();
        let scope = scope.clone();
        finish(async move {
            let mut ended = unit.members_done().await;
            if let Some(refused) = take(&unit.refused) {
                ended = Err(refused);
            }
            if ended.is_ok() {
                ended = me.commit(&scope, &unit).await;
            }
            if let Err(refusal) = ended {
                tracing::warn!(
                    "{}units: \"{}\" was rolled back: {}",
                    tag(refusal.code),
                    scope.name,
                    refusal
                );
                unit.roll_back().await;
                return Err(refusal);
            }
            *lock(&unit.phase) = Phase::Committed;
            for effect in take(&unit.after) {
                effect().await;
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|| {
            Err(Refusal::of(
                codes::STS_STORE_0201,
                "the operation could not be ended",
            ))
        })
    }

    async fn commit(&self, scope: &Scope, unit: &Unit) -> Result<(), Refusal> {
        let mut parts = unit.parts();
        let keys: usize = parts.iter().map(|p| p.written().len()).sum();
        if keys == 0 {
            return Ok(());
        }
        if keys > MOST_KEYS {
            tracing::error!(
                "{}units: \"{}\" wrote {} keys in one unit of work, over \
                 the bound of {}. It is committed whole; it is to commit in \
                 steps it declares.",
                tag(codes::STS_STORE_0219),
                scope.name,
                keys,
                MOST_KEYS
            );
        }
        // One order for every commit: the order a flush writes in, and one
        // store's realms side by side.
        parts.sort_by(|a, b| a.place().cmp(b.place()));
        let committer = lock(&self.committer).clone();
        let provided = lock(&scope.held.provided)
            .iter()
            .map(|((at, _), holds)| (at.clone(), holds.clone()))
            .collect();
        let time = *lock(&scope.held.time);
        committer
            .commit(Work {
                name: scope.name.clone(),
                parts,
                publication: self.publication.clone(),
                provided,
                time,
            })
            .await
    }
}

/// Runs `work` to its end though the caller be dropped; `None` where it
/// panicked.
async fn finish<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    match tokio::spawn(boxed(work)).await {
        Ok(out) => Some(out),
        Err(e) => {
            tracing::error!(
                "{}units: the end of an operation failed: {}",
                tag(codes::STS_STORE_0201),
                e
            );
            None
        }
    }
}

/// The current unit's write set over the rows at `at`; `None` outside every
/// unit, where a store writes to the shared copy at once.
// Hot path (every read of every store): no span.
pub fn staged<V>(
    at: usize,
    opening: impl Fn() -> Opening<V>,
) -> Option<Arc<Staged<V>>>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let scope = scope()?;
    let unit = scope.unit();
    if *lock(&unit.phase) == Phase::Committed {
        // Only what an operation started and did not wait for comes here.
        // Its write is nobody's: the unit is stored and cannot take it.
        tracing::warn!(
            "{}units: \"{}\" was used by its own work after it had been \
             committed; what is written now is no operation's.",
            tag(codes::STS_STORE_0193),
            scope.name
        );
        return None;
    }
    // A unit ROLLED BACK still takes the write, which nothing publishes:
    // writing it to the shared copy would leave half of an undone operation.
    unit.staged(at, &opening)
}

/// The current unit's write set over the rows at `at` where it has written
/// any, and `None` where it has not: a read that makes no write set and
/// records nothing ([`Staged::peek`]).
// Hot path (every read of a setting): no span.
pub fn written_over<V>(at: usize) -> Option<Arc<Staged<V>>>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    let unit = scope()?.unit();
    if *lock(&unit.phase) == Phase::Committed {
        return None;
    }
    unit.known(at)?.as_any().downcast::<Staged<V>>().ok()
}

/// Runs what is nobody's operation, though one is the first to need it: what
/// it writes stands whatever becomes of the caller's, and is written as work
/// no unit holds. For what every operation shares and the first to come has
/// to make, such as a realm's certificate authority: left in the unit, two
/// units would each make one, and one of them would be refused for it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn apart<R>(work: impl FnOnce() -> R) -> R {
    SCOPE.sync_scope(None, work)
}

/// Whether the caller is inside a unit: a request that changes something at
/// another party may not be sent from one ([`outside`]).
// Hot path: no span.
pub fn inside() -> bool {
    scope().is_some()
}

/// The rule, asked at a funnel an outbound WRITE passes through
/// (`insideUnit()`): none is made while a unit is open, because a rollback
/// could not take it back. `Some` says why it may not go, already logged;
/// `what` names the call, never a URL's query or a credential. A request
/// makes the call through [`outside`] or [`after_commit`].
#[tracing::instrument(level = "debug")]
pub fn held_back(what: &str) -> Option<String> {
    let open = scope()?;
    tracing::error!(
        "{}units: {} was about to be sent while the operation \"{}\" was \
         open. It was not sent: a rollback could not take it back. Send it \
         from unit::outside() or unit::after_commit().",
        tag(codes::STS_STORE_0212),
        what,
        open.name
    );
    Some("it was asked for inside an operation that has not committed".into())
}

/// A part of the operation that may fail alone: its writes are kept when it
/// answers `Ok` and dropped, with its compensations run, when it answers
/// `Err`. Outside a unit it is the work itself.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn savepoint<T, E>(
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let Some(outer) = scope() else {
        return work.await;
    };
    let (inner, abandoned) = outer.savepoint();
    let out = SCOPE.scope(Some(inner.clone()), work).await;
    end_savepoint(&outer.unit(), &inner, abandoned, out.is_ok()).await;
    out
}

/// [`savepoint`] for work on a thread that may wait, which `runtime` is
/// asked to end it from.
#[tracing::instrument(level = "debug", skip_all)]
pub fn savepoint_blocking<T, E>(
    runtime: &tokio::runtime::Handle,
    work: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let Some(outer) = scope() else {
        return work();
    };
    let (inner, abandoned) = outer.savepoint();
    let out = SCOPE.sync_scope(Some(inner.clone()), work);
    let below = outer.unit();
    runtime.block_on(end_savepoint(&below, &inner, abandoned, out.is_ok()));
    out
}

/// Merges a savepoint into the unit below it, or drops it.
async fn end_savepoint(
    below: &Unit,
    inner: &Scope,
    mut abandoned: Abandoned,
    keep: bool,
) {
    let unit = inner.unit();
    if !keep {
        abandoned.0 = None;
        let refused = take(&unit.refused);
        finish(async move { unit.roll_back().await }).await;
        // It may have been an entry of the operation below that somebody
        // else committed during a wait in here.
        if let Some(refused) = refused {
            lock(&below.refused).get_or_insert(refused);
        }
        return;
    }
    // What it started belongs to the operation from here, and is waited for
    // at the operation's end with the rest; its writes until then go to a
    // savepoint that is merged below, so it is waited for here as well.
    let done = unit.members_done().await;
    abandoned.0 = None;
    for part in unit.parts() {
        part.merge_down();
    }
    *lock(&unit.phase) = Phase::Committed;
    lock(&below.undo).append(&mut lock(&unit.undo));
    lock(&below.after).append(&mut lock(&unit.after));
    if let Some(refused) = take(&unit.refused) {
        lock(&below.refused).get_or_insert(refused);
    }
    if done.is_err() {
        // A part of it panicked: the whole operation is refused at its end.
        let (_gone, failed) = oneshot::channel::<()>();
        lock(&below.members).push(Member {
            stop: None,
            done: failed,
        });
    }
}

/// Commits what the operation has written so far and goes on in a new unit
/// (5.7): the end of one step of a bulk operation. A refusal undid this
/// step alone; the steps before it stand, and the operation says whether it
/// stops or passes over the item. Outside a unit there is nothing to do.
///
/// It may be work on another thread that asks ([`carried`]): that thread
/// writes nothing while it waits here, so the step does not wait for it, nor
/// for whoever waits for it, and both are the new unit's. Any other work of
/// the operation is waited for.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn step() -> Result<(), Refusal> {
    let Some(scope) = scope() else {
        return Ok(());
    };
    if scope.savepoint {
        return Err(Refusal {
            permanent: true,
            ..Refusal::of(
                codes::STS_STORE_0211,
                "a savepoint cannot be committed before its operation",
            )
        });
    }
    let unit = std::mem::replace(&mut *lock(&scope.now), Unit::new(None));
    scope.steps.fetch_add(1, Ordering::Relaxed);
    let mut asking = Membership::asking(&scope);
    while let Some(one) = asking {
        one.join(&scope.unit());
        asking = one.under.clone();
    }
    let units = scope.units.clone();
    let ended = units.end(&scope, unit).await;
    *lock(&scope.held.time) = Time::default();
    ended
}

/// ONE ITEM OF A REQUEST'S BULK OPERATION, a step of its own (5.7) that is
/// done again, `tries` times in all, where another operation changed one of
/// its rows first: as a request with one item is sent again by its client,
/// which cannot send one item of many. `work` reads what it needs itself, so
/// that another try is over the rows as they are by then. A refusal is the
/// item's own answer, and the items around it stand.
///
/// An item that committed on its way, before it asked another party
/// ([`outside`]), is not done again: that party would be asked twice.
///
/// For the request's own task, as [`step`] is. Outside a unit `work` runs
/// once.
#[tracing::instrument(level = "debug", skip(work))]
pub async fn item<T, F>(
    tries: usize,
    mut work: impl FnMut() -> F,
) -> Result<T, Refusal>
where
    F: Future<Output = T>,
{
    // What the operation wrote before is not this item's to lose.
    step().await?;
    let mut left = tries;
    loop {
        left = left.saturating_sub(1);
        let began = steps();
        let out = work().await;
        let Err(refusal) = step().await else {
            return Ok(out);
        };
        let whole = steps() == began + 1;
        if left == 0 || !whole || refusal.conflict.is_none() {
            return Err(refusal);
        }
    }
}

/// THE OPERATION MAY ACT ONLY WHILE `holds` DOES: somebody was let in
/// because nothing stopped them, and what stops them may be committed while
/// the operation runs. It is asked again when the operation commits, of the
/// rows as they are committed then, at every step of a bulk operation; where
/// it no longer holds, nothing of it is kept and it is refused as one that
/// somebody else was faster than. Sent again, it finds the refusal itself.
///
/// What the operation itself writes is not in what `holds` reads: somebody
/// may lock their own account, and take their own role. `of` is the row it
/// is about and `what` the question: the last one said of both stands. An operation that writes
/// nothing is not asked: its answer was right when it was given. Outside a
/// unit there is no end to ask at.
// Hot path (every request that signed somebody in): no span.
pub fn provided(
    of: At,
    what: &str,
    holds: impl Fn() -> bool + Send + Sync + 'static,
) {
    if let Some(scope) = scope() {
        let key = (of, what.to_string());
        lock(&scope.held.provided).insert(key, Arc::new(holds));
    }
}

/// THE OPERATION ANSWERS WITH A REFUSAL, so nobody was let act by it and it
/// rests on nothing that was [`provided`]: what it recorded (the refusal, an
/// attempt that is counted) is kept, whoever was signed out or locked
/// meanwhile. Of two requests with one single-use sign-out the second found
/// it used; the first had ended the session the second was read under, and
/// the second was told to come back instead of being refused.
// Hot path (every refused request): no span.
pub fn let_nobody_act() {
    if let Some(scope) = scope() {
        lock(&scope.held.provided).clear();
    }
}

/// How long the caller's operation may still wait; outside a unit it begins
/// now.
// Hot path (every operation whose standing is asked again): no span.
pub fn time() -> Time {
    scope().map_or_else(Time::default, |scope| *lock(&scope.held.time))
}

/// The operation has something of its own only until `then`: it waits no
/// longer than that for anything, its commit included. Said by whoever
/// answers claims.
// Hot path (every claim): no span.
pub fn no_later_than(then: Instant) {
    if let Some(scope) = scope() {
        let then = then.checked_sub(TO_WRITE).unwrap_or(then);
        let mut time = lock(&scope.held.time);
        time.until = Some(time.until.map_or(then, |until| until.min(then)));
    }
}

/// How many steps the operation has committed or had refused.
// Hot path: no span.
pub fn steps() -> u64 {
    scope().map_or(0, |s| s.steps.load(Ordering::Relaxed))
}

/// Runs a call to another party with no unit open: what is written so far
/// is committed first, and the operation goes on in a new unit. Refused, the
/// call is not made (`STS-STORE-0210`). Its turns are others' meanwhile
/// ([`waiting`]).
#[tracing::instrument(level = "debug", skip_all)]
pub async fn outside<T>(call: impl Future<Output = T>) -> Result<T, Refusal> {
    for turn in turns() {
        turn.settle();
    }
    if let Err(refusal) = step().await {
        return Err(Refusal {
            code: if refusal.code == codes::STS_STORE_0211 {
                refusal.code
            } else {
                codes::STS_STORE_0210
            },
            ..refusal
        });
    }
    Ok(waiting(SCOPE.scope(None, call)).await)
}

/// The turns the caller has, in or out of a unit.
fn turns() -> Vec<Arc<dyn Turn>> {
    if AWAY.try_with(|()| ()).is_ok() {
        return Vec::new();
    }
    let mut all: Vec<_> = TURN.try_with(Clone::clone).into_iter().collect();
    if let Some(scope) = scope() {
        all.extend(lock(&scope.held.turns).values().cloned());
    }
    all
}

/// WAITS FOR SOMEBODY OUTSIDE THIS PROCESS without keeping anybody waiting:
/// the operation's turns ([`Turn`]) are given up for as long as `call`
/// takes, and are its own again when this answers. Everything that may stand
/// still for as long as a peer likes goes through here. Its unit stays
/// open, so this is for a question; what changes something there goes
/// through [`outside`].
///
/// What the operation read before is as old as the wait is long. What it
/// wrote and has not committed is nobody else's to see; where somebody else
/// changed the same thing meanwhile the operation is refused at its end,
/// and nothing of it is kept.
///
/// **Not with a name, a claim or a lock in hand that a turn's holder may be
/// waiting for**: each would wait for the other.
// Hot path (every outbound connection): no span.
pub async fn waiting<T>(call: impl Future<Output = T>) -> T {
    // On the heap: what waits outside is made of large pieces, one in the
    // other, and each would be on the stack once more here.
    let call = Box::pin(call);
    let turns = turns();
    if turns.is_empty() {
        return call.await;
    }
    for turn in &turns {
        turn.settle();
        turn.give_up();
    }
    let out = AWAY.scope((), call).await;
    for turn in turns {
        if let Err(refusal) = turn.take_back().await {
            if let Some(scope) = scope() {
                lock(&scope.unit().refused).get_or_insert(refusal);
            }
        }
    }
    out
}

/// Runs a request that is in no unit with its turn around it, for
/// [`waiting`] to find.
// Hot path (every request of the management API): no span.
pub async fn in_turn<T>(
    turn: Arc<dyn Turn>,
    work: impl Future<Output = T>,
) -> T {
    TURN.scope(turn, work).await
}

/// Takes the operation's turn at `of`, an address, unless it has it: it has
/// it to its end, however often it comes by, and only [`waiting`] gives it
/// up in between. Outside a unit the turn is the caller's. `turn` may wait,
/// so this is for a thread that may.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hold_turn(
    of: usize,
    turn: impl FnOnce() -> Arc<dyn Turn>,
) -> Option<Arc<dyn Turn>> {
    let Some(scope) = scope() else {
        return Some(turn());
    };
    // Kept locked while it waits: another part of the operation would wait
    // for this one's.
    lock(&scope.held.turns).entry(of).or_insert_with(turn);
    None
}

/// The operation has won a claim of this scope: what the claim is of is its
/// own to spend. Said by whoever answers claims.
// Hot path (every single-use value): no span.
pub fn won(scope_name: &str) {
    if let Some(scope) = scope() {
        lock(&scope.held.won).insert(scope_name.to_string());
    }
}

/// CLAIM FIRST, AND ONLY THE WINNER DELETES. The operation spends a row of
/// `store`, whose rows are spent by a claim of this scope: where it has won
/// none it is refused at its end, whoever else is about, so that the wrong
/// order is found by the first test that spends one and not by a race.
// Hot path (every single-use value): no span.
pub(crate) fn needs_won(scope_name: &str, store: &str) {
    let Some(scope) = scope() else {
        return;
    };
    if lock(&scope.held.won).contains(scope_name) {
        return;
    }
    let refused = Refusal::permanent(format!(
        "a row of \"{store}\" was deleted before its claim (\"{scope_name}\") \
         was won; only the winner of the claim may take it out"
    ));
    tracing::error!("{}{refused}", tag(codes::STS_STORE_0183));
    lock(&scope.unit().refused).get_or_insert(refused);
}

/// Registers what undoes a step no write set holds (a realm's sockets, a
/// claim taken in the database), run if the unit is rolled back, the last
/// registered first and in the realm it was registered in. Outside a unit
/// nothing is rolled back, so there is nothing to register.
#[tracing::instrument(level = "debug", skip_all)]
pub fn compensate<F>(undo: impl FnOnce() -> F + Send + 'static)
where
    F: Future<Output = Result<(), String>> + Send + 'static,
{
    let Some(scope) = scope() else {
        return;
    };
    let ambient = realm::current();
    let undo: Undo =
        Box::new(move || Box::pin(realm::run(ambient, async { undo().await })));
    lock(&scope.unit().undo).push(undo);
}

/// Keeps a guard until the operation has ended, whichever way: a lock over
/// something that shows the operation's writes before they are committed.
/// Outside a unit it is dropped here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hold(guard: impl Send + 'static) {
    if let Some(scope) = scope() {
        lock(&scope.held.guards).push(Box::new(guard));
    }
}

/// A guard the operation takes ONCE and keeps to its end ([`hold`]), however
/// often it comes by: a lock its second act would otherwise wait for itself
/// to let go of. `of` says what it is of, by an address. Outside a unit the
/// guard is the caller's. `guard` may wait, so this is for a thread that
/// may.
#[tracing::instrument(level = "debug", skip_all)]
pub fn hold_once<G: Send + 'static>(
    of: usize,
    guard: impl FnOnce() -> G,
) -> Option<G> {
    let Some(scope) = scope() else {
        return Some(guard());
    };
    // Kept locked while it waits: another part of the operation would wait
    // for this one's.
    lock(&scope.held.once)
        .entry(of)
        .or_insert_with(|| Box::new(guard()));
    None
}

/// Runs `effect` once the unit is stored and published, in the realm it was
/// registered in, and never if it is not. Outside a unit, now.
#[tracing::instrument(level = "debug", skip_all)]
pub fn after_commit(effect: impl FnOnce() + Send + 'static) {
    let Some(scope) = scope() else {
        effect();
        return;
    };
    let ambient = realm::current();
    let effect: Effect =
        Box::new(move || Box::pin(realm::run(ambient, async { effect() })));
    lock(&scope.unit().after).push(effect);
}

/// [`after_commit`] for an effect that waits: the operation's answer is not
/// sent before it is done. Outside a unit the caller awaits it here.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn once_stored<F>(effect: impl FnOnce() -> F + Send + 'static)
where
    F: Future<Output = ()> + Send + 'static,
{
    let Some(scope) = scope() else {
        effect().await;
        return;
    };
    let ambient = realm::current();
    let effect: Effect =
        Box::new(move || Box::pin(realm::run(ambient, effect())));
    lock(&scope.unit().after).push(effect);
}

/// The work of a task, its type forgotten. A task is started from hundreds of
/// places, and each type of future is a copy of the whole of tokio's task:
/// 30% of all the functions the runtime's build made (2026-12-23).
// A hot path (every request), so it carries no span.
fn boxed<T>(work: impl Future<Output = T> + Send + 'static) -> Later<T> {
    Box::pin(work)
}

/// Starts a task that is part of the operation: it writes into the unit, and
/// the unit waits for it. Its panic refuses the operation.
#[tracing::instrument(level = "debug", skip_all)]
pub fn within<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> JoinHandle<T> {
    let Some(scope) = scope() else {
        return tokio::spawn(boxed(realm::run(realm::current(), work)));
    };
    let unit = scope.unit();
    let (tx, done) = oneshot::channel();
    let ambient = realm::current();
    let task = tokio::spawn(boxed(SCOPE.scope(
        Some(scope),
        realm::run(ambient, async move {
            let out = work.await;
            // Unheard when the unit is already gone.
            if tx.send(()).is_err() {
                tracing::debug!("units: a part outlived its operation.");
            }
            out
        }),
    )));
    lock(&unit.members).push(Member {
        stop: Some(task.abort_handle()),
        done,
    });
    task
}

/// Runs something with the operation around it, once.
pub type Around = Box<dyn FnOnce(&mut dyn FnMut()) + Send>;

/// A piece of work on another thread that its unit waits for.
struct Membership {
    /// The operation it is work of.
    of: Weak<Scope>,
    ended: Mutex<Option<oneshot::Sender<()>>>,
    /// The work that handed this over and waits for it.
    under: Option<Arc<Membership>>,
}

impl Membership {
    // Hot path (every piece of work on another thread): no span.
    fn begun(scope: &Arc<Scope>) -> Arc<Membership> {
        let one = Arc::new(Membership {
            of: Arc::downgrade(scope),
            ended: Mutex::default(),
            under: Membership::asking(scope),
        });
        one.join(&scope.unit());
        one
    }

    /// The work of this operation the caller is. An operation begun by
    /// another's work is not that work's: `None`.
    fn asking(scope: &Arc<Scope>) -> Option<Arc<Membership>> {
        let one = MEMBERSHIP.try_with(Clone::clone).ok()?;
        std::ptr::eq(one.of.as_ptr(), Arc::as_ptr(scope)).then_some(one)
    }

    /// Is a member of this unit, and no longer of the one it was in.
    fn join(&self, unit: &Unit) {
        let (tx, done) = oneshot::channel();
        lock(&unit.members).push(Member { stop: None, done });
        self.told(Some(tx));
    }

    fn told(&self, next: Option<oneshot::Sender<()>>) {
        let was = std::mem::replace(&mut *lock(&self.ended), next);
        if was.is_some_and(|tx| tx.send(()).is_err()) {
            tracing::debug!("units: work outlived its operation.");
        }
    }
}

/// Says that a piece of work has ended, however it did: run, panicked, or
/// taken back before a thread had it.
struct Told(Arc<Membership>);

impl Drop for Told {
    fn drop(&mut self) {
        self.0.told(None);
    }
}

/// THE OPERATION, TO BE PUT AROUND WORK ON ANOTHER THREAD: what is written
/// there goes into the unit of the caller, and the unit waits for the work
/// before it is committed or its compensations run, so a write made after
/// the request had gone is not published. Its turn, or that it is waiting
/// for somebody outside, goes along ([`waiting`]). `None` with neither.
///
/// A panic is not this unit's to judge, unlike that of [`within`]: whoever
/// handed the work over is told of it.
// Hot path (every signature and every password): no span.
pub fn carried() -> Option<Around> {
    let around = with_turn();
    let Some(scope) = scope() else {
        return around;
    };
    let told = Told(Membership::begun(&scope));
    Some(Box::new(move |work| {
        let member = told.0.clone();
        let _told = told;
        let work = || match around {
            Some(around) => around(work),
            None => work(),
        };
        SCOPE.sync_scope(Some(scope), || MEMBERSHIP.sync_scope(member, work));
    }))
}

/// The turn of a request in no unit, or that it is away, to be put around
/// work on another thread the request waits for.
fn with_turn() -> Option<Around> {
    if AWAY.try_with(|()| ()).is_ok() {
        return Some(Box::new(|work| AWAY.sync_scope((), work)));
    }
    let turn = TURN.try_with(Clone::clone).ok()?;
    Some(Box::new(move |work| TURN.sync_scope(turn, work)))
}

/// Starts a task that is nobody's part: it writes for itself, whatever
/// becomes of the operation, for the reason given.
#[tracing::instrument(level = "debug", skip(work))]
pub fn background<T: Send + 'static>(
    why: &'static str,
    work: impl Future<Output = T> + Send + 'static,
) -> JoinHandle<T> {
    tokio::spawn(boxed(work))
}
