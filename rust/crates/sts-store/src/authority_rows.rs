// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CERTIFICATE AUTHORITIES' ROWS AS A PART OF A UNIT OF WORK
//! (`rust/UNITS_OF_WORK.md`): `pki:<scope>`, one row for each hierarchy, with
//! the certificates it issued and the ones it revoked.
//!
//! * **What an operation issues is the operation's.** A row it changed is
//!   staged, is stored in the transaction of its commit
//!   ([`KeySets::authority_write`]), and is seen by nobody else before. An
//!   operation that is refused leaves no issued certificate, and one that is
//!   done has the record a revocation needs.
//! * **What nobody's operation changed** (a start, a job, a branch built at
//!   its first use) is held at once and written behind, one row at a time and
//!   as it is held when its turn comes, so a write never puts back a row
//!   older than one that was stored meanwhile.
//! * **Two writers are merged, never one kept**, whether they are two units,
//!   a unit and a job, or two nodes: `common/pki_merge.js`'s three-way merge,
//!   which this crate is handed ([`HierarchyRules`]). A unit that lost a
//!   certificate authority of its own to another writer is refused, because
//!   what it issued under it is worth nothing.
//! * **A revocation stands** though the operation it was made in is undone.
//!
//! **THE BASE GOES WITH THE ROW.** A merge asks what the two rows have in
//! common, and [`Held::base`] is a stored row this one CONTAINS. An older one
//! costs a merge; a newer one would lose what lies between, which is what
//! happened while the base was what the keystore had last read: a row another
//! node stored became the base before anybody had merged it, and the next
//! certificate issued here wrote over that node's revocations.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock, Weak};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sts_core::cells::{
    Cells, Kind, Opening, Part, Place, Row, Settle, Settled, Staged,
};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit;
use tokio::sync::{mpsc, oneshot};

use crate::batch::KeyRow;
use crate::key_sets::{KeySets, PKI_ROW_PREFIX};

/// The name its part of a unit is known by.
pub const STORE: &str = "pki.hierarchies";

/// What a merge of two rows came to.
pub struct Merged {
    pub row: Json,
    /// The certificate authorities of `mine` another writer's stand for.
    pub lost: Vec<String>,
}

/// The rules of a hierarchy's row, which the certificate authority owns
/// (`sts-pki`'s `merge.rs`); this crate has the keys.
pub trait HierarchyRules: Send + Sync {
    /// The three-way merge.
    fn merge(
        &self,
        base: Option<&Json>,
        mine: &Json,
        theirs: Option<&Json>,
    ) -> Merged;
    /// What of `mine` stands though the operation that wrote it is undone:
    /// the row it began from with the certificates it revoked, or `None`.
    fn standing(&self, was: &Json, mine: &Json) -> Option<Json>;
    /// Takes out what a row may never say, and answers how much it was: a
    /// certificate it publishes is not on its own revocation list.
    fn clean(&self, row: &mut Json) -> usize;
}

/// One hierarchy as it is held.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Held {
    pub row: Json,
    /// A row the store held, sealed, that this one contains.
    pub base: Option<String>,
    /// Whether it says something the store has not been told.
    pub owed: bool,
}

struct Merging(Arc<dyn HierarchyRules>);

impl Merging {
    // Of two holders of what a third held. Hot path (a row that moved while
    // an operation ran): no span.
    fn both(
        &self,
        base: Option<&Held>,
        mine: &Held,
        theirs: &Held,
    ) -> (Held, Vec<String>) {
        let base = base.map(|b| &b.row);
        let out = self.0.merge(base, &mine.row, Some(&theirs.row));
        let held = Held {
            row: out.row,
            base: theirs.base.clone().or_else(|| mine.base.clone()),
            owed: mine.owed || theirs.owed,
        };
        (held, out.lost)
    }
}

impl Settle<Held> for Merging {
    fn settle(
        &self,
        _key: &str,
        base: Option<&Held>,
        mine: Option<&Held>,
        theirs: Option<&Held>,
    ) -> Settled<Held> {
        match (mine, theirs) {
            // Only a realm that went takes a row out.
            (None, _) => Settled::Theirs,
            (Some(_), None) => Settled::Mine,
            (Some(mine), Some(theirs)) => {
                let (held, lost) = self.both(base, mine, theirs);
                if lost.is_empty() {
                    Settled::Row(Some(Arc::new(held)))
                } else {
                    Settled::Refused
                }
            }
        }
    }
}

type LastRead = Option<(usize, String, Row<Held>)>;

thread_local! {
    /// The row last read on this thread: what the next one written on it was
    /// made from. The authority reads a row, changes it and writes it back
    /// under one lock and without a pause (`Authority::lock_row()`), and that
    /// lock keeps out its own writers, not a commit or another node's row.
    static LAST_READ: RefCell<LastRead> = const { RefCell::new(None) };
}

enum Ask {
    Write(String),
    /// Everything asked for before this has been written.
    Say(oneshot::Sender<()>),
}

fn is_empty(row: &Json) -> bool {
    row.as_object().is_none_or(|members| members.is_empty())
}

/// Told that a hierarchy is another one than before, and whether its Issuing
/// CAs are.
type Heard = Arc<dyn Fn(&str, bool) + Send + Sync>;

/// The rows of every hierarchy of this process.
pub struct AuthorityRows {
    // realm: forgotten with it.
    held: Arc<Cells<Held>>,
    merging: Arc<Merging>,
    /// `None` where key material is not kept: the rows are this process's.
    sets: Option<Arc<KeySets>>,
    asks: mpsc::UnboundedSender<Ask>,
    /// Who follows what another node wrote.
    follower: OnceLock<Heard>,
}

impl AuthorityRows {
    /// Holds what the keystore read. With `sets` it is called in the runtime
    /// that is to write.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        sets: Option<Arc<KeySets>>,
        rules: Arc<dyn HierarchyRules>,
    ) -> Arc<AuthorityRows> {
        let (asks, mut asked) = mpsc::unbounded_channel();
        let held = Cells::default();
        for scope in sets.iter().flat_map(|s| s.pki_scopes()) {
            let row = sets.as_ref().and_then(|s| s.authority_held(&scope));
            held.put(&scope, row.map(Arc::new), || {});
        }
        let rows = Arc::new(AuthorityRows {
            held: Arc::new(held),
            merging: Arc::new(Merging(rules.clone())),
            sets,
            asks,
            follower: OnceLock::new(),
        });
        if let Some(sets) = &rows.sets {
            let me = Arc::downgrade(&rows);
            sets.authorities(rules, me.clone());
            let writer = async move {
                // What the store did not take goes with the next write: a
                // realm that is not stored yet, a store that was away.
                let mut left: BTreeSet<String> = BTreeSet::new();
                while let Some(ask) = asked.recv().await {
                    let Some(rows) = me.upgrade() else {
                        break;
                    };
                    match ask {
                        Ask::Write(scope) => {
                            left.insert(scope);
                            for scope in std::mem::take(&mut left) {
                                if !rows.write(&scope).await {
                                    left.insert(scope);
                                }
                            }
                        }
                        Ask::Say(to) => {
                            if to.send(()).is_err() {
                                tracing::trace!("pki rows: nobody waited.");
                            }
                        }
                    }
                }
            };
            drop(unit::background(
                "the certificate authorities' rows",
                writer,
            ));
        }
        rows
    }

    /// Tells `heard` of every row another node wrote.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn follow(&self, heard: Heard) {
        if self.follower.set(heard).is_err() {
            tracing::debug!("pki rows: somebody follows them already.");
        }
    }

    // Hot path (every read of a hierarchy): no span.
    fn at(&self) -> usize {
        Arc::as_ptr(&self.held) as usize
    }

    // The current operation's own rows. Hot path: no span.
    fn staged(&self) -> Option<Arc<Staged<Held>>> {
        unit::staged(self.at(), || {
            let asks = self.asks.clone();
            Opening {
                place: Place {
                    kind: Kind::Store,
                    store: STORE.to_string(),
                    realm: String::new(),
                },
                cells: self.held.clone(),
                settle: self.merging.clone(),
                published: Arc::new(|_| {}),
                journal: Arc::new(move |scope: &str| {
                    ask(&asks, Ask::Write(scope.to_string()));
                }),
                // A realm that is gone is the transaction's to find
                // (`realm_rows.rs`); the service's own rows are always there.
                there: Arc::new(|| true),
            }
        })
    }

    /// `pkiFor()`: the row as the caller's operation sees it.
    // Hot path (every certificate looked at): no span.
    pub fn get(&self, scope: &str) -> Option<Json> {
        let row = match self.staged() {
            Some(mine) => mine.get(scope),
            None => self.held.get(scope),
        };
        let out = row.as_ref().map(|held| held.row.clone());
        self.read(scope, row);
        out.filter(|row| !is_empty(row))
    }

    /// The row looked at where it is, by somebody who writes nothing from
    /// it.
    // Hot path (every write of a hierarchy): no span.
    pub fn look(&self, scope: &str, at: &mut dyn FnMut(&Json)) {
        let row = match unit::written_over::<Held>(self.at()) {
            Some(mine) => mine.peek(scope),
            None => self.held.get(scope),
        };
        if let Some(held) = row.filter(|held| !is_empty(&held.row)) {
            at(&held.row);
        }
    }

    /// Whether the caller's operation has changed the row.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn changing(&self, scope: &str) -> bool {
        unit::written_over::<Held>(self.at())
            .is_some_and(|mine| mine.wrote(scope))
    }

    fn read(&self, scope: &str, row: Row<Held>) {
        let read = Some((self.at(), scope.to_string(), row));
        LAST_READ.with(|last| *last.borrow_mut() = read);
    }

    /// `attachPki()`: the row made from the one this thread read last. With
    /// `None` nothing is left in it, which is stored as an empty one.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub fn attach(&self, scope: &str, row: Option<&Json>) {
        let read = LAST_READ.with(|last| last.borrow_mut().take());
        let read = read
            .filter(|(at, of, _)| *at == self.at() && of == scope)
            .and_then(|(_, _, row)| row);
        let mut row = row.cloned().unwrap_or_else(|| json!({}));
        let dropped = self.merging.0.clean(&mut row);
        if dropped > 0 {
            tracing::warn!(
                "{}keystore: the \"{scope}\" certificate authority listed \
                 {dropped} certificate(s) it still PUBLISHES as revoked; the \
                 revocation(s) were dropped rather than written.",
                tag(codes::STS_KEYS_0069)
            );
        }
        let mine = Arc::new(Held {
            row,
            base: read.as_ref().and_then(|read| read.base.clone()),
            owed: true,
        });
        if let Some(unit) = self.staged() {
            unit.put(scope, Some(mine.clone()));
            self.stand(scope, &mine);
        } else {
            self.held.decide(
                scope,
                |now| Some(self.over(scope, read.as_deref(), &mine, now)),
                || {},
            );
            ask(&self.asks, Ask::Write(scope.to_string()));
        }
        self.read(scope, Some(mine));
    }

    // A row nobody's operation wrote, over the one held by now.
    fn over(
        &self,
        scope: &str,
        read: Option<&Held>,
        mine: &Arc<Held>,
        now: Option<&Held>,
    ) -> Row<Held> {
        let moved = match (read, now) {
            (Some(read), Some(now)) => !std::ptr::eq(read, now),
            (_, now) => now.is_some(),
        };
        let Some(now) = now.filter(|_| moved) else {
            return Some(mine.clone());
        };
        let (held, lost) = self.merging.both(read, mine, now);
        self.say_lost(scope, &lost);
        Some(Arc::new(held))
    }

    // A REVOCATION OUTLIVES THE OPERATION IT WAS MADE IN, as everywhere: of
    // one that is undone it is written by itself, and nothing it issued is.
    // So it is put on the row everybody sees, and never on the one read last,
    // which has what the same operation issued before.
    fn stand(&self, scope: &str, mine: &Held) {
        let Some(read) = self.held.get(scope) else {
            return;
        };
        let rules = &self.merging.0;
        let Some(row) = rules.standing(&read.row, &mine.row) else {
            return;
        };
        let stands = Held {
            row,
            base: read.base.clone(),
            owed: true,
        };
        let (held, merging) = (self.held.clone(), self.merging.clone());
        let (asks, scope) = (self.asks.clone(), scope.to_string());
        unit::compensate(move || async move {
            held.decide(
                &scope,
                |now| {
                    let (row, _) = merging.both(Some(&read), &stands, now?);
                    Some(Some(Arc::new(row)))
                },
                || {},
            );
            ask(&asks, Ask::Write(scope));
            Ok(())
        });
    }

    fn say_lost(&self, scope: &str, lost: &[String]) {
        if !lost.is_empty() {
            tracing::warn!(
                "keystore: the \"{scope}\" certificate authority was written \
                 by another at the same moment; its {} stand.",
                lost.join(", ")
            );
        }
    }

    /// The realm is gone: its row goes with it, whose operation this is, and
    /// nothing is written.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, scope: &str) {
        self.held.put(scope, None, || {});
    }

    /// `pkiAll()`'s scopes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn scopes(&self) -> Vec<String> {
        let rows = match self.staged() {
            Some(mine) => mine.entries(),
            None => self.held.entries(),
        };
        let left = rows.into_iter().filter(|(_, held)| !is_empty(&held.row));
        let mut out: Vec<String> = left.map(|(scope, _)| scope).collect();
        out.sort();
        out
    }

    /// `keystore.persists()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn persists(&self) -> bool {
        self.sets.is_some()
    }

    /// Waits until what was asked for before now is written, or could not
    /// be.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn settled(&self) {
        if self.sets.is_none() {
            return;
        }
        let (say, said) = oneshot::channel();
        ask(&self.asks, Ask::Say(say));
        if said.await.is_err() {
            tracing::debug!("pki rows: the writer has stopped.");
        }
    }

    // One row as it is held now, and whether nothing of it is left to write.
    // What a unit stored meanwhile is not owed.
    async fn write(&self, scope: &str) -> bool {
        let Some(sets) = &self.sets else {
            return true;
        };
        let _turn = sets.authority_turn().await;
        // None where the realm went meanwhile: its removal took the row.
        let Some(was) = self.held.get(scope).filter(|held| held.owed) else {
            return true;
        };
        match sets.write_authority(scope, &was).await {
            Ok(stored) => {
                self.take(scope, &was, stored);
                true
            }
            Err(e) => {
                tracing::error!("{}", e);
                false
            }
        }
    }

    // What the store holds is the row, with whatever was written over `was`
    // since then. Nothing is put where the realm was forgotten meanwhile.
    fn take(&self, scope: &str, was: &Arc<Held>, stored: Held) {
        self.held.decide(
            scope,
            |now| {
                let now = now?;
                if std::ptr::eq(was.as_ref(), now) {
                    return Some(Some(Arc::new(stored)));
                }
                let (held, lost) = self.merging.both(Some(was), now, &stored);
                self.say_lost(scope, &lost);
                Some(Some(Arc::new(held)))
            },
            || {},
        );
    }

    /// Another node wrote the row: what it holds is taken in, beside what
    /// this process has not stored yet.
    #[tracing::instrument(level = "debug", skip(self, theirs, base))]
    fn heard(&self, scope: &str, theirs: Option<Held>, base: Option<Json>) {
        let issuing = || {
            let held = self.held.get(scope);
            held.and_then(|held| held.row.get("issuing").cloned())
        };
        let before = issuing();
        self.held.decide(
            scope,
            |now| match (now, theirs) {
                (Some(now), None) if now.owed => None,
                (Some(now), Some(theirs)) if now.owed => {
                    let base = base.map(|row| Held {
                        row,
                        base: None,
                        owed: false,
                    });
                    let (held, lost) =
                        self.merging.both(base.as_ref(), now, &theirs);
                    self.say_lost(scope, &lost);
                    Some(Some(Arc::new(held)))
                }
                (_, theirs) => Some(theirs.map(Arc::new)),
            },
            || {},
        );
        if let Some(heard) = self.follower.get() {
            heard(scope, before != issuing());
        }
    }
}

fn ask(asks: &mpsc::UnboundedSender<Ask>, what: Ask) {
    // Where nothing is kept nobody listens, and nothing is owed.
    if asks.send(what).is_err() {
        tracing::trace!("pki rows: nothing writes them.");
    }
}

/// What a unit wrote of the hierarchies, where this part is that.
// A hot path: asked of every part of every unit that commits.
pub(crate) fn hierarchies_of(
    part: &Arc<dyn Part>,
) -> Option<Arc<Staged<Held>>> {
    let at = part.place();
    (at.kind == Kind::Store && at.store == STORE)
        .then(|| part.clone().as_any().downcast().ok())?
}

/// What the keystore knows of the rows: their rules, and who holds them.
#[derive(Default)]
pub(crate) struct Authorities {
    rules: OnceLock<Arc<dyn HierarchyRules>>,
    rows: OnceLock<Weak<AuthorityRows>>,
    /// One at a time: a row written behind, and a row another node wrote,
    /// each from its read of the store to its place in the rows held.
    turn: tokio::sync::Mutex<()>,
}

impl KeySets {
    fn authorities(
        &self,
        rules: Arc<dyn HierarchyRules>,
        rows: Weak<AuthorityRows>,
    ) {
        let held = &self.authorities;
        if held.rules.set(rules).is_err() || held.rows.set(rows).is_err() {
            tracing::debug!("keystore: the hierarchies' rows were there.");
        }
    }

    /// Whether somebody holds the certificate authorities' rows, and so is
    /// told of one that another process wrote.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn holds_authorities(&self) -> bool {
        let rows = self.authorities.rows.get();
        rows.is_some_and(|rows| rows.strong_count() > 0)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn authority_turn(
        &self,
    ) -> tokio::sync::MutexGuard<'_, ()> {
        crate::carried::may_wait("the certificate authorities' turn");
        self.authorities.turn.lock().await
    }

    fn authority_cipher(&self, scope: &str) -> Option<String> {
        self.hierarchies().get(scope).cloned()
    }

    // The stored row as it is held.
    fn authority_held(&self, scope: &str) -> Option<Held> {
        Some(Held {
            row: self.pki_row_exact(scope)?,
            base: self.authority_cipher(scope),
            owed: false,
        })
    }

    /// The row another process wrote is the stored one now.
    // Called with the turn, from `adopt()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn authority_heard(&self, scope: &str) {
        let rows = self.authorities.rows.get().and_then(Weak::upgrade);
        let Some(rows) = rows else {
            return;
        };
        let was = rows.held.get(scope).and_then(|held| held.base.clone());
        let base = was.and_then(|cipher| self.open_authority(&cipher).ok());
        rows.heard(scope, self.authority_held(scope), base);
    }

    /// A hierarchy's row for one transaction: written as it is where the
    /// store still has its base, else merged with what the store has. Where
    /// `whole` a certificate authority another writer replaced refuses it.
    #[tracing::instrument(level = "debug", skip(self, held))]
    pub(crate) fn authority_write(
        self: &Arc<Self>,
        scope: &str,
        held: &Held,
        whole: bool,
    ) -> Result<KeyRow, String> {
        let sealed = self.seal_authority(scope, &held.row)?;
        let (me, id) = (self.clone(), scope.to_string());
        let (mine, base) = (held.row.clone(), held.base.clone());
        let merge = move |current: Option<&str>| {
            if current == base.as_deref() {
                return Ok(Some(sealed.clone()));
            }
            let Some(rules) = me.authorities.rules.get() else {
                return Err("the hierarchy's rules are not known".to_string());
            };
            let theirs = current.map(|c| me.open_authority(c)).transpose()?;
            // A base that does not open is no base: everything stands.
            let base = base.as_deref().and_then(|c| me.open_authority(c).ok());
            let out = rules.merge(base.as_ref(), &mine, theirs.as_ref());
            if !out.lost.is_empty() {
                let lost = out.lost.join(", ");
                if whole {
                    return Err(format!(
                        "another writer replaced the \"{id}\" certificate \
                         authority's {lost} meanwhile"
                    ));
                }
                tracing::warn!(
                    "keystore: the \"{id}\" certificate authority was written \
                     by another node at the same moment; its {lost} stand."
                );
            }
            me.seal_authority(&id, &out.row).map(Some)
        };
        Ok(KeyRow {
            realm: format!("{PKI_ROW_PREFIX}{scope}"),
            merge: Arc::new(merge),
            whole,
        })
    }

    /// What the store holds of a hierarchy after a transaction, as it is held
    /// here.
    #[tracing::instrument(level = "debug", skip(self, cipher))]
    pub(crate) fn authority_stored(
        &self,
        scope: &str,
        cipher: String,
    ) -> Result<Held, String> {
        let row = self.open_authority(&cipher)?;
        self.hierarchies().insert(scope.to_string(), cipher.clone());
        Ok(Held {
            row,
            base: Some(cipher),
            owed: false,
        })
    }

    /// `writePkiNow()`: one row in a transaction of its own.
    #[tracing::instrument(level = "debug", skip(self, held))]
    pub async fn write_authority(
        self: &Arc<Self>,
        scope: &str,
        held: &Held,
    ) -> Result<Held, String> {
        let failed = |e: String| {
            format!(
                "{}keystore: the \"{scope}\" realm's certificate authority \
                 could not be written: {e}",
                tag(codes::STS_KEYS_0042)
            )
        };
        let Some(driver) = self.driver() else {
            return Ok(held.clone());
        };
        let row = self.authority_write(scope, held, false)?;
        let keys = self.data_keys();
        keys.settle().await?;
        // What another node sealed is opened inside the transaction, which
        // cannot wait for a key.
        keys.load(false).await?;
        let stored = driver
            .merge_keys(&row.realm, row.merge)
            .await
            .map_err(|e| failed(e.to_string()))?
            .ok_or_else(|| failed("the store holds none".to_string()))?;
        let held = self.authority_stored(scope, stored)?;
        tracing::info!(
            "keystore: the \"{scope}\" realm's certificate authority was \
             written to the store, encrypted."
        );
        Ok(held)
    }
}
