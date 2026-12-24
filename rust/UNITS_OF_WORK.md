<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: BUSL-1.1
-->

# Units of work in the Rust runtime (decision D17)

**STATUS: DECIDED by the owner, 2026-12-22. No code implements it yet.** It
answers D17 in `rust/DESIGN.md` (section 9): how a business operation commits
whole or not at all (#1590) when many threads share one copy of the state.
Section 9 records the answers, and section 10 what they change from Node.

**The design is B**: an operation's writes are kept in a private write set,
checked when it ends, stored in one database transaction, and only then
published to the shared state. **Every store is checked unless it declares
otherwise**: two operations that changed one key are never settled silently.

## 1. What Node guarantees today

The sources are `persistence/write_scope.js`, `cluster/cluster_barrier.js` and
`persistence/CLAUDE.md` (*ONE BUSINESS OPERATION IS ONE UNIT OF WORK* and the
sections after it). Every HTTP request, LDAP operation and KDC exchange is one
unit.

| Guarantee | In Node |
|---|---|
| **Atomic** | An exception or a 5xx undoes every write of the unit. A 2xx, 3xx or 4xx commits: a refusal is an answer, and what it recorded stands |
| **Committed before answered** | The answer leaves after the unit's rows commit. The unit's rows are kept out of every other save until then |
| **One database transaction** | Realms, settings, key rows, directory and minted rows commit together, written in that order, on PostgreSQL and MariaDB. Not yet across a cell and the global tier |
| **Savepoints** | A part of an operation can be undone alone. Its commit hands its writes to the unit around it |
| **Other operations' writes are visible early** | A unit writes the one shared copy at once. Another operation may read the value before it commits (the owner's Q3: a dirty read is accepted) |
| **Dependencies** | A unit that writes a key another open unit owns waits for it, at most `persistence.unitDependencyWaitMs`. If that unit fails, the writer is undone too (STS-STORE-0194); a wait that runs out is STS-STORE-0196 |
| **Cycles** | Wound-wait by age: the operation begun last on the cycle is rolled back (STS-STORE-0195), so the first to arrive is never starved |
| **503 with `Retry-After`** | The answer to all three, and to a store that is briefly out. A value the store can never hold is a permanent 500 without it (STS-STORE-0183) |
| **What was spent stays spent** | A DPoP `jti`, a nonce, a rate-limit count, a revocation and the audit row are *independent*: declared at the store, written for good at once, never undone |
| **A revocation stands** | The certificate authority's undo is a merge that keeps every revocation and every issued serial. A sign-out that arrived from another node during the operation is not undone with it |
| **Compensation** | What no before-image can put back registers a step that undoes it (`compensate()`): a realm's creation registers its removal |
| **Effects follow the commit** | Mail, logout tokens, security events and provisioning start in `afterCommit()`. A call that changes something at a partner runs with no unit open: `outside()`, or `checkpoint()` with a durable intent |
| **Background work is nobody's unit** | A job writes as "writer 0". One item of a job with several steps can be a unit of its own (`item()`) |
| **An unknown outcome is asked about** | A connection lost at COMMIT is resolved by looking for the change row (STS-STORE-0206, 0207) |

## 2. Why Node's mechanism does not carry over

Node writes the shared state at once and keeps a *before-image* of each key.
A rollback puts the images back. Four things make that correct, and all four
come from one thread per worker:

1. **A rollback is one pass that does not yield.** Nobody can read a
   half-undone state, because nobody else runs. With threads another request
   reads between any two keys, unless one lock covers every store.
2. **Between two `await`s a handler is alone.** "Read the code, see that it is
   not redeemed, mark it redeemed" is atomic in Node with nothing written
   down. In Rust two threads do it at the same moment. Ported code has this
   problem today, with or without units.
3. **The dependency graph has no locks of its own.** It is correct because
   each change to it is a synchronous step.
4. **An operation always reaches its end.** Nothing in Node stops a promise
   from outside. In Rust a request whose client disconnects is *dropped* at
   the `await` it stands on. An undo that must run at the end does not run,
   unless a destructor runs it, and a destructor cannot wait for a database.

Point 4 is not theoretical. A flush used to run inside the request that asked
for it. A client that left at the wrong moment took the write's marks with it,
and the row was never stored. This was found and fixed on 2026-12-22
(`Persistence::flush()`, `a_flush_outlives_the_caller_that_went_away`).

Rust also has an advantage. There is **one** copy of the state in a process.
Node needs its barrier between workers; Rust needs one only between nodes.

## 3. What Rust does today

* A store (`RealmMap`, `SharedMap`, `RealmVec` in `sts-core::realm_store`) is a
  lock per realm over a map. A write changes the map at once and tells one
  observer, which journals the key.
* `Persistence::flush()` stores everything journalled by anybody, and
  `CommitGate` holds the answer until it has. A failed commit is a 503, but the
  write stays in memory and is retried. **Nothing is ever rolled back.**
* One flush is ONE transaction since 2026-12-22, in Node's order: realms,
  settings, key rows, directory, minted rows. It was up to four, directory
  first. The committer's store half is there: `Committer::commit(batch,
  poison)` in `sts-store` takes one batch of the five parts and answers what
  became of it (stored, stored in part, refused, not stored, in doubt).
* A conflict with another NODE is already settled: a three-way merge for a
  directory entry (`merge.rs`), the store's own `merge_row` for a minted row,
  a tombstone that wins over a later write, an epoch for key sets.

## 4. Design A: Node's mechanism, with locks

Writes go to the shared copy at once, with before-images, and one process-wide
lock guards the graph and every rollback.

* **Who holds the write set**: the shared state itself; the unit holds images.
* **When readers see it**: at once, uncommitted.
* **Conflicts**: the dependency graph, with wound-wait, as in Node.
* **The transaction**: the flush leaves out rows of open units, as in Node.

**For it**: it is the closest to Node, so a reader of one knows the other, and
the same four refusals happen in the same cases.

**Against it**:
* A rollback is atomic to readers only if every read of every store takes the
  process-wide lock. Without that, a reader sees half of an operation, which
  D17 forbids.
* It keeps the dirty read. With real parallelism more operations overlap, so
  more succeed on a value that is then withdrawn, and more are refused with it.
* It needs all of Node's special cases: images of rows edited in place, rows
  not held here, writes made after a savepoint ended, undo passes repeated
  because an undo wrote. Most of the 3,000 lines of `write_scope.js` are those.
* A dropped request must be undone from a destructor.
* It repairs point 2 of section 2 only where two units write the same key.

## 5. Design B: a private write set, checked and published at the end (chosen)

### 5.1 The shape

A unit is an object the request's task carries (a tokio task-local). It holds a
**write set**: `(store, realm, key)` to the new value or "deleted", with the
value the key had when the unit first read or wrote it (the **base**).

* **A write** goes into the write set. The shared copy does not change.
* **A read** looks in the write set first, then in the shared copy. The unit
  sees its own writes; nobody else does.
* **A savepoint** is a second write set on top of the first. Its commit merges
  it down. Its rollback drops it.
* **A rollback drops the write set.** There is nothing to undo, no image to
  restore and no other operation to refuse. A request that is dropped rolls
  back the same way, with no destructor doing work.

### 5.2 The end of a unit

An answer that commits hands the write set to **one committer** per process, a
task of its own, and waits. The committer takes every unit waiting, in arrival
order, and does four steps:

1. **Check.** For each key, is the shared copy still at the unit's base? If
   not, another unit committed in between: settle the conflict (5.3).
2. **Store.** One database transaction for the group, in Node's order: realms,
   settings, key rows, directory, minted rows.
3. **Publish.** Take the publication lock, put every value into the shared
   copy, tell the observers, release. This is memory only and never waits.
4. **Answer**, then run the `afterCommit` effects.

A unit is published **after** its transaction commits, so no request, on this
node or another, sees a value the store may still refuse.

If the group's transaction fails for a reason that belongs to one row, each
unit is sent again in a transaction of its own, so one unit's bad value fails
that unit alone. If the store is out, every unit in the group is answered 503
with `Retry-After` and **nothing changed in memory**. Today, and in Node, a
write whose commit failed stays in memory and is stored later (#351):
section 10.

### 5.3 Conflicts

**`checked` is the default for every store.** A unit that read a key and then
wrote it relied on the value it read. If the shared copy has moved from the
unit's base when it ends, the unit is **refused**, unless the store declares
that it settles the conflict another way:

| The store declares | What happens when the base moved |
|---|---|
| nothing: it is `Checked` | **the later unit is refused** |
| `Merge(function)` | the function settles it: a directory entry's three-way merge, attribute by attribute; a minted store's own `merge_row`; the certificate authority's |
| `Tombstone` | a delete stands over a later write: a session that was ended stays ended. Any other move is refused |
| `LaterStands(reason)` | the later value stands, for the reason written there |

A merge is the function that already settles two NODES that wrote one row, so
a conflict inside a process and one between nodes have the same answer.

**A realm's setting and a process setting declare `LaterStands`**, key by key.
The reason: each write is one administrator's complete value for one key, it
is computed from nothing that was read, and the audit log keeps both. Two
different keys are two rows and never conflict.

The caller decides what a refusal means: a second redemption of a code is
`invalid_grant`, not a 503. Where nobody handles it, it is 503 with
`Retry-After`. The rules in detail:

* `get`, `update`, `set` and `delete` all record the base, so a plain `set` is
  checked like the rest. A key both units CREATED conflicts too: its base is
  "absent".
* A write that means to replace whatever is there says so: `overwrite(key,
  value, reason)`. It is never what `set` does.
* A unit may name a key it only read: `unit.rely_on(key)`, for "the account was
  not locked" while it writes a session.

This closes point 2 of section 2: a check followed by a write is safe whichever
thread runs it, in every store, without the store's author thinking of it.

**What a guard checks, so that no store is silently last-write-wins:**

1. **The type.** `StoreSpec` holds the declaration as an enum whose default is
   `Checked`. There is no value that means "unspecified", and `LaterStands`
   cannot be built without a reason.
2. **`sts-guards`, over the sources.** Every `LaterStands` and every
   `overwrite()` has a literal, non-empty reason and a line in an allow list
   compared both ways: a new one fails until it is listed, a gone one fails
   until its line is deleted. So each is seen in review.
3. **`sts-guards`, the way round it.** Only the committer calls the function
   that changes the shared copy, and only it and the independent stores reach
   a driver's write. A change that skips the check does not pass.
4. **A test over the register of stores.** Every store registers itself when it
   is declared. For each one the test runs two units over one key and holds the
   outcome to the declaration: refused, merged, deleted, or replaced. A store
   the test cannot exercise fails it.

There is **no wait between units, so no cycle and no deadlock** inside a
process. The first to END wins (section 10). In the
database the committer writes in one fixed order, as now.

**Whether somebody may act** is asked in one place for a lock, a sign-out, a
revoked token and a role, and not by each family. Two things can hide a
refusal that is committed, and each has its answer:

- *The unit's own version of the row.* A sign-in writes to the person's entry
  and asks later whether the person is locked. The directory's rows are
  several facts each, so a unit reading an entry it wrote sees what others
  have committed of it since, settled as its commit would settle the two
  (`Settle::shows_others()`, and the copies the doors work in with it).
- *The time from the question to the commit.* Whoever was let in because
  nothing stopped them is asked about again when the unit commits, over the
  committed rows (`unit::provided()`, at every step of a bulk operation). If
  something stops them by then, the unit is refused as a conflict; sent
  again, the request finds the refusal itself. `MemoryDirectory::stops()`,
  `RealmView::provided()` and the two register directories
  (`act_while_member()`, `act_while_listed()`) say so, at the reads the
  doors share.

What the unit itself writes does not count: an administrator may lock their
own account. A unit that wrote nothing is not asked again. Nor is one that
answers with a refusal (a 4xx): it let nobody act, so what it recorded is kept
and its answer stands (`unit::let_nobody_act()`). A 4xx that did
do something for whoever asked is marked `sts_http::acted()` and is asked like
a success: UMA's `request_submitted` keeps a request for its owner to
decide. With units off
there is no end to ask at, as in Node, and a lock committed on another node is
seen once its change arrives. With units on, a unit that is asked this reads
the change log before its commit (`Persistence::caught_up()`, one pull, shared
by the units that wait together), so a lock another node had committed by then
stops it too.

**A store that is only busy costs that unit time, and not a refusal.** Whoever
would refuse without what the other nodes committed waits in `caught_up()`, and
nowhere else: for what is left of the request's limit
(`workers.readBarrierTimeoutMs`), and never past the end of a claim the unit
won, less the two seconds its write needs (`unit::no_later_than()`, said by the
store of the claims). The read belongs to nobody, so one waiter's time running
out does not begin it again for the next. A read that fails is asked again ten
times a second. At the limit the unit is not kept, and the refusal says which
it was: a log that could not be read, or one that was still being read.

**A request does not lose to the service's own housekeeping.** A job that
writes a row a request writes too gives way, one of four ways. A row that is
written once, or only ever moves on, has a `merge_row`, so two that take it
out both succeed (`uma.rpts`, `report.waiting`, `devices.androidRecheck`). A
sweep takes a row out by `evict()`, outside its unit, and passes over one that
an operation has written and not ended with (conditional access's signals and
restrictions). A job that edits a row people edit takes the same lock, held to
the end of the unit (`report.definitions`). And a job over the people is a
unit per person, tried again over what was written meanwhile (evidence
retention). A lock and a mark are one process's: at two nodes the later
commit of the two is still refused where the store has no merge.

**An index row is not stored before what it was made from.** Outside a unit a
flush takes whatever is marked by then, so whoever files a row from an entry
says first that the entry is owed (`directory_changed()`).

**A write that was not stored is not acted on.** Outside a unit a change is in
memory before it is in the store, and a flush that fails keeps it for the
next one. Until then no other node has it. So whoever holds a claim for a
change waits for the store before the claim is given back, and where the
store refused, either the memory is put back as it was (the Federation
Entity Keys, which would sign what nobody can verify) or the act has failed
and the claim is left to run out (conditional access's documents, a resource
owner's turn, a device's key).

### 5.4 What is not in the write set

* **Independent stores** keep Node's declaration, at the store: replay caches,
  nonces, rate limits, revocations, the audit log, counters. A write goes to
  the shared copy and the journal at once.
* **Claims** (`cluster_claims`) are settled in the database at once, as now.
  They remain what makes a value single-use ACROSS nodes. A unit registers the
  release of its claim as a compensation.
  **CLAIM FIRST, AND ONLY THE WINNER WRITES OR DELETES.** A loser that took the
  used-once row out before it claimed has little left to do, so it commits
  first, and the winner, still signing, is refused for a row that moved: of 32
  requests with one nonce nobody got a credential. The loser writes nothing.
  Where a row has to be written before the claim is asked, both are in a
  savepoint that a lost claim rolls back. Where the
  claim could not be asked, the row is left alone too: who holds it is not
  known. Two things enforce it. `StoreSpec::spent_by` names the claim that
  spends a store's rows, and a unit that deletes one without having won that
  claim is refused at its end (STS-STORE-0183), whoever else is about, so the
  first test that spends a value finds the wrong order, not a race
  (`unit::won()`, said by whatever answers claims). It is for a store whose
  rows are deleted for no other reason; expired rows go by `retain()` or
  `evict()`. And `unit_rules.rs` finds a delete written before the claim in
  one function, with a two-way list of the reasoned ones. Neither sees a WRITE
  before the claim, nor an order spread over functions of a store that does
  not declare `spent_by`.
* **Key sets** are replaced whole and are nobody's unit, as in Node.
* **A realm's creation** opens sockets and builds a hierarchy. It keeps a
  compensation: the realm is defined at once, and removed if the unit fails.
* **The certificate authority** keeps a merge that never loses a revocation or
  a serial. Its rows are settled by that merge at step 1, and again under the
  row's lock in the transaction, with what another node stored.

An independent store is outside the check because its writes are not a unit's.
Its operations are atomic in themselves (count, insert if absent, revoke), and
the declaration says which.

### 5.5 What a reader sees

One key is always whole. Several keys read together can straddle a
publication, so `state.view(|s| …)` holds the publication lock for reading
while a closure runs. It cannot hold it across an `await`. That is what Node
gives: nothing changes between two `await`s, and anything may change at one.

A list (a console page, a search) merges the unit's own writes over the shared
rows. The ordinary request has written nothing, and pays one check.

The directory has two copies that are read as a whole: the administrator's
and the families'. A request of `/admin-api` brings both up to what is
committed before it reads, so a page shows what the request before it did.

### 5.6 Work started by a unit

`tokio::spawn` does not carry a task-local. A task started inside a unit would
write as nobody's, silently. So the runtime offers three calls, and a guard
refuses a bare `tokio::spawn` in a crate that writes:

* `unit::within(future)`: part of the operation; the unit waits for it;
* `unit::after_commit(f)`: starts when the unit commits, never if it fails;
* `unit::background(future)`: nobody's, and says why.

`outside()`, `checkpoint()` and remote intents keep Node's meaning: commit what
is written, make the call with no unit open, continue in a new unit.

`outside()` and `step()` are awaited by the request's own task or by the work
it handed to a blocking thread and waits for (`Shared::waiting()`): a commit
waits for the operation's work on other threads, and not for the one that asks
for the commit, which writes nothing meanwhile and goes on in the new unit
(`Membership` in `unit.rs`). Never by work on a crypto thread, which would keep
that thread for as long as a partner takes.

### 5.7 A bulk operation

An import, a mass delete or a realm's removal can outgrow the bound on one
write set. **It is not refused for its size: it commits in steps it declares.**

* The operation names its step (`unit.step()` after each person, or each
  hundred). A step is a unit: whole or not at all, with the checks above.
* A failure stops the operation or skips the item, as the operation says. The
  steps already committed stand, and the answer says how far it got.
* A step must be safe to repeat, because a client that was told 503 starts
  again. An import keyed by name already is.
* **An item another operation was faster with is done again** (`unit::item()`),
  over the rows as they are by then. The client of a request with one item
  sends it again after a 503; the client of a bulk request can only send all of
  it again. An item that asked another party on its way is not repeated, and
  its refusal is its own answer. A SCIM Bulk is such an operation: RFC 7644
  section 3.7 makes each of its operations succeed or fail by itself.
* **A whole request is not repeated by the service.** Its body was read, a
  peer may have been asked, and what stands after a rollback (an audit row, a
  counted attempt) would be there twice. The 503 says that nothing was done.
* An operation that passes the bound without declaring steps is a defect. It
  still commits whole, and is logged under a code so that it is found.

## 6. Design C: a lock per key, held to the end

A unit locks each key it writes, and each key it relies on, when it touches it.
A second unit waits. Wound-wait by age breaks deadlocks. Writes go to a private
write set, as in B, and are published at the end.

* **Who holds the write set**: the unit. **When readers see it**: after commit.
* **Conflicts**: by waiting, so the first to arrive wins, as in Node, and no
  unit fails at its end.
* **The transaction**: one per unit, or grouped as in B.

**For it**: the fewest refusals when two operations truly want one row.

**Against it**: a lock is held across signing, password hashing and calls to a
partner, so one slow request holds a hot row for seconds. A read that must be
relied on locks as well, so ordinary reads begin to wait. Every `get()` that
can lock becomes `async`, and 32 source files hold these
stores. A wounded unit has to be stopped in the middle, at an `await`, in code
that did not expect it. Between nodes the locks mean nothing, so the
cross-node merge is needed as well: two mechanisms where B has one.

## 7. The three compared

| | A. Images | B. Write set | C. Key locks |
|---|---|---|---|
| Nobody sees half an operation | only with a lock on every read | yes | yes |
| Nobody acts on a value later withdrawn | no | yes | yes |
| A rollback | restores each key; refuses dependants | drops a map | drops a map, frees locks |
| A dropped request | undone in a destructor | nothing to do | locks freed in a destructor |
| Two units, one key | the second waits, may be refused | merged, or the later is refused | the second waits |
| Deadlock inside a process | cycles, broken by age | none | broken by age |
| Same rule as between nodes | no | **yes** | no |
| Handlers to change | few | few | most |
| Main cost | special cases, dirty reads | one check per read, a copy per write | waiting, `async` reads |

**B was chosen** because it is the only one where a rollback is nothing at
all, and because its conflict rule is one the service must have anyway.

What B costs, stated plainly:

* **Work that is thrown away.** The later of two units that both redeem a code
  finds out at its end, after it may have signed a token. The claim in the
  database, taken first, already prevents most of this.
* **Refusals.** Every store is checked, so two operations that change one key
  at once end in one 503 where Node kept the later value. A store where that
  happens in ordinary use needs a merge, not `LaterStands`. The refusals are
  counted per store, so such a store is found by its number.
* **Memory**: a copy of each changed value, for the life of the request. The
  write set has a bound, as Node's record has (`MAX_IDS`): section 5.7.
* **A single committer** is a queue. Checking and publishing are short, and the
  group shares one COMMIT, so the queue is as long as one transaction. If
  measurement shows it is too long, units with no key in common can commit in
  parallel. That is a later step, not the first.
* **Observers run later.** What reacts to a write (the account watcher, the
  provisioning queue) now hears of it at publication. A consequence that must
  be part of the unit has to be called by the operation, not observed.

## 8. What changes in the code, and how it is tested

**Changes.** `RealmMap`, `SharedMap` and `RealmVec` keep their methods; `get`,
`set`, `update` and `delete` ask for the current unit inside. So the 32 source
files that hold these stores compile unchanged. What does change:

| Where | What |
|---|---|
| `sts-core` | the unit, the write set, the stores reading through it; the conflict declaration and `independent` in `StoreSpec`; settings and the realm registry write into the unit |
| `sts-store` | `Persistence` gains the committer; the drivers gain one `save_together` for all five parts; `minted.rs` hands its batch over instead of flushing alone. `flush()` stays for writer 0 and shutdown |
| `LiveDirectory` | `apply_entry` becomes part of publication; the LDAP server's searches read through the unit |
| `sts-cluster` | `CommitGate` ends the unit: commit on 2xx to 4xx, roll back on 5xx, a panic or an error marked by the handler |
| `sts-http`, `sts-ldap`, `sts-kerberos` | open a unit per request, operation and exchange |
| handlers | those that turn a refusal into their protocol's answer, spawn, call a partner, or hold a value across an `await` and write it back |
| `sts-guards` | the checks of 5.3; no bare `tokio::spawn`; every job and every outward connection says why |

**Order of work**: (1) one transaction per flush, realms first, which is right
under every design (done, 2026-12-22); (2) the unit and the stores, with units off by default
(`persistence.atomicUnits`; done, 2026-12-22); (3) the committer (done,
2026-12-22); (4) the doors, one protocol at a time (HTTP done, 2026-12-22; LDAP
and Kerberos when the runtime has them); (5) partner calls and jobs (done for
what the runtime runs, 2026-12-22). Each step leaves the runtime working.

**What is on when.** `persistence.atomicUnits` counts only where somebody SET
it: the row's own default is Node's, `true`. Off, `Units::run()` runs the
operation as it is and every store writes at once, as before.
**`Units::run_stored()` and `run_stored_blocking()` are units whatever the
setting says**, for what is written under a claim: a person's first sign-in
through a partner, a federation link, a sign-in name, a realm's first
Federation Entity Key. Another node does such a thing as soon as it finds it
not done, so it is stored first and held here after that, and what the store
refused is held nowhere. Only then is the claim given back.

**Where steps 2 to 4 are, and what they leave:**

| | |
|---|---|
| The rows, the write set, the check, the publication | `sts-core/src/cells.rs`; loom runs this source (`sts-store/tests/unit_model.rs`) |
| The unit, savepoints, steps, compensations | `sts-core/src/unit.rs` |
| The declarations | `StoreSpec` (`realm_store.rs`), settings (`settings.rs`), the directory (`sts-store/src/live_directory.rs`) |
| The committer | `sts-store/src/unit_commit.rs` |
| The HTTP door | `guarded()` in `sts-runtime/src/stack.rs` |
| The guards of 5.3 and 5.6 | `sts-guards/tests/unit_rules.rs`; the test over the register of stores is in `sts-runtime/src/unit_tests.rs` |

* **A realm's settings, name and description are changed at once**, like its
  creation (5.4), with a compensation that puts back, key by key, what nobody
  changed since. So they can be seen before the commit. Moving them into the
  write set is open.
* **The registers' directory** (`LiveDir`) is a copy an operation works in, so
  its writes are in the copy before they are committed. **It alone reads them
  there** (`sts-runtime/src/own_rows.rs`): the copy shows each operation its
  own uncommitted rows over the committed ones, and is changed over where its
  lock is taken (`sts_directory::shared`), so no reader can forget to ask. A
  refill takes a unit whole or not at all (`MemoryDirectory::view()`). Work
  on another thread sees its operation's rows only if it carries the unit
  (`unit::carried()`). A decision made from a copy is not kept while the copy
  differs from what is committed (`OwnRows::differs()`). With units off there
  is nobody to tell apart, and a copy shows everybody everything, as before.
* **Operations that write that copy take turns** (`serial_turn.rs`):
  `/admin-api` for a request, and the protocol families, which have one copy
  between them (`Door`), from an operation's first act to its end
  (`unit::hold_turn()`).
* **NO TURN IS KEPT WHILE ITS HOLDER WAITS FOR SOMEBODY OUTSIDE THE PROCESS**
  (`unit::waiting()`). The outbound door does it for every name it looks up,
  every connection and every whole request; a caller that talks over a
  connection it was given puts the conversation in `unit::waiting()` itself,
  and a request's body is read before the turn is taken. The turn is given up
  with the request's writes in its unit, and is taken again, over a refilled
  copy, when the peer has answered. An operation that had written something
  before it waited, and not committed it, is refused at its end (503, nothing
  kept) if somebody else committed the same entry meanwhile. With units off
  what it wrote is everybody's before the wait, as in Node. **Whoever waits
  holds no name, claim or lock that the next one in the turn may want.**
  One such wait was the revocation cache's, where everybody who wants an answer
  waits for whoever is fetching it: it is a wait outside too, or the fetcher
  could not have its turn back. `unit_rules.rs` holds the door to the rule
  (every way through it), and a family that talks over a connection of its own.
* **A code redeemed while its session is signed out.** The redemption is let
  in by the session (`act_while_live()`), so one that ends after the sign-out
  keeps nothing. One that ended before it may not have been there when the
  sign-out revoked the session's tokens. So the sign-out stores, in its own
  commit, that the session was signed out with its access tokens
  (`oauth2.signedOutSessions`), and every door that asks whether a token is
  revoked is told so by that note (`TokenRegister::is_revoked()` in
  `sts-oauth/src/minted.rs`). The tokens are also looked for again once the
  sign-out is stored, which puts them on the list of the revoked. It is the
  redemption that may lose, never the sign-out: a code the sign-out withdraws
  is taken out beside its unit (`GrantStores::withdraw()`), because in it the
  sign-out would be a second spender of the code, and a redemption stored
  first would undo it. The note is kept as long as
  the longest access token issued in the realm can live. The one token that
  could outlive it is the realm's first of a new, longer length, bought in
  this race on another node while the process that signs out dies. **With
  units off** nothing refuses the redemption, and the note alone ends what it
  bought. A refresh it raced with is not covered: an access token refreshed
  just after the sign-out lives until it expires, because the note cannot tell
  it from one of a grant with `offline_access`.
* **Who has no turn refills the copy as well**: a sweep, or a door that only
  reads. Such a refill (`LiveCopy::refresh()`) takes nothing away that is
  written in the copy and not yet taken back. Outside a unit nothing says whose
  that is, so it is the turn that tells: `reload()`, which clears what somebody
  left, is for whoever has it. The turn is kept until the request's writes are
  taken back, and a request that ended in the middle has its own cleared with
  its turn. **Locks: the tree's first, then the count the copy was made at.**
* **What a copy's writer decided from other entries** is held in one of two
  ways, both in `MemoryDirectory::write_all_over()`: `/admin-api` merges its
  writes with what was written since; a family's act is refused where anybody
  wrote to the realm since it looked, and is worked out again. With units off
  that is one step under the lock of the realm's rows.
* **A secret setting is sealed on both ways to the store**: a flush and the
  unit committer each call `Persistence::seal_settings()` on their batch. What
  is prepared for one of them (sealing, or a part added later) is owed to the
  other.
* **What several requests share is made of what is committed**: the index of
  people (`sts-directory/src/live_index.rs`) and the copies
  (`sts-runtime/src/live_copy.rs`) read `MemoryDirectory::committed_row()`.
  The index lays the caller's own writes over its answer. Anything new that
  is kept from one request to the next reads the same way.
* **The directory's rule is the merge of 5.3**, so two units that change ONE
  attribute of an entry do not refuse each other: the later one stands, as
  between two nodes. A value spent out of an entry needs its claim.
* **The certificate authority's rows are a part of the unit**
  (`sts-store/src/authority_rows.rs`): what an operation issues is stored in
  the operation's own transaction, and an operation that is refused has
  issued nothing. Where the store cannot take the row, the whole transaction
  is refused. Six things about it:
  * A serial that was drawn may be lost. An issued row without its operation
    does not exist.
  * **A revocation stands** though its operation is undone: `compensate()`
    writes it again.
  * What every operation shares and the first one to need it makes (a realm's
    hierarchy, a certificate for a published key) is made in `unit::apart()`
    and stands whatever becomes of that operation.
  * A hierarchy that was replaced meanwhile refuses the operation: its
    certificate would chain to an authority nobody publishes.
  * A connection lost at COMMIT leaves the certificate in this process's copy,
    and the next write of the row stores it: a record too many, and never a
    certificate without one.
  * **Over files there is no transaction** over two files: the key file is
    written before the others, so a crash between them leaves a record of a
    certificate that nobody was given.
* **A claim taken for an operation is given back with it**:
  `release_unless_committed()` for a value that is spent,
  `release_at_the_end()` for a turn. A client assertion, a request object and
  a partner's assertion stay `reserved` until the commit and are `spent` by it
  (`UsedAssertions::settle()`): the client that is told to try again can send
  the same document. A proof's `jti` stands.
* **An error told by a redirect or a form is a refusal** (`Answer::refusing()`):
  what it recorded is kept, and a session that ended meanwhile does not turn it
  into a 503.
* **A secret read from a vault or a cloud's store** gives up the turn
  (`Secrets::read()`). **A data key wrapped by a key management service while
  an operation is being committed does not**: the commit is one step for
  everybody, and to let the next one in would show it what is not stored. It
  happens once for each new data key.
* **Work on a crypto thread is its caller's** (`unit::carried()`, given to
  `CryptoPool::carry()` in `Threads::start()`): it writes into the unit, and
  the unit ends after it, also when the client has gone. A request the pool
  refused is a 503, so it leaves nothing, whatever it had written. The
  blocking threads carry none by themselves, because only keys are made
  there. A family's request does its work on one, and takes its unit along
  (`Shared::waiting()`).
* **The policy repository's revisions** (`sts-pdp`, `revisions.rs`) are
  numbered by one task that every waiting request shares, so it does not see
  what a unit has not committed. An act that writes a policy is numbered
  after its commit (`policy_watch.rs`, `soon()`), and nobody waits for it.
* **A KDC exchange is one unit**, and a part of the request's where it came
  to `/KdcProxy`. The keys a realm cannot answer without are nobody's part:
  they are in the store before the claim to make them is given back.
* **A document used once** (`used_assertions.rs`) is reserved until its
  operation is committed, and given back where that is rolled back.
* **A job is nobody's unit** (Node's writer 0), and the scheduler opens none.
  A body that changes several rows for one thing runs them in a unit. One that
  goes through many rows uses `Units::in_steps()`: a hundred items to a step,
  each read again inside it. What a step did is reported after it is stored. A
  step refused for one item is done again an item at a time, so that item
  loses only itself; a store that is out ends the run, which is then a failed
  run, and the next one goes on from there. The session sweep and the
  account-set sweep work this way; a SPIFFE rotation is one unit.
* **An outbound write is held back inside a unit** (`unit::held_back()`,
  STS-STORE-0212). The mail channel asks it; a message handed over inside a
  unit stays queued. GNAP's push and the SCIM client ask it through the port
  the runtime will fill.
  The outbound door (`bins/sts-runtime/src/outbound/`) is told by each
  caller what its request does there, `Effect::Asks` or `Effect::Changes`,
  and refuses the second.
* **An act that changes something at a partner** goes through
  `unit::outside()`, by `while_nothing_is_held()` (`sts-runtime/src/let_go.rs`):
  it reads, commits what it wrote, asks, and writes in a new unit if what it
  read still stands, else it is refused and nothing of the answer is kept.
  `remote_intents.rs` is the way back: a row that says what is about to be
  asked is committed first, and undoes it where the answer was not recorded.
  A partner's signals and federation's registration are made so; the next
  family that changes something elsewhere uses the same two. No import is
  wired in; when one is, it declares its steps with `unit::step()`.
  `unit_rules.rs` lists every job and every outward connection with its
  reason, both ways, so a new one fails until somebody has said which it is.

**Tests under real concurrency:**

* **A model checked in every order.** The write set, the check and the
  publication are small and use only locks, so `loom` (a dev-dependency of
  `sts-store`; `tests/publish_model.rs` is the first model) runs two and three
  units through every interleaving. The properties: a reader sees all of a unit
  or none; a checked key is spent once; a rolled-back unit leaves no trace.
* **Random histories.** Many threads move amounts between keys on a
  multi-threaded runtime, with failures injected at every step. The total never
  changes, in memory, in the store, and after a restart from the store.
* **Every store's declaration**, by the test over the register of stores (5.3).
* **Dropping.** Each door's future is dropped at each `await` in turn. The store
  and the memory must agree afterwards.
* **Two processes on one database**, PostgreSQL and MariaDB, the same histories
  through both, one of them killed during a commit.
* **Node's own cases, by name**: `unit_atomicity.js`,
  `operation_atomicity.js`, `sts_authorization_code_once.js`,
  `flush_one_transaction.js`. Each gets a Rust test, and the protocol jobs run
  unchanged against the Rust image.

## 9. What the owner decided, 2026-12-22

1. **The design is B.**
2. **`checked` is the default for every store.** This changes the proposal,
   where only a few stores were checked and the later write stood in the rest.
   A unit that read a key and then wrote it is refused when the base moved,
   unless the store declares a merge, a tombstone, or that the later one stands
   and why (5.3).
3. **The first to END wins.** Accepted.
4. **A commit the store could not take undoes the operation.** Accepted, as a
   deliberate difference from Node (#351).
5. **An uncommitted value is never visible.** Accepted, as a deliberate
   difference from Node.
6. **A bulk operation past the bound commits in steps it declares.** It is not
   refused for its size (5.7).

## 10. Deliberate differences from Node

For the release notes of the cutover (D21), which is otherwise equivalent to
the release before it.

| What | Node | Rust |
|---|---|---|
| **Which of two operations on one key wins** | the first to ARRIVE; the second waits for it, and is undone if it fails | the first to END; the other is merged or refused. A code presented twice at once is still redeemed exactly once, but it may be the second request that gets the tokens |
| **An operation whose commit the store could not take** | answered 503, but the write is kept in memory and stored later, so it may still take effect (#351) | answered 503 and undone. Nothing of it happens unless the client repeats it |
| **A value another operation has not committed** | can be read; who writes after reading it may be undone with it | is never visible. An operation is not undone because another one failed |

What an operator or a client sees: a 503 with `Retry-After` always means "not
done, send it again". Before the cutover it could mean "done a little later".
The one exception is Node's too: a connection lost at COMMIT whose outcome
cannot be learned (STS-STORE-0206).

## 11. Stores read on demand (approved, 2026-12-23)

**The goal**: 200 million people with the start time and the memory of one
thousand. Node reads 27 stores on demand (`onDemand` in its sources), the
sessions through a window, and people and devices through another. Rust loads
all of it. What follows is one mechanism for the three.

**11.1 The rows.** The shared copy of a store (`Cells`) gets a third answer.
A key is held, is known to be absent, or is **not held**, which says nothing.
A store declares `on_demand: { most, index, sort }` in its `StoreSpec`; the
numbers and the indexes are Node's. Three questions, all in `sts-store`:

| Question | Asked of | Bound |
|---|---|---|
| by key, several stores in one round trip | `sts_minted`'s primary key (`read_many`) | the keys asked |
| by index (a family, a person, a session) | `sts_minted_index` | a page, and whether there is more |
| the newest | `sts_minted_index_sort` (`newest`) | a page |

A walk of everything is a page at a time in key order and is for jobs. A bound
on memory drops what was not used lately (a used bit per row, read without the
write lock). It writes nothing: dropping is not deleting.

**11.2 Units.** A fetched row goes into the shared copy, and a unit reads it
from there like any other. So its base, the check at the commit and the merge
are unchanged, and a unit still reads its own writes first. Three rules:

* **A row somebody uses is not dropped.** The check compares a row with the
  one the unit first saw, so a dropped row would look like a change. A unit's
  slot holds the row (or the remembered absence), and what has another holder
  stays. The same holds for a write not yet stored: with units off, and in an
  independent store, a key in the journal or in a flush under way is kept, and
  is never read from the store, which has the old row.
* **A row is written over what was read.** A `set()` of a key that is not held
  is refused as in 11.3. A new random key says so: `create(key, value)`, whose
  base is "absent" without asking.
* **A fetch is not overtaken.** It is registered before it asks. A change that
  arrives for a key being fetched marks it, and a marked answer is read again.

**11.3 Who waits.** The door does, once. `on_demand::fetch(&[...])` is
asynchronous and is called before the plain checks, with every key they need:
for a token its record, its revocation, its session and its family, in ONE
statement. Work that runs on a blocking thread already may ask there. No
runtime thread waits.

**A plain function that misses cannot take it for "absent".** A store on
demand has no `get() -> Option`. It has `held(key) -> Result<Option<V>,
NotHeld>`, so each of the callers is found by the compiler when its store
changes over. And a miss also **condemns the operation**: the unit is refused
at its end (503, a code of its own, the store and the calling line in the log)
even if the caller threw the error away, and a debug build stops there. A test
runs each door with a cache of nothing, so a key the door forgot to fetch
fails in the test and not under load.

**Many that miss one key make one statement.** A fetch under way is found by
the next that needs its key, and both wait for the one answer; it belongs to
nobody, so the first to give up does not end it for the others. A fetch that
failed is the failure of all who waited, and the next one asks again.

**11.4 A read that fails is a refusal**: `Unread`, 503 with `Retry-After`, and
nothing is remembered. Node answers "absent" here (STS-STORE-0084), which is
safe for a token and not for a revocation; Node keeps those keys resident for
that reason. A row that is there and will not open (0085) refuses that
credential and is not "absent" either.

**11.5 Another node's change** replaces a row that is held, removes a
remembered absence, marks a fetch under way, and is otherwise skipped without
its body being read. An absence is remembered for 60 seconds.

**What a stranger makes up takes no room from what is real.** Absences have a
bound of their own, and what is dropped to keep it is an absence. And nothing
is asked for a value that can be refused without the store: its form, its
length and its signature are checked first, so a made-up token that is signed
by nobody never becomes a statement. What cannot be checked so (a code, an
opaque handle, a user name) is asked for, under the rate limits its door has.

**11.6 Revoked tokens.** Node keeps the key of every live revocation in
memory. A sign-out revokes what its session issued, so with 200 million people
signing out once a day and tokens that live an hour this is about 25 million
keys, 600 MB to 1 GB in every process, all read at every start; and refresh
tokens, which live for days, are among them and multiply it. I propose to keep
none. The door reads the token's record from the store already, and the
revocation is one more key in the same statement. A token used again is
answered from memory: "not revoked" is a remembered absence, and the
revocation, when it comes, removes it through the change log, which is when
Node learns of it too. It costs one thing: while the database is away a token
not seen in the last 60 seconds is refused instead of accepted. The absence of
a revocation may therefore not outlive the log being read: when the log cannot
be read (`Behind`), remembered absences of this store do not count.

**11.7 An index that is not complete.** Node's marks, in Node's place
(`$index-complete$`), so either service can finish what the other began. Until
the mark is there the store is `whole`: read at the start as today, and "not
held" means absent. An empty store is on demand at once. The filing is the
scheduler job that Node has, in slices. One difference: a process that sees
the mark appear begins to drop rows then, and needs no second start.
Memory mode and an LDIF store stay whole, through the same calls, which then
never wait. **With several cells the stores are on demand too**, as in Node,
which asks only for a database, persisted minted state and sealed keys
(`onDemandActive()`), and reads each store from its own tier. Only Node's
session window and directory window need a single cell.

**11.8 The directory.** The same rows, fetch, units, misses and changes carry
it: people and devices on demand, everything else resident, as in Node. What
does not carry over is the question. `LiveIndex` holds every value of every
entry in memory; for people and devices "who has this value" and "who is under
this name" become statements over the columns Node writes. And most callers
are plain functions over the whole tree, so this half is much larger than the
stores. It comes second. A door fetches the caller's entry with their token;
an act fetches its target before it takes the turn; a search with no index
goes by pages.

**11.9 Order, and what is measured.** (1) `Cells`, the declaration, `fetch`,
the refusal of a miss, tested on one store, `oauth2_bcp.refreshFamilies`, which
has no index. (2) The indexed stores and the job. (3) The token stores with the
OAuth agent, sessions, account sets, users. (4) The other stores of the list.
(5) The directory. After each: the start and the memory at 20,000 and 200,000
people, which must be equal; the number of statements a request makes; and two
nodes, both engines, with a cache of one row, so that every rule of 11.2 is
met; and many made-up keys beside real ones, after which the real rows are
still held. What a request adds is at most one round trip, for a caller not in
memory.

**11.10 The directory in pieces.** Two agents can work at once after 11.9's
step 1. The first piece needs nothing of it and goes before.

* **D0, the whole copies.** `live_copy.rs` keeps every entry a second time for
  the management API and a third for the authorization server, each with an
  index of its own. First, a small head: `Entries` holds the shared rows
  (`Arc<StoredEntry>`) instead of copying them, so a copy costs its keys and
  its index. Then the copies go: the `Directory` a request works in begins
  EMPTY, takes a row from the shared copy when it is asked for, and holds what
  the request wrote. Its questions are `LiveIndex`'s, with the request's own
  rows laid over the answer. The refill, the rows passed over and the lock that
  every reader of a copy waits for go with them. The request's tree is then the
  place where a row that is not held is noticed.
  Files: `sts-directory` (`entries.rs`, `shared.rs`), `live_copy.rs`,
  `own_rows.rs`, `admin_api.rs`, `oauth.rs`, `family_kerberos/register.rs`.
* **D1, the questions** (47 places). One interface in `sts-directory`: a field,
  a value, a page, answered as the keys that hold it; for groups, roles and the
  rest by `LiveIndex`, for people and devices by a statement over the columns
  Node writes, with the request's own rows laid over. The statements and their
  plans on both engines are in `sts-store`, and only this piece touches them.
  Its callers: `directory.rs`, `back_links.rs`, `identity_values.rs`,
  `sts-devices`, the two `wiring.rs` of `sts-authn-api`, `identity_funnel.rs`,
  `person_rules.rs`, `assertion_issuers.rs`, `trust/signers.rs`,
  `family_ws_trust/ports.rs`, and the 22 walks that want people or devices,
  which become pages or questions (`admin_views.rs`, `family_scim.rs`,
  `family_ssf`, `family_federation/ports.rs`, `family_delegation/policy.rs`,
  `family_kerberos/register.rs`).
* **D2, the reads by name** (about 65 places in 24 files). The declaration of
  the container as on demand, the fetch by key for entries, its place at each
  door (the caller with their token, the target before the turn is taken), and
  the test with a cache of nothing for each. Its files: the doors, `trust.rs`,
  `family_ldap`, `family_account`, `family_oid4vc/ports.rs`, `claim_sets.rs`,
  `family_xacml/caller.rs`, `persistence.rs`, `shadow.rs`.

D1 and D2 meet in one type, the asynchronous fetch, which D1 fills by a value
and D2 by a key. It is written first, with both forms, in step 1. People and
devices stay resident until both pieces are in; one switch in the declaration
turns them, so neither piece can break the other's callers.

## 12. Before units are on by default

Units on by default comes before the cutover (2026-12-23): without them people
and devices have to stay in memory, and a start grows with their number. Units
off stays for a service that keeps everything in memory. Who does a point
strikes it out here, with the head it came in. The list was written from the
work of the days before, so look first whether a point still stands.

**Something wrong could be stored or told**

| | What | Whose |
|---|---|---|
| 1a | The LDAP door opens no unit: one for each operation | units |
| 1b | The Kerberos door opens none: one for each exchange | SAML |
| 2 | Creating a realm, its settings and its name are seen before the commit, and a removal is not undone by a refusal | directory |
| 3 | The certificate authority writes outside the unit: a certificate of an act that is then refused | trust |
| 4 | Rows that were read are not compared at the commit, only written ones, and an operation that wrote nothing is not checked at its end. No harm while everything is in memory and the publication is held; needed before a read may wait | units |
| 5 | What calls a partner or runs long says so: `outside()`, `held_back()`, an `Effect`; imports and bulk acts `step()` or `item()` | every owner |
| 6 | A claim won by an act that is rolled back is released, as a compensation | every owner |
| 7 | A value spent out of an entry needs a claim: two changes of one attribute are merged, and both would win | directory |
| 8 | `sts-pdp` numbers a revision when it is told of a change, not after the commit | SAML |

**It stops or slows others**

| | What | Whose |
|---|---|---|
| 9 | An act keeps its turn to its end, also while it waits for a crypto thread, and up to 16 s for a claim | units |
| 10a | The audit log's export and synchronous SMTP wait without `unit::waiting()` | directory |
| 10b | So do the secrets vault and the KMS | trust |
| 11 | A task of `within()` does not carry the turn of who started it | units |
| 12 | A large LDAP search keeps others from the directory; ends with a tree for each operation | units |

**An operator or a client sees it**

| | What | Whose |
|---|---|---|
| 13 | Concurrent first sign-ins of one person may be answered 503 | units |
| 14 | A refusal that is a redirect (302, 303) of a request whose session ended is answered 503 | trust |
| 15 | The audit row of an act that was rolled back stays, MARKED AS ROLLED BACK; the report of an expired session goes after the commit of its end | directory |
| 16 | One-time-code counters are raised outside the unit, on purpose: a refused attempt counts. It has to stay so | nobody |

**Tests and the setting**

| | What | Whose |
|---|---|---|
| 17 | The setting counts only where it is SET; its own default is `true`, as in Node. One line, and then the tests without a database run with units on for the first time | units |
| 18 | At least five fixtures of the runtime assume development mode | units |
| 19 | Every Rust suite and every job of `tests/protocol/` with units on, both engines, one node and two; then the same load off and on, for the cost | all |
| 20 | `an_act_that_was_undone_is_told_to_nobody` failed once and is not explained; nor are 212 rows in the inbox of the shared-signals receiver | units |
