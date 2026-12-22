<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: BUSL-1.1
-->

# Units of work in the Rust runtime (decision D17)

**STATUS: A PROPOSAL FOR THE OWNER, 2026-12-22. Nothing here is decided and no
code implements it.** It answers D17 in `rust/DESIGN.md` (section 9): how a
business operation commits whole or not at all (#1590) when many threads share
one copy of the state. Section 9 lists what has to be decided.

**The recommendation is design B**: an operation's writes are kept in a
private write set, checked when it ends, stored in one database transaction,
and only then published to the shared state.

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
* One flush is up to four transactions, in the order directory, realms,
  settings, minted rows. Node's is one, with the realms first. A crash in
  between can leave a directory row whose realm does not exist.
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

## 5. Design B: a private write set, checked and published at the end (recommended)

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
write whose commit failed stays in memory and is stored later (#351).
Section 9, question 3, asks about this difference.

### 5.3 Conflicts

**The rule is the one two NODES already follow.** Two units that wrote one key
are settled by the function that settles two nodes that wrote one row:

| The key is | Settled by |
|---|---|
| a directory entry | the three-way merge, attribute by attribute |
| a minted row whose store has a merge | that merge |
| a row the other unit deleted, in a store with tombstones | the delete stands: a session that was ended stays ended |
| a realm's setting, a process setting | key by key, the later one stands |
| anything else | the later one stands, unless the unit *relied* on the value |

**"Relied on" is what stops a double spend.** A unit that read a key and then
wrote it relied on the value it read. In a store declared `checked`
(authorization codes, device codes, grants, pending sign-ins, one-time links)
a moved base refuses the later unit, and the caller decides what that means: a
second redemption of a code is `invalid_grant`, not a 503. Where nobody
handles it, it is 503 with `Retry-After`. A unit may also name a key it only
read (`unit.rely_on(key)`): "the account was not locked" while it writes a
session.

This also closes point 2 of section 2: a check followed by a write is safe
whichever thread runs it.

There is **no wait between units, so no cycle and no deadlock** inside a
process. The first to END wins, where Node's first to ARRIVE wins. In the
database the committer writes in one fixed order, as now.

### 5.4 What is not in the write set

* **Independent stores** keep Node's declaration, at the store: replay caches,
  nonces, rate limits, revocations, the audit log, counters. A write goes to
  the shared copy and the journal at once.
* **Claims** (`cluster_claims`) are settled in the database at once, as now.
  They remain what makes a value single-use ACROSS nodes. A unit registers the
  release of its claim as a compensation.
* **Key sets** are replaced whole and are nobody's unit, as in Node.
* **A realm's creation** opens sockets and builds a hierarchy. It keeps a
  compensation: the realm is defined at once, and removed if the unit fails.
* **The certificate authority** keeps a merge that never loses a revocation or
  a serial. Its rows are settled by that merge at step 1.

### 5.5 What a reader sees

One key is always whole. Several keys read together can straddle a
publication, so `state.view(|s| …)` holds the publication lock for reading
while a closure runs. It cannot hold it across an `await`. That is what Node
gives: nothing changes between two `await`s, and anything may change at one.

A list (a console page, a search) merges the unit's own writes over the shared
rows. The ordinary request has written nothing, and pays one check.

### 5.6 Work started by a unit

`tokio::spawn` does not carry a task-local. A task started inside a unit would
write as nobody's, silently. So the runtime offers three calls, and a guard
refuses a bare `tokio::spawn` in a crate that writes:

* `unit::within(future)`: part of the operation; the unit waits for it;
* `unit::after_commit(f)`: starts when the unit commits, never if it fails;
* `unit::background(future)`: nobody's, and says why.

`outside()`, `checkpoint()` and remote intents keep Node's meaning: commit what
is written, make the call with no unit open, continue in a new unit.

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

**B is recommended** because it is the only one where a rollback is nothing at
all, and because its conflict rule is one the service must have anyway.

What B costs, stated plainly:

* **Work that is thrown away.** The later of two units that both redeem a code
  finds out at its end, after it may have signed a token. The claim in the
  database, taken first, already prevents most of this.
* **Memory**: a copy of each changed value, for the life of the request. The
  write set needs a bound, as Node's record has (`MAX_IDS`). A bulk operation
  past it is refused with a code, or commits in steps it declares.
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
| `sts-core` | the unit, the write set, the stores reading through it; `independent` and `checked` in `StoreSpec`; settings and the realm registry write into the unit |
| `sts-store` | `Persistence` gains the committer; the drivers gain one `save_together` for all five parts; `minted.rs` hands its batch over instead of flushing alone. `flush()` stays for writer 0 and shutdown |
| `LiveDirectory` | `apply_entry` becomes part of publication; the LDAP server's searches read through the unit |
| `sts-cluster` | `CommitGate` ends the unit: commit on 2xx to 4xx, roll back on 5xx, a panic or an error marked by the handler |
| `sts-http`, `sts-ldap`, `sts-kerberos` | open a unit per request, operation and exchange |
| handlers | those that spawn, call a partner, or hold a value across an `await` and write it back |
| `sts-guards` | no bare `tokio::spawn`; an outbound write asks `inside_unit()` |

**Order of work**: (1) one transaction per flush, realms first, which is right
under every design; (2) the unit and the stores, with units off by default
(`persistence.atomicUnits`); (3) the committer; (4) the doors, one protocol at
a time; (5) partner calls and jobs. Each step leaves the runtime working.

**Tests under real concurrency:**

* **A model checked in every order.** The write set, the check and the
  publication are small and use only locks, so `loom` can run two and three
  units through every interleaving. The properties: a reader sees all of a unit
  or none; a checked key is spent once; a rolled-back unit leaves no trace.
* **Random histories.** Many threads move amounts between keys on a
  multi-threaded runtime, with failures injected at every step. The total never
  changes, in memory, in the store, and after a restart from the store.
* **Dropping.** Each door's future is dropped at each `await` in turn. The store
  and the memory must agree afterwards.
* **Two processes on one database**, PostgreSQL and MariaDB, the same histories
  through both, one of them killed during a commit.
* **Node's own cases, by name**: `unit_atomicity.js`,
  `operation_atomicity.js`, `sts_authorization_code_once.js`,
  `flush_one_transaction.js`. Each gets a Rust test, and the protocol jobs run
  unchanged against the Rust image.

## 9. What the owner is asked to decide

1. **The design**: B, as recommended, or A or C.
2. **The first to END wins, not the first to arrive.** For a code presented
   twice at once, exactly one is still redeemed; it may be the second. Is that
   acceptable? If not, the claim is taken at the start for those stores, which
   restores Node's order at the price of one database call.
3. **A commit the store could not take undoes the operation**, and the client
   repeats it. Node keeps the write and stores it later (#351), so an operation
   answered 503 may still happen. B can only do the former. It is the cleaner
   promise, and it is a change of behaviour.
4. **An uncommitted value is never visible.** This is stricter than Q3, where
   the dirty read was accepted.
5. **The bound on one unit**: a bulk import larger than it is refused, or
   commits in declared steps?
