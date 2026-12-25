// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: write_scope.js
//
// ===========================================================================
// ONE BUSINESS OPERATION STANDS OR FALLS TOGETHER (ASVS 5.0.0 2.3.3, #2454).
//
// A record is one request, one LDAP operation or one KDC exchange. The
// barrier (`cluster/cluster_barrier.js`) makes it and runs the work inside
// `run()`. Every write that names a key notes it with `wrote()`, and the
// FIRST write of that key in the record keeps the value it replaced
// (`remember()`). A permanent data error in any row of that record commits
// none of them: the store already rolled the transaction back, and
// `rollback()` puts memory back to the value the first write replaced.
// The image is opaque and is not serialised on the write. `rollback()`
// runs on the failure's own turn and does not yield: the next turn of
// this loop may write the same key, and the note of a write runs only
// after that write.
//
// A write with NO record — a scheduler job, a background sweep — keeps the
// #1347 / #1391 / #1463 bisect. It commits every row it can, drops only the
// one the column can never hold, and refuses nobody. That is what keeps a
// revocation that shared a flush with somebody else's poison.
//
// * **A request carries a RECORD of the keys it wrote.** Not a window of
//   generations: the generation is per process, and a window would refuse
//   every request that happened to be writing when somebody else's value
//   was dropped.
// * **A drop is noted by key** (`dropped()`), with the position the flush
//   had reached when it READ the value (`takePosition()`), and a sentence
//   naming the store and realm and never the key itself, which for several
//   stores IS the credential.
// * **`lostFor(record)` is what the request lost**: a key it wrote whose
//   latest write is the one the flush took — `writeAt <= drop.taken` and
//   `drop.taken` is after the record began. A later good write of the same
//   key, by this request or another, is not that drop.
//
// The drops are kept for `KEPT_MS` (two minutes) and at most `MAX_DROPS`,
// pruned when one is added or read — a request asks within seconds of its
// commit, and nothing here is periodic. A record holds at most `MAX_IDS`
// keys; past that it is marked `overflow` and `lostFor()` answers every drop
// made since it began, erring towards "not done" for a write that large.
// A leaf: `async_hooks`, bunyan and the error-code table. The undo image is
// opaque. The module that owns the store registers the function that puts
// it back, and the question whether a key is in a save already sent.
//
// WHAT IS HELD, AND FOR HOW LONG (#2483). Three maps are shared by every
// request of the process, and each entry is freed by a named event:
//
// * `frames` (key -> before-images, oldest first) and `owners` (key -> the
//   record that last wrote it) are written on a request's write and freed
//   when a save COMMITS the key (`releaseKey()`, only the frames that save
//   covered), when `rollback()` restores it, and when the owner DISCARDS
//   the key unwritten (`releaseKey()` with no position: a minted journal
//   cleared because minted state is not persisted here, a removed realm).
//   A write with no record never adds an entry: it steals the key only
//   where a frame is held, and otherwise removes the owner.
// * Both are capped (`MAX_FRAMES`, `MAX_OWNERS`). A request that would
//   pass a cap is DEGRADED, not refused: its frames and owner stamps are
//   dropped and it falls back to the #1590 behaviour — its rows are
//   isolated one by one, a dropped one refuses it, and nothing it wrote
//   is put back (`STS-STORE-0187`, `stats().overflows`).
// * A rollback never restores a key whose save is already sent by another
//   save than the one failing (`setBusy()`): memory would go back while the
//   store commits the newer value and the shadow advances to it, and the
//   three would disagree for good. The key is left as the store will have
//   it, and the frame stays for that save to release (`STS-STORE-0188`).
//
// Every map is touched only on this thread, and `rollback()` does not
// yield, so no other turn sees a half-restored key.
//
// ===========================================================================
// THE RECORD BECOMES A UNIT OF WORK (ASVS 5.0.0 2.3.3, #1590 P1).
//
// A record (`record()`) lives until a save commits its keys. A UNIT
// (`begin()`, `unit()`) lives until the OPERATION is decided, and its
// failure puts back every key it wrote, whatever was already saved:
//
// * **States.** `open` until `end(u, 'commit' | 'abort')`, then `committed`
//   or `rolledBack`. `live` holds the open units of this thread.
// * **Frames are held until the unit ends.** A save that commits a key of
//   an open unit marks its frame `saved` instead of freeing it
//   (`releaseKey()`); the commit frees the saved frames, and an abort puts
//   back every frame, saved or not, through the kind's applier with
//   `journal` set, so the restored value is owed to the store again. In
//   this phase the store is unchanged: an earlier save of a unit that
//   later aborts may already be committed, and the store reaches the
//   restored value only at the next flush. Holding an open unit's keys out
//   of the flush, and one transaction per flush, are #1590 P4.
// * **Savepoints.** `unit(name, fn)` inside a unit opens a child. Its abort
//   rolls back only its own frames; its commit merges its frames, owners,
//   dependencies and after-commit queue into the parent, which keeps the
//   older image of a key both wrote.
// * **Write-write dependencies (rcbj's Q3).** A unit that writes a key
//   another open unit owns DEPENDS on it. It cannot commit before that one
//   has (`ready()`, bounded by `persistence.unitDependencyWaitMs`); if that
//   one aborts, every unit that depends on it, directly or not, is rolled
//   back in the same pass and answered 503 with Retry-After; a write that
//   would close a cycle dooms the operation on it begun last, at once
//   (wound-wait by age, so nothing deadlocks in memory and the first to
//   arrive is never starved). Reads are not tracked: a unit
//   may read another's uncommitted state, which is the accepted residual.
// * **Writer 0 on an open unit's key** steals it, as before (#2483), and
//   that key is PINNED: an abort of the unit leaves the job's value, puts
//   back the rest, and says how many (`STS-STORE-0197`).
// * **A write after its unit ended** (a promise that outlived its request)
//   is writer 0's, logged once per call site (`STS-STORE-0193`) so the
//   leak can be found and moved to `afterCommit()`.
// * **`afterCommit(fn)`** runs `fn` once the unit has committed, never when
//   it aborts, and at once with no unit. Nothing is deferred through it yet
//   (#1590 P6 moves mail, Shared Signals and the outbound deliveries).
// * **`independent(fn)`** runs `fn` as writer 0, outside every unit, for a
//   write that must survive the operation's abort (the audit log, a
//   revocation, a failure count).
//
// ===========================================================================
// WHAT SURVIVES AN ABORT, DECLARED AT THE STORE (#1590 P2).
//
// A value an operation SPENT stays spent when the operation fails: a DPoP
// `jti`, a nonce, a replay-cache entry, a rate-limit count, a revocation.
// Putting one back would hand a replayed credential a second go for the
// price of making the first attempt fail with a 5xx. So the store says so
// ONCE, where it is declared (`realms.map({ persist, independent })`,
// `declareIndependent('m', handle, why)`), and every write of it is writer
// 0's whatever unit it is made in: no before-image, no owner, no stamp, no
// dependency, and a dropped row refuses nobody (#1347's row bisect). No
// call site has to remember to wrap it, which is the point: a new write of
// a replay set is independent without anybody noticing it was needed.
//
// A directory ATTRIBUTE can be independent too (`declareIndependent('d',
// name, why)`), for a count kept on the person's entry: a unit's rollback
// of that entry puts back every other attribute and leaves these at the
// value they hold now (`independentAttributes()`, read by the directory's
// applier).
//
// What is NOT declared here because it never enters a unit: a claim
// (`cluster/cluster_claims.js`) and a counter (`cluster/cluster_counters.js`)
// — a TOTP step, a WebAuthn signature counter and challenge, a recovery
// code, `common/used_assertions.js`, `common/transactions.ts` — are each a
// statement on the store or this process's plain map, and nothing in them
// calls this module. `tests/unit_independent_writes.js` holds the list,
// both halves.
//
// `persistence.atomicUnits` off (rcbj's Q9) restores #2454 exactly: the
// barrier makes a record only where it holds the answer, and `unit()` runs
// its function in the record it is called in. Shared state, all on one
// thread: `live` and each unit's `deps`, `dependants`, `children` and
// queue; every change to them is synchronous, so no turn sees a unit half
// ended. A unit never crosses a thread: a request worker and the front
// each have their own module.
// ===========================================================================

const { AsyncLocalStorage, AsyncResource } = require('async_hooks');
const bunyan = require('bunyan');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'sts-write-scope' });

const PersistenceProperties = require('./properties');
const KEPT_MS = PersistenceProperties.KEPT_MS;
const MAX_DROPS = PersistenceProperties.MAX_DROPS;
const MAX_IDS = PersistenceProperties.MAX_IDS;
// The backstops (#2483). A key with frames is one entry of `frames`; a key
// a request owns is one of `owners`. Tens of thousands of keys in flight at
// once is already far past one process's traffic between two flushes.
const MAX_FRAMES = PersistenceProperties.MAX_FRAMES;
const MAX_OWNERS = PersistenceProperties.MAX_OWNERS;
// Record ids degraded past a cap, so a stamp already written under one is
// read as no request's. Oldest first; only the newest are kept.
const MAX_DEGRADED = PersistenceProperties.MAX_DEGRADED;
// One overflow line, then at most one a minute with the count.
const OVERFLOW_LOG_MS = PersistenceProperties.OVERFLOW_LOG_MS;

/** @type {AsyncLocalStorage<any>} */
const scope = new AsyncLocalStorage();
// key -> { at, taken, what }, oldest first (a re-drop moves to the end).
const drops = new Map();
// One clock for writes and takes. A record stores the clock when it began;
// `wrote()` advances it and keeps the latest position of each key; a drop
// carries the position at which the flush read the value. Comparing those
// two is what keeps a later good write of the same key from being refused
// for an earlier poison read (#1590).
let clock = 0;
// 0 is "no request". A record's id starts at 1.
let nextRecord = 1;
// kind + NUL + id -> the latest writer's record id. 0 is a write no
// request owns, and a later one of those steals the key so a stale
// request cannot put its value back over it (#2454).
const owners = new Map();
// kind + NUL + id -> the clock at which its owner was last set (#2483). A
// save that read the key at or after it carried that write, so a commit
// releases the owner only then; a later write keeps its owner.
const ownedAt = new Map();

// Hot path: both maps together. No Entering/Leaving pair.
function setOwner(key, id) {
  owners.set(key, id);
  ownedAt.set(key, clock);
}

// Hot path, beside setOwner(). No Entering/Leaving pair.
function dropOwner(key) {
  owners.delete(key);
  ownedAt.delete(key);
}
// kind + NUL + id -> [{ recId, image }], oldest first. The first write of
// a key in a record keeps the image; a later write of the same record does
// not replace it.
const frames = new Map();
// kind -> (id, image, nextOwner) puts the image back. nextOwner is the
// record that owned the key before this one, or 0.
const appliers = new Map();
// kind -> (id, image) true while a save already SENT holds the key (#2483).
const busies = new Map();
// Records degraded past a cap (#2483), and what was said about them.
const degraded = new Set();
const counts = { overflows: 0, skipped: 0 };
let overflowLoggedAt = 0;
let overflowLoggedCount = 0;
// The open units of this thread, by id (#1590 P1). A record made by
// `record()` is never here: it keeps #2454's life, ended by its saves.
const live = new Map();
// Each kind's answer to whether a key is still to be stored (`setOwed()`).
const owedAsks = new Map();
// What the units did, for `unitStats()`.
const unitCounts = { begun: 0, committed: 0, rolledBack: 0, cascaded: 0,
                     cycles: 0, timedOut: 0, pinned: 0, writesAfterEnd: 0,
                     effectsDropped: 0, afterCommitFailed: 0, independent: 0,
                     independentWrites: 0, compensated: 0,
                     lateKept: 0, lateUndone: 0,
                     compensationsFailed: 0, handedOver: 0,
                     undoneByUnit: 0 };
// The stores and attributes whose writes survive an abort (#1590 P2):
// minted handle -> why, and lower-cased attribute name -> why.
const independentStores = new Map();
const independentAttrs = new Map();
// THE HOLD (#1590 P4a): kind -> what notes a key again for the flush, and
// a savepoint that committed -> the unit it merged into, while that unit
// is open, so a key a savepoint wrote is still held for its parent.
const renoters = new Map();
// Who is told a top-level unit that had written was rolled back (#1590
// P6): the audit log, which this module may not require.
const rollbackListeners = [];
const mergedInto = new Map();
// How long an open unit's rows are held out of the store before they are
// written anyway: a unit that never hands its answer over must not keep
// its writes in memory for ever. Past it the unit is degraded
// (STS-STORE-0187), and what it wrote is written as P1 wrote it.
const MAX_HOLD_MS = 120000;
// Call sites already logged for a write after their unit ended, at most
// MAX_SITES of them: one line per site, never one per write.
const loggedSites = new Set();
const MAX_SITES = 1000;
// What each doom is answered with. `refuse` is a 503 with Retry-After in
// place of the handler's answer; an explicit abort keeps the answer the
// operation chose.
const DOOMS = {
  cascade: { code: 'STS-STORE-0194', refuse: true,
             why: 'an operation it wrote on top of was rolled back' },
  cycle: { code: 'STS-STORE-0195', refuse: true,
           why: 'its write would have closed a cycle of write ' +
                'dependencies with another operation' },
  timeout: { code: 'STS-STORE-0196', refuse: true,
             why: 'an operation it wrote on top of did not end within ' +
                  'persistence.unitDependencyWaitMs' },
  aborted: { code: '', refuse: false, why: 'it aborted itself' },
  parent: { code: '', refuse: false,
            why: 'the operation it is a savepoint of was rolled back' },
  // A CHECKPOINT WHOSE COMMIT FAILED (#1590): nothing was sent.
  checkpoint: { code: 'STS-STORE-0210', refuse: true,
                why: 'what it had written could not be committed before a ' +
                     'remote call, and the call was not made' }
};
// How a unit's rows are made durable before a remote call: persistence.js's,
// which this module may not require. `(unit) => Promise<{ failed, lost }>`.
let committer = null;

/**
 * A record of one operation's writes; a unit (`begin()`) carries the rest.
 * @typedef {{ at: number, seq: number, id: number,
 *   ids: Map<string, number>, overflow: boolean, degraded: boolean,
 *   state: string, name?: string, parent?: any, deps?: Set<number>,
 *   dependants?: Set<number>, children?: Set<number>, saved?: Set<string>,
 *   after?: Function[], compensations?: Function[],
 *   waiters?: Function[], doom?: any,
 *   pinned?: number, spared?: Set<number>,
 *   depKinds?: Map<number, string>, handedOver?: boolean,
 *   merged?: number[], released?: Function[],
 *   openedAt?: number, outside?: number,
 *   answered?: boolean, ghost?: any, ghosts?: any[], ghostOf?: any,
 *   several?: string, toldRolledBack?: boolean }} WriteRecord
 */

/**
 * A new record for one request's writes.
 * @returns {WriteRecord}
 */
function record() {
  log.debug("Entering record().");
  /** @type {WriteRecord} */
  const rec = { at: Date.now(), seq: clock, id: nextRecord,
                ids: new Map(), overflow: false, degraded: false,
                state: 'record' };
  nextRecord += 1;
  log.debug("Leaving record().");
  return rec;
}

/**
 * A new open UNIT (#1590 P1): a record that lives until `end()` decides the
 * operation, whose frames no save frees while it is open. Top level, or a
 * savepoint of `parent`.
 * @param name - what the unit is, for the log (`POST /scim/v2/Users`)
 * @param parent - the open unit this is a savepoint of, or null
 * @returns the unit
 */
function begin(name, parent) {
  log.debug("Entering begin(). " + name);
  const u = record();
  u.state = 'open';
  u.name = String(name || 'an operation');
  u.parent = parent && live.has(parent.id) ? parent : null;
  u.deps = new Set();
  u.dependants = new Set();
  u.children = new Set();
  u.saved = new Set();
  u.after = [];
  u.compensations = [];
  u.waiters = [];
  u.doom = null;
  u.handedOver = false;
  u.released = [];
  u.merged = [];
  u.openedAt = Date.now();
  u.pinned = 0;
  if (u.parent) {
    u.parent.children.add(u.id);
  }
  live.set(u.id, u);
  unitCounts.begun += 1;
  log.debug("Leaving begin(). " + u.id);
  return u;
}

// Hot path: whether a record is an open unit. No Entering/Leaving pair.
function isOpen(rec) {
  return !!rec && rec.state === 'open' && live.has(rec.id);
}

// Hot path: whether a record is a unit that has already ended. No
// Entering/Leaving pair.
function hasEnded(rec) {
  return !!rec && (rec.state === 'committed' || rec.state === 'rolledBack');
}

// The top-level unit a savepoint belongs to. Hot path, beside isOpen().
function topOf(u) {
  let at = u;
  while (at && at.parent) {
    at = at.parent;
  }
  return at;
}

/**
 * Runs `fn` with `rec` as the record its writes are noted in.
 * @param rec - a `record()`, or null to run `fn` as it is
 * @param fn - the work
 * @returns what `fn` returns
 */
function run(rec, fn) {
  log.debug("Entering run().");
  log.debug("Leaving run().");
  return rec ? scope.run(rec, fn) : fn();
}

/**
 * Runs `fn` outside the current record. A timer armed inside a request
 * would otherwise flush as that request (`schedule()`, #1590).
 * @param fn - the work
 * @returns what `fn` returns
 */
function exit(fn) {
  log.debug("Entering exit().");
  const out = scope.exit(fn);
  log.debug("Leaving exit().");
  return out;
}

// Hot path: once per store write. No Entering/Leaving pair, which would
// drown the log.
//
// A write with no record steals the key only where a frame is held, so a
// stale request cannot put its value back over this one; with no frame
// there is nothing to undo and nothing is kept (#2483). An owner-0 entry
// per key, freed only by a commit, was what grew for ever in a process
// whose minted rows are never committed. A degraded record is treated the
// same way: it owns nothing.
function wrote(kind, id) {
  const key = kind + '\u0000' + id;
  const rec = writerRec();
  if (rec && rec.ghostOf) {
    unitCounts.lateUndone += 1;
  } else if (rec && rec !== scope.getStore()) {
    unitCounts.lateKept += 1;
  }
  if (!rec) {
    stealOrForget(key);
    return;
  }
  if (independentStores.size && isIndependent(kind, id)) {
    unitCounts.independentWrites += 1;
    stealOrForget(key);
    return;
  }
  if (hasEnded(rec)) {
    writeAfterEnd(rec);
    stealOrForget(key);
    return;
  }
  if (rec.state === 'open') {
    noteDependency(rec, key);
  }
  clock += 1;
  if (!rec.degraded && !owners.has(key) && owners.size >= MAX_OWNERS) {
    degrade(rec, 'owners');
  }
  if (rec.degraded) {
    stealOrForget(key);
  } else {
    setOwner(key, rec.id);
  }
  if (rec.ids.size >= MAX_IDS && !rec.ids.has(key)) {
    rec.overflow = true;
    return;
  }
  rec.ids.set(key, clock);
}

// Hot path, beside wrote(). No Entering/Leaving pair.
//
// A key an open unit owns keeps its frame and is PINNED (#1590 P1): the job
// read the unit's value and cannot be aborted, so the unit's abort leaves
// the job's value and says so (`rollback()`, STS-STORE-0197).
function stealOrForget(key) {
  if (frames.has(key)) {
    setOwner(key, 0);
  } else {
    dropOwner(key);
  }
}

// Hot path: a unit writes a key, and another open unit owns it. No
// Entering/Leaving pair; the rare cycle logs nothing here (the abort does).
//
// The writer DEPENDS on the owner (rcbj's Q3). A savepoint and the unit it
// belongs to are one operation and never depend on each other. A write
// that would close a cycle dooms the operation on it begun last, so the
// graph stays acyclic and no unit ever waits on one waiting on it.
function noteDependency(rec, key) {
  const prev = owners.get(key);
  if (!prev || prev === rec.id) {
    return;
  }
  const other = live.get(prev);
  if (!other || rec.deps.has(prev)) {
    return;
  }
  const mine = topOf(rec);
  if (topOf(other) === mine) {
    return;
  }
  const path = new Set();
  if (reaches(other, mine, path)) {
    // WOUND-WAIT BY AGE: the operation on the cycle begun LAST is rolled
    // back, whichever write closed it, so the one that arrived first is
    // never starved by later ones (two presentations of one authorization
    // code: the first to arrive redeems it). The others on the cycle wrote
    // on top of it or under it and survive: its abort spares them rather
    // than taking them with it, and their frames keep the image from
    // before its write (rcbj's Q3: the read was dirty, and that is
    // accepted).
    path.add(mine.id);
    let youngest = mine.id;
    path.forEach(function (id) {
      if (id > youngest) {
        youngest = id;
      }
    });
    const victim = live.get(youngest) || mine;
    path.delete(victim.id);
    if (!victim.spared) {
      victim.spared = new Set();
    }
    path.forEach(function (id) {
      victim.spared.add(id);
    });
    if (victim === mine) {
      doom(rec, 'cycle', 'it met ' + describe(other, kindOf(key)));
      return;
    }
    doom(victim, 'cycle', 'it was met by ' + describe(mine, kindOf(key)));
    if (topOf(other) === victim) {
      // No edge into the operation rolled back: this write stands on its
      // own, and the abort gives its frame that operation's image.
      return;
    }
  }
  rec.deps.add(prev);
  other.dependants.add(rec.id);
  if (!rec.depKinds) {
    rec.depKinds = new Map();
  }
  rec.depKinds.set(prev, kindOf(key));
}

// Whether `from`, or a unit it depends on, directly or not, belongs to the
// operation `top`. Walks only open units; the graph is as large as the
// writes in flight on one thread that collided, which is a handful. `tops`,
// when given, collects the operations walked.
function reaches(from, top, tops) {
  log.debug("Entering reaches().");
  const seen = new Set();
  const stack = [from];
  while (stack.length) {
    const at = stack.pop();
    if (!at || seen.has(at.id)) {
      continue;
    }
    seen.add(at.id);
    if (tops) {
      tops.add(topOf(at).id);
    }
    if (topOf(at) === top) {
      log.debug("Leaving reaches(). Yes.");
      return true;
    }
    at.deps.forEach(function (id) {
      const next = live.get(id);
      if (next) {
        stack.push(next);
      }
    });
    if (at.parent) {
      stack.push(at.parent);
    }
  }
  log.debug("Leaving reaches(). No.");
  return false;
}

// An open unit for a refusal's log line: what it is and how long it has
// been open, and the KIND of the key it was met over (never the key's id,
// which can be a handle or a token). Not hot: only a refusal asks.
function describe(u, kind) {
  log.debug("Entering describe().");
  if (!u) {
    log.debug("Leaving describe(). None.");
    return 'an operation that has ended';
  }
  let text = u.name + ' (open ' + (Date.now() - u.at) + ' ms';
  const waits = [];
  (u.deps || new Set()).forEach(function (id) {
    const dep = live.get(id);
    if (dep) {
      waits.push(dep.name);
    }
  });
  if (waits.length) {
    text += ', itself waiting on ' + waits.join(', ');
  }
  text += ')';
  if (kind) {
    text += ' over ' + kind;
  }
  log.debug("Leaving describe().");
  return text;
}

// The kind of a key (`kind\u0000id`). A minted row's kind names its store
// as well (`m admin_stats.users`): the store's declared handle, a name in
// the source and never a value, where the realm and the row's own key
// that follow it are left out. "over m" was every refusal of full run
// 48882837985, and said nothing about which store two operations shared.
function kindOf(key) {
  log.debug("Entering kindOf().");
  const parts = String(key).split('\u0000');
  log.debug("Leaving kindOf().");
  return parts[0] === 'm' && parts.length > 1 && parts[1]
    ? 'm ' + parts[1] : parts[0];
}

/**
 * Marks an open unit to be rolled back at its end, and wakes its wait.
 * The first reason given is the one kept.
 * @param u - the unit
 * @param why - a key of DOOMS
 * @param cause - the other operation, for the log; optional
 */
function doom(u, why, cause) {
  log.debug("Entering doom(). " + why);
  if (!u || u.doom || !DOOMS[why]) {
    log.debug("Leaving doom(). Already doomed or not a reason.");
    return;
  }
  u.doom = Object.assign({ reason: why }, DOOMS[why]);
  // WHICH OPERATION, for the refusal's log line (#1590 P1): a 503 that
  // names only its own route cannot be traced to what held it.
  u.doom.cause = cause || '';
  if (why === 'cycle') {
    unitCounts.cycles += 1;
  } else if (why === 'timeout') {
    unitCounts.timedOut += 1;
  }
  wake(u);
  log.debug("Leaving doom().");
}

// Runs the waits parked on a unit: its own `ready()`, and those of the
// units that depend on it. Each re-checks; none yields here.
function wake(u) {
  log.debug("Entering wake().");
  const waiting = u.waiters.splice(0);
  waiting.forEach(function (fn) {
    try {
      fn();
    } catch (e) {
      log.debug("Caught in wake(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving wake(). " + waiting.length);
}

// The frames that are the stores' own rather than the code that wrote.
const STORE_FRAMES = /(write_scope|persistence[/\\]persistence|common[/\\]realms|common[/\\]config|directory_window|node:internal|node_modules)/;

// The first frame of a stack that is not this module's or a store
// facade's, which is the code that made the write. Not hot: it runs once
// per write after an end, and the line once per site.
function callSite() {
  log.debug("Entering callSite().");
  const lines = String(new Error('call site').stack || '').split('\n');
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!STORE_FRAMES.test(line)) {
      log.debug("Leaving callSite().");
      return line.replace(/^at /, '').replace(/:\d+\)?$/, '');
    }
  }
  log.debug("Leaving callSite(). Not found.");
  return 'an unknown site';
}

// ---------------------------------------------------------------------------
// A WRITE MADE AFTER A SAVEPOINT ENDED BELONGS TO THE OPERATION STILL OPEN
// AROUND IT (#2934). A write's consequences run in a promise job after it
// (`common/entry_observer.ts`, `ldap_server.js`'s rule), and that job
// inherits the context it was queued in: the savepoint's. A savepoint ends
// as soon as its function does, so the job ran under an ENDED record and
// was written as no operation's — and outlived the operation's rollback
// (`account_review.activity` filing a person a failed request had made).
// So a late write under an ended savepoint goes to the nearest open unit
// around it:
//
//   * the savepoint COMMITTED (merged into its parent): the write is the
//     parent's, kept or undone with it, as the savepoint's own writes are;
//   * the savepoint (or a savepoint between it and the open unit) was ROLLED
//     BACK: the write is a consequence of something undone, so it goes into
//     a savepoint of the open unit that is doomed from the start (one per
//     rolled-back savepoint while it is open) and ended in the next turn,
//     or when the open unit ends, whichever is first — undone, with no
//     observer told.
//
// A write after a TOP-LEVEL unit ended is writer 0's as before: there is no
// operation left to give it to.
// ---------------------------------------------------------------------------

/**
 * `current()`, and for work running after its savepoint ended, the unit a
 * write of it would go to (`lateHome()`): what `compensate()` registers
 * with and what `insideUnit()` refuses a send inside, so the two agree with
 * the writes about which operation the caller is in (the review of #2937).
 * @returns the open unit, or null
 */
function currentOrLate() {
  log.debug("Entering currentOrLate().");
  const rec = writerRec();
  log.debug("Leaving currentOrLate().");
  return isOpen(rec) ? rec : null;
}

// Hot path: the record a write is made under. No Entering/Leaving pair.
function writerRec() {
  const rec = scope.getStore();
  if (!rec || !rec.parent || !hasEnded(rec)) {
    return rec;
  }
  return lateHome(rec) || rec;
}

/**
 * Where a write made under an ended savepoint goes (above): the open unit
 * around it, or a doomed savepoint of that unit when what it followed was
 * rolled back. Null when no unit around it is open.
 * @param rec - the ended savepoint
 * @returns the unit, or null
 */
function lateHome(rec) {
  log.debug("Entering lateHome(). " + rec.name);
  let u = rec;
  let undone = false;
  for (let hops = 0; u && !isOpen(u) && hops < 64; hops += 1) {
    if (u.state === 'rolledBack') {
      undone = true;
    }
    u = u.parent;
  }
  if (!u || !isOpen(u)) {
    log.debug("Leaving lateHome(). No unit around it is open.");
    return null;
  }
  if (!undone) {
    log.debug("Leaving lateHome(). The open unit around it.");
    return u;
  }
  if (rec.ghost && isOpen(rec.ghost)) {
    log.debug("Leaving lateHome(). Its doomed savepoint, already open.");
    return rec.ghost;
  }
  const ghost = begin('what followed ' + rec.name, u);
  // NOT A SAVEPOINT OF ITS OWN OPERATION'S MAKING (the review of #2937):
  // left out of the unit's children, so `outside()` does not take the
  // operation for one inside a savepoint, and out of the counts of units
  // begun and rolled back, which count operations.
  u.children.delete(ghost.id);
  unitCounts.begun -= 1;
  ghost.ghostOf = rec;
  doom(ghost, 'aborted', 'it followed ' + rec.name +
       ', which was rolled back');
  rec.ghost = ghost;
  u.ghosts = u.ghosts || [];
  u.ghosts.push(ghost);
  // Not a repeating timer: one end, in the next turn, for this savepoint.
  setImmediate(function () {
    end(ghost, 'abort', 'it followed a savepoint that was rolled back');
  });
  log.debug("Leaving lateHome(). A doomed savepoint of the open unit.");
  return ghost;
}

/**
 * A write made under a unit that has already ended: writer 0's, and the
 * site is said once (#1590 P1).
 * @param rec - the ended unit
 */
function writeAfterEnd(rec) {
  log.debug("Entering writeAfterEnd().");
  unitCounts.writesAfterEnd += 1;
  const site = callSite();
  if (!loggedSites.has(site) && loggedSites.size < MAX_SITES) {
    loggedSites.add(site);
    log.warn(errorCodes.tag('STS-STORE-0193') + 'persistence: a write ' +
             'was made after its operation (' + rec.name + ') had ended, ' +
             'at ' + site + '. It is written as no operation\'s, so a ' +
             'later failure cannot put it back; an effect that must ' +
             'follow the operation belongs in writeScope.afterCommit(). ' +
             'Said once per call site.');
  }
  log.debug("Leaving writeAfterEnd().");
}

// Hot path: the first write of a key inside a request. No Entering/Leaving
// pair. A later write of the same key in the same record keeps the first
// image, which is the value the operation replaced. The frame carries the
// clock it was taken at: a save that read the key at or after that clock
// committed this write, and one that read it before did not (#2483).
function remember(kind, id, image) {
  const rec = writerRec();
  if (!rec || rec.degraded || hasEnded(rec)) {
    return;
  }
  if (independentStores.size && isIndependent(kind, id)) {
    return;
  }
  const key = kind + '\u0000' + id;
  if (rec.state === 'open') {
    noteDependency(rec, key);
  }
  let stack = frames.get(key);
  if (!stack) {
    if (frames.size >= MAX_FRAMES) {
      degrade(rec, 'frames');
      return;
    }
    stack = [];
    frames.set(key, stack);
  }
  for (let i = 0; i < stack.length; i += 1) {
    if (stack[i].recId === rec.id) {
      return;
    }
  }
  // Whether the value under this write is still to be stored, asked before
  // the write is noted (`underHeld()`): `true` while it waits for a flush,
  // `'out'` while one is carrying it.
  const ask = owedAsks.get(kind);
  stack.push({ recId: rec.id, image: image, at: clock,
               owed: ask ? ask(id) : false });
  setOwner(key, rec.id);
}

/**
 * Takes a record off the undo path for good, because one of the bounds
 * would otherwise be passed (#2483). Its frames are dropped and the keys it
 * owns are stolen, as a write with no record steals them; a stamp already
 * written under its id reads as no request's (`writerOf()`, `owner()`). It
 * keeps its record of keys, so a value the store drops still refuses it:
 * the #1590 behaviour, which is what every request had before #2454.
 * Never a silent drop of correctness: the line below says it happened.
 * @param rec - the record
 * @param which - the bound that was reached, for the line
 */
function degrade(rec, which) {
  log.debug("Entering degrade(). " + which);
  rec.degraded = true;
  degraded.add(rec.id);
  if (degraded.size > MAX_DEGRADED) {
    const oldest = degraded.values().next().value;
    degraded.delete(oldest);
  }
  frames.forEach(function (stack, key) {
    let keep = 0;
    for (let i = 0; i < stack.length; i += 1) {
      if (stack[i].recId !== rec.id) {
        stack[keep] = stack[i];
        keep += 1;
      }
    }
    stack.length = keep;
    if (!keep) {
      frames.delete(key);
    }
  });
  owners.forEach(function (owner, key) {
    if (owner === rec.id) {
      stealOrForget(key);
    }
  });
  counts.overflows += 1;
  const now = Date.now();
  if (!overflowLoggedAt || now - overflowLoggedAt >= OVERFLOW_LOG_MS) {
    log.error(errorCodes.tag('STS-STORE-0187') + 'persistence: a request ' +
              'reached the write scope\'s bound on ' + which + ' (' +
              frames.size + ' key(s) held with a before-image, ' +
              owners.size + ' owned; at most ' + MAX_FRAMES + ' and ' +
              MAX_OWNERS + '). It was taken off the undo path: its rows ' +
              'are isolated one by one, a value the store drops still ' +
              'refuses it, and nothing it wrote is put back. ' +
              (counts.overflows - overflowLoggedCount) + ' request(s) ' +
              'since the last line, ' + counts.overflows + ' in all. #2483.');
    overflowLoggedAt = now;
    overflowLoggedCount = counts.overflows;
  }
  log.debug("Leaving degrade().");
}

// Hot path: a facade asks before it clones. No Entering/Leaving pair.
function active() {
  const rec = writerRec();
  return !!rec && !hasEnded(rec);
}

// Hot path: stamped onto a journalled row. No Entering/Leaving pair. A
// degraded record stamps 0, which is the bisect's path.
function currentId() {
  const rec = writerRec();
  return rec && rec.id && !rec.degraded && !hasEnded(rec) ? rec.id : 0;
}

// Hot path: the stamp a journalled row of this key carries — 0 for a
// store whose writes survive an abort (#1590 P2), so its rows take the
// row bisect and never refuse the operation. No Entering/Leaving pair.
function writerFor(kind, id) {
  if (independentStores.size && isIndependent(kind, id)) {
    return 0;
  }
  return currentId();
}

// Hot path, from wrote(), remember() and writerFor(). No Entering/Leaving
// pair. A minted key is `handle NUL realm NUL key`, so the handle is what
// comes before the first NUL.
function isIndependent(kind, id) {
  if (kind !== 'm') {
    return false;
  }
  const text = String(id);
  const cut = text.indexOf('\u0000');
  return independentStores.has(cut < 0 ? text : text.slice(0, cut));
}

/**
 * Declares a store, or a directory attribute, whose writes survive the
 * abort of the operation that made them (#1590 P2).
 *
 * `why` is required and is what `independentDeclared()` reports: a store
 * is independent because what it holds was SPENT, and the sentence says
 * what. A declaration without one is refused, so an undo cannot be turned
 * off by analogy.
 * @param kind - 'm' for a minted store's handle, 'd' for an attribute
 * @param name - the handle, or the attribute's name (case is ignored)
 * @param why - the reason, a sentence
 * @returns true when declared
 */
function declareIndependent(kind, name, why) {
  log.debug("Entering declareIndependent(). " + kind + ' ' + name);
  const reason = typeof why === 'string' ? why.trim() : '';
  const named = typeof name === 'string' ? name.trim() : '';
  if ((kind !== 'm' && kind !== 'd') || !named || !reason) {
    log.error(errorCodes.tag('STS-STORE-0198') + 'persistence: "' +
              String(name) + '" (' + String(kind) + ') was declared to ' +
              'survive an aborted operation without a kind, a name and a ' +
              'reason. It is NOT independent: its writes are undone with ' +
              'the operation that made them.');
    log.debug("Leaving declareIndependent(). Refused.");
    return false;
  }
  if (kind === 'm') {
    independentStores.set(named, reason);
  } else {
    independentAttrs.set(named.toLowerCase(), reason);
  }
  log.debug("Leaving declareIndependent().");
  return true;
}

/**
 * The directory attributes a unit's rollback leaves as they are now.
 * @returns a set of lower-cased attribute names
 */
function independentAttributes() {
  log.debug("Entering independentAttributes().");
  const out = new Set(independentAttrs.keys());
  log.debug("Leaving independentAttributes().");
  return out;
}

/**
 * Every declaration, for a test and the persistence status.
 * @returns `{ stores: {handle: why}, attributes: {name: why} }`
 */
function independentDeclared() {
  log.debug("Entering independentDeclared().");
  const out = { stores: {}, attributes: {} };
  independentStores.forEach(function (why, handle) {
    out.stores[handle] = why;
  });
  independentAttrs.forEach(function (why, name) {
    out.attributes[name] = why;
  });
  log.debug("Leaving independentDeclared().");
  return out;
}

// Hot path: a stamp read back at a take. No Entering/Leaving pair. A stamp
// written before its record was degraded is no request's (#2483).
function writerOf(id) {
  const n = typeof id === 'number' ? id : 0;
  return n && !degraded.has(n) ? n : 0;
}

// Hot path: which request last wrote this key. No Entering/Leaving pair.
// 0 when the key has no owner, which is the bisect's path.
function owner(kind, id) {
  const value = owners.get(kind + '\u0000' + id);
  return writerOf(value);
}

// Hot path: a save has settled a key. No Entering/Leaving pair.
//
// With `takenAt`, the save read the key at that position and committed what
// it read: every frame taken before it is obsolete, and a frame taken after
// it belongs to a write the save did not carry, which a later failure of
// that write must still be able to undo (#2483 — the whole stack used to go,
// and a request that wrote the key after the take was then put back
// everywhere but here). Without it the owner is discarding the key
// unwritten, and every frame goes.
//
// A frame of an OPEN UNIT is not freed (#1590 P1): the save committed it,
// and the unit can still abort, which must put the key back. It is marked
// `saved`, and freed when the unit commits. The same for a key the owner
// discards unwritten (no position): the unit's abort still needs it.
function releaseKey(kind, id, takenAt) {
  const key = kind + '\u0000' + id;
  const stack = frames.get(key);
  const positioned = typeof takenAt === 'number';
  const latest = ownedAt.get(key) || 0;
  const carried = !positioned || latest <= takenAt;
  if (stack) {
    let keep = 0;
    for (let i = 0; i < stack.length; i += 1) {
      const frame = stack[i];
      const covered = !positioned || frame.at < takenAt;
      if (frame.owed === 'out') {
        // The save that was carrying the value under it has committed.
        frame.owed = false;
      }
      if (covered && live.has(frame.recId)) {
        if (carried) {
          frame.saved = true;
        }
        stack[keep] = frame;
        keep += 1;
      } else if (!covered) {
        stack[keep] = frame;
        keep += 1;
      }
    }
    stack.length = keep;
    if (keep) {
      // A later write, or an open unit, holds the key; its owner is that
      // write's or later.
      return;
    }
  }
  frames.delete(key);
  if (positioned && latest > takenAt) {
    // A write the save did not read, with no image (a ring, a realm as a
    // whole). Its owner stays for its own save.
    return;
  }
  const holder = live.get(owners.get(key));
  if (holder) {
    // An open unit's key with no image (a ring): it keeps the owner, so a
    // write on top of it still depends on the unit, until the unit ends.
    holder.saved.add(key);
    return;
  }
  dropOwner(key);
}

/**
 * Every key of one kind a whole save committed (#2483): the realm registry
 * and the settings are saved as one delta of everything written before the
 * take, so a save that succeeded whole carried every key of its kind with a
 * frame or an owner older than `takenAt`. Not hot: one walk per realm or
 * settings save, which a person makes.
 * @param kind - `r` or `s`
 * @param takenAt - the save's take position
 */
function releaseKind(kind, takenAt) {
  log.debug("Entering releaseKind(). " + kind);
  const prefix = kind + '\u0000';
  const keys = [];
  frames.forEach(function (stack, key) {
    if (key.startsWith(prefix)) {
      keys.push(key);
    }
  });
  owners.forEach(function (owner, key) {
    if (key.startsWith(prefix) && !frames.has(key)) {
      keys.push(key);
    }
  });
  keys.forEach(function (key) {
    releaseKey(kind, key.slice(prefix.length), takenAt);
  });
  log.debug("Leaving releaseKind(). " + keys.length);
}

/**
 * The function that puts one kind of key back. `fn(id, image, nextOwner,
 * journal)`: `journal` is true when a unit's abort puts the key back, and
 * the restored value is then owed to the store again (#1590 P1).
 * @param kind - `m` minted, `d` directory, `r` realm, `s` settings
 * @param fn - the applier
 */
function setApplier(kind, fn) {
  log.debug("Entering setApplier(). " + kind);
  if (typeof fn === 'function') {
    appliers.set(kind, fn);
  } else {
    appliers.delete(kind);
  }
  log.debug("Leaving setApplier().");
}

/**
 * The question whether a key of one kind is in a save already SENT
 * (#2483). `begin(failingKind)` is called at most once per rollback that
 * needs it, and answers `(id, image) => boolean`, so the owner can build
 * what it asks once. A key in the failing save itself is never asked: the
 * caller names those (`rollback()`'s `own`).
 * @param kind - `m`, `d`, `r` or `s`
 * @param begin - the factory, or anything else to clear it
 */
function setBusy(kind, begin) {
  log.debug("Entering setBusy(). " + kind);
  if (typeof begin === 'function') {
    busies.set(kind, begin);
  } else {
    busies.delete(kind);
  }
  log.debug("Leaving setBusy().");
}

/**
 * Puts back every key `id` wrote, or splices its frame out when a later
 * write owns the key. The applier runs after the frame is gone, so it
 * reads the owner underneath.
 *
 * A key another save has already SENT is not put back (#2483): that save
 * will commit the value memory holds, and the shadow will advance to it.
 * Putting memory back would leave memory, shadow and store disagreeing,
 * with nothing to bring them together. The key stays as it will be
 * stored, its frame stays for that save to release (or for its own failure
 * to restore), and the request is still refused: this is the part of an
 * operation that cannot be undone, and the line says how much.
 *
 * Synchronous on purpose. The copies were already taken on the write.
 * Yielding here lets the next turn of this event loop write the same key
 * before the old value is back, and a directory or minted note runs only
 * after the mutation, so the key cannot be locked in time (#2454).
 *
 * A UNIT'S ABORT (#1590 P1) passes `journal`: every frame of the unit is
 * put back, saved or not, and the applier is told the restored value is
 * owed to the store again, because an earlier save of the unit may already
 * have committed what is being undone. A key writer 0 wrote on top of the
 * unit keeps the job's value: it is PINNED, counted, and said once per
 * abort (STS-STORE-0197). A savepoint merged into its parent leaves two
 * frames of one id in a stack; they are undone from the top down, so the
 * key ends at the older image.
 * @param id - the record's id
 * @param options - `{ kind, own, journal }`: the kind of the save that
 *   failed, the keys (`kind + NUL + id`) that save holds, which are always
 *   put back, and whether the restore is owed to the store
 * @returns how many keys were left as they are: `{ skipped, pinned }`
 */
function rollback(id, options) {
  log.debug("Entering rollback(). " + id);
  const opts = options || {};
  const own = opts.own instanceof Set ? opts.own : null;
  const failingKind = typeof opts.kind === 'string' ? opts.kind : '';
  const journal = opts.journal === true;
  const asked = new Map();
  let skipped = 0;
  let pinned = 0;
  const sentElsewhere = function (kind, keyId, image) {
    if (!asked.has(kind)) {
      const begin = busies.get(kind);
      let test = null;
      if (begin) {
        try {
          test = begin(failingKind);
        } catch (e) {
          log.debug("Caught in rollback(): " + ((e && e.message) || e));
        }
      }
      asked.set(kind, typeof test === 'function' ? test : null);
    }
    const test = asked.get(kind);
    if (!test) {
      return false;
    }
    try {
      return !!test(keyId, image);
    } catch (e) {
      log.debug("Caught in rollback(): " + ((e && e.message) || e));
      return false;
    }
  };
  // The topmost frame of `id` in a stack, or -1. Anonymous on purpose: a
  // named function would need an Entering/Leaving pair per key.
  const topmost = function (stack) {
    for (let i = stack.length - 1; i >= 0; i -= 1) {
      if (stack[i].recId === id) {
        return i;
      }
    }
    return -1;
  };
  const keys = Array.from(frames.keys());
  keys.forEach(function (key) {
    let stack = frames.get(key);
    let idx = stack ? topmost(stack) : -1;
    while (stack && idx >= 0) {
      const frame = stack[idx];
      const owns = owners.get(key) === id && idx === stack.length - 1;
      if (!owns) {
        if (idx === stack.length - 1 && owners.get(key) === 0) {
          // Writer 0 wrote on top of this frame: the job's value stays.
          pinned += 1;
        }
        // A later write owns the live value. Skipping this frame means that
        // later undo restores what was here BEFORE this write, not what this
        // write left.
        if (stack[idx + 1]) {
          stack[idx + 1].image = frame.image;
        }
        stack.splice(idx, 1);
        if (!stack.length) {
          frames.delete(key);
          // A write no request owns stole the key. With no frame left there
          // is nothing for it to protect (#2483).
          if (owners.get(key) === 0) {
            dropOwner(key);
          }
          return;
        }
        idx = topmost(stack);
        continue;
      }
      const cut = key.indexOf('\u0000');
      const kind = cut < 0 ? key : key.slice(0, cut);
      const keyId = cut < 0 ? '' : key.slice(cut + 1);
      // A unit's abort (`journal`) restores a key a save in flight holds as
      // well, and re-journals it: that save stores the unit's value, and the
      // next one the restored value (#1590 P1). The #2454 drop leaves it.
      if (!journal && !(own && own.has(key)) &&
          sentElsewhere(kind, keyId, frame.image)) {
        skipped += 1;
        return;
      }
      stack.pop();
      if (stack.length) {
        setOwner(key, stack[stack.length - 1].recId);
      } else {
        frames.delete(key);
        dropOwner(key);
      }
      const nextOwner = owners.has(key) ? owners.get(key) : 0;
      const apply = appliers.get(kind);
      if (apply) {
        try {
          apply(keyId, frame.image, nextOwner, journal,
                opts.handedOver === true);
        } catch (e) {
          log.debug("Caught in rollback(): " + ((e && e.message) || e));
        }
      }
      stack = frames.get(key);
      idx = stack ? topmost(stack) : -1;
    }
  });
  if (skipped) {
    counts.skipped += skipped;
    log.warn(errorCodes.tag('STS-STORE-0188') + 'persistence: a refused ' +
             'request had ' + skipped + ' key(s) in a save already sent ' +
             'by another flush; they were left as that save will store ' +
             'them rather than put back, so memory, the shadow and the ' +
             'store agree. The request is still refused. #2483.');
  }
  if (pinned && journal) {
    unitCounts.pinned += pinned;
    log.warn(errorCodes.tag('STS-STORE-0197') + 'persistence: an ' +
             'operation that was rolled back had ' + pinned + ' key(s) a ' +
             'job or a sweep had written since; they keep that write, ' +
             'which read the operation\'s value, and the operation\'s ' +
             'other keys were put back. #1590.');
  }
  log.debug("Leaving rollback(). " + skipped + " left to a save in flight, " +
            pinned + " pinned.");
  return { skipped: skipped, pinned: pinned };
}

// ---------------------------------------------------------------------------
// THE UNIT'S LIFE (#1590 P1).
// ---------------------------------------------------------------------------

/**
 * Whether operations are units (`persistence.atomicUnits`, rcbj's Q9). Read
 * lazily: `config.js` requires this module, so a require at load would be a
 * cycle, and by the time anything asks, both are loaded. True when the
 * setting cannot be read, which is its default.
 * @returns true when units are on
 */
function atomicUnits() {
  log.debug("Entering atomicUnits().");
  let on = true;
  try {
    on = require('../common/config').value('persistence.atomicUnits') !==
      false;
  } catch (e) {
    log.debug("Caught in atomicUnits(): " + ((e && e.message) || e));
    on = true;
  }
  log.debug("Leaving atomicUnits(). " + on);
  return on;
}

/**
 * How long a unit waits for the units it wrote on top of
 * (`persistence.unitDependencyWaitMs`). 0 is legal: it waits for nothing,
 * and a unit with an open dependency is refused at once.
 * @returns milliseconds
 */
function dependencyWaitMs() {
  log.debug("Entering dependencyWaitMs().");
  let ms = 5000;
  try {
    const value = Number(require('../common/config')
      .value('persistence.unitDependencyWaitMs'));
    ms = Number.isFinite(value) && value >= 0 ? value : 5000;
  } catch (e) {
    log.debug("Caught in dependencyWaitMs(): " + ((e && e.message) || e));
  }
  log.debug("Leaving dependencyWaitMs(). " + ms);
  return ms;
}

/**
 * The unit the caller runs in, if it is open; null otherwise.
 * @returns the unit, or null
 */
function current() {
  log.debug("Entering current().");
  const rec = scope.getStore();
  log.debug("Leaving current().");
  return isOpen(rec) ? rec : null;
}

/**
 * Whether a unit still waits on an open unit it wrote on top of.
 * @param u - the unit
 * @returns true while one of its dependencies is open
 */
function waiting(u) {
  log.debug("Entering waiting().");
  let out = false;
  if (u && u.deps) {
    u.deps.forEach(function (id) {
      if (live.has(id)) {
        out = true;
      }
    });
  }
  log.debug("Leaving waiting(). " + out);
  return out;
}

/**
 * What a unit's end will be refused with, if it is doomed: `{ reason,
 * code, refuse, why }`, or null.
 * @param u - the unit
 * @returns the doom, or null
 */
function refusal(u) {
  log.debug("Entering refusal().");
  log.debug("Leaving refusal().");
  return u && u.doom ? u.doom : null;
}

/**
 * Waits until no open unit `u` wrote on top of is still open, for at most
 * `waitMs` (`dependencyWaitMs()` when omitted). Resolves with `refusal(u)`:
 * null when it may commit, the doom when it may not — a dependency rolled
 * back (cascade), a cycle, or the wait ran out (timeout, which dooms it).
 * Never rejects. The timer is this wait's own, not a periodic one.
 * @param u - the unit
 * @param waitMs - the bound, optional
 * @returns a promise of the doom or null
 */
function ready(u, waitMs) {
  log.debug("Entering ready().");
  if (!isOpen(u)) {
    log.debug("Leaving ready(). Not open.");
    return Promise.resolve(refusal(u));
  }
  const bound = typeof waitMs === 'number' && waitMs >= 0 ? waitMs
    : dependencyWaitMs();
  log.debug("Leaving ready(). Waiting at most " + bound + " ms.");
  return new Promise(function (resolve) {
    let done = false;
    let timer = null;
    const finish = function () {
      if (done) {
        return;
      }
      done = true;
      if (timer) {
        clearTimeout(timer);
      }
      resolve(refusal(u));
    };
    const check = function () {
      if (done) {
        return;
      }
      if (u.doom || !waiting(u)) {
        finish();
        return;
      }
      // Parked on every open dependency and on the unit itself (a doom
      // wakes it); the first to end re-checks.
      u.waiters.push(check);
      u.deps.forEach(function (id) {
        const dep = live.get(id);
        if (dep) {
          dep.waiters.push(check);
        }
      });
    };
    check();
    if (!done) {
      timer = setTimeout(function () {
        const open = [];
        u.deps.forEach(function (id) {
          const dep = live.get(id);
          if (dep) {
            open.push(describe(dep, u.depKinds && u.depKinds.get(id)));
          }
        });
        doom(u, 'timeout', 'it waited ' + bound + ' ms on ' +
             (open.length ? open.join('; ') : 'nothing still open'));
        finish();
      }, bound);
      if (timer && typeof timer.unref === 'function') {
        timer.unref();
      }
    }
  });
}

// How many times an abort undoes a unit whose restore wrote again.
const MAX_UNDO_PASSES = 4;

// Whether any key still has a frame of `id`.
function holdsFrames(id) {
  log.debug("Entering holdsFrames().");
  let found = false;
  frames.forEach(function (stack) {
    if (!found && stack.some(function (frame) {
      return frame.recId === id;
    })) {
      found = true;
    }
  });
  log.debug("Leaving holdsFrames(). " + found);
  return found;
}

// Every open unit that depends on `u`, or on one of its savepoints,
// directly or not, latest first: the order their frames are undone in.
// The operations `u`'s cycle spared are not, and nor is anything that
// depends on `u` only through them.
function dependantsOf(u) {
  log.debug("Entering dependantsOf().");
  const order = [];
  const spared = topOf(u).spared;
  const seen = new Set([u.id]);
  const visit = function (at) {
    const next = [];
    at.dependants.forEach(function (id) {
      next.push(id);
    });
    at.children.forEach(function (id) {
      next.push(id);
    });
    next.forEach(function (id) {
      const one = live.get(id);
      if (one && spared && spared.has(topOf(one).id)) {
        one.deps.delete(at.id);
        return;
      }
      if (one && !seen.has(id)) {
        seen.add(id);
        visit(one);
        order.push(one);
      }
    });
  };
  visit(u);
  log.debug("Leaving dependantsOf(). " + order.length);
  return order;
}

// After a unit's frames are put back: a key it owns with no image (a ring)
// has nothing to restore and keeps no owner. Walks the keys it wrote, or
// every owner when it overflowed its record.
function forgetOwned(u) {
  log.debug("Entering forgetOwned().");
  const drop = function (writeAt, key) {
    if (owners.get(key) === u.id && !frames.has(key)) {
      dropOwner(key);
    }
  };
  if (u.overflow) {
    Array.from(owners.keys()).forEach(function (key) {
      drop(0, key);
    });
  } else {
    u.ids.forEach(drop);
  }
  log.debug("Leaving forgetOwned().");
}

// Ends a unit's life: out of `live`, out of its parent, and its waiters
// told. Not exported: `end()` is the door.
function close(u, state) {
  log.debug("Entering close(). " + state);
  // A TOP-LEVEL UNIT THAT COMMITS WITHOUT HANDING ITS ANSWER OVER (#1590
  // P4a) — a door with no store wait — has its held rows noted again, so
  // the next flush writes them. A rolled-back unit's keys were put back
  // by its appliers, which noted them as no unit's write.
  const release = !u.parent && state === 'committed' && !u.handedOver;
  const ids = release ? heldIdsOf(u) : null;
  u.state = state;
  u.endedAt = Date.now();
  live.delete(u.id);
  if (!u.parent) {
    (u.merged || []).forEach(function (id) {
      mergedInto.delete(id);
    });
  }
  if (u.parent) {
    u.parent.children.delete(u.id);
  }
  u.deps.forEach(function (id) {
    const dep = live.get(id);
    if (dep) {
      dep.dependants.delete(u.id);
    }
  });
  wake(u);
  if (ids) {
    renote(ids);
  }
  if (!u.parent) {
    runReleased(u);
  }
  log.debug("Leaving close().");
}

// The abort of one unit and of everything that wrote on top of it, in one
// pass that does not yield: the dependants and savepoints first, latest
// first, then the unit, so each key ends at the value before all of them.
// A dependant that is still running is doomed and stays open: its own end
// rolls back what it writes after this and answers 503.
function abortUnit(u, why) {
  log.debug("Entering abortUnit(). " + why);
  const others = dependantsOf(u);
  others.forEach(function (one) {
    doom(one, topOf(one) === topOf(u) ? 'parent' : 'cascade',
         'it wrote on top of ' + describe(u, one.depKinds &&
                                          one.depKinds.get(u.id)));
    if (topOf(one) !== topOf(u)) {
      unitCounts.cascaded += 1;
    }
    rollback(one.id, { journal: true, handedOver: topOf(one).handedOver });
    forgetOwned(one);
  });
  if (u.degraded) {
    // Off the undo path since a bound was reached (#2483): nothing it
    // wrote can be put back, and STS-STORE-0187 already said so.
    log.debug("abortUnit(): the unit was degraded; nothing to restore.");
  } else {
    // A RESTORE CAN WRITE (#1590 P1): putting an entry back tells the
    // directory's observers, and one of them queued a notice in the unit
    // while its frames were being undone — a frame the pass had already
    // gone past. The unit is undone again until it holds no frame, at most
    // a few times: a restore that keeps writing is a defect, and what it
    // wrote last stands.
    for (let pass = 0; pass < MAX_UNDO_PASSES; pass += 1) {
      const left = rollback(u.id, { journal: true,
                                    handedOver: topOf(u).handedOver });
      u.pinned += left.pinned;
      if (!holdsFrames(u.id)) {
        break;
      }
    }
  }
  forgetOwned(u);
  u.after.length = 0;
  others.forEach(function (one) {
    one.after.length = 0;
  });
  // WHAT NO IMAGE CAN PUT BACK (#1590 P3): the compensations the unit and
  // every dependant registered, newest first, once their frames are undone.
  // Whether each top-level one had written anything, read before close.
  const told = others.concat([u]).filter(function (one) {
    // ONCE AN OPERATION (the #2767 review): a dependant still running is
    // rolled back here and again at its own end.
    // A SAVEPOINT IS TOLD OF TOO WHEN IT WAS AN OPERATION OF ITS OWN (the
    // review of #2937): one `undoOperation()` doomed, and each operation of
    // a unit that carries several (a SCIM Bulk). Before #2937 a refused
    // single SCIM create was its request's unit and was told of; as a
    // savepoint it was not, and an operator could no longer find it.
    const own = !one.parent ||
      (!one.ghostOf && (one.toldRolledBack || !!one.parent.several));
    return own && !one.told && (one.ids.size > 0 || one.overflow);
  }).map(function (one) {
    one.told = true;
    return { name: one.parent ? topOf(one).name + ' (' + one.name + ')'
      : one.name, why: one === u ? why
      : 'it wrote on top of ' + u.name + ', which was rolled back',
             writes: one.overflow ? -1 : one.ids.size,
             code: (one.doom && one.doom.code) || '' };
  });
  const owed = [];
  others.concat([u]).forEach(function (one) {
    Array.prototype.push.apply(owed, (one.compensations || []).splice(0));
  });
  close(u, 'rolledBack');
  if (!u.ghostOf) {
    unitCounts.rolledBack += 1;
  }
  runCompensations(owed.reverse(), u.name);
  tellRolledBack(told);
  log.debug("Leaving abortUnit(). " + others.length + " dependant(s).");
}

// The rollback listeners, outside every unit, each failure its own.
function tellRolledBack(told) {
  log.debug("Entering tellRolledBack(). " + told.length);
  told.forEach(function (one) {
    rollbackListeners.forEach(function (fn) {
      try {
        scope.exit(function () {
          return fn(one);
        });
      } catch (e) {
        log.debug("Caught in tellRolledBack(): " + ((e && e.message) || e));
        // The row of a rollback is a record, not the rollback: what was
        // undone stays undone, and the log line above says so.
      }
    });
  });
  log.debug("Leaving tellRolledBack().");
}

/**
 * Registers who is told, outside every unit, that a top-level unit which
 * had written was rolled back (#1590 P6): `{ name, why, writes, code }`.
 * @param fn - the listener
 */
function onRolledBack(fn) {
  log.debug("Entering onRolledBack().");
  if (typeof fn === 'function') {
    rollbackListeners.push(fn);
  }
  log.debug("Leaving onRolledBack().");
}

// Each compensation outside every unit, each failure its own and said: a
// compensation that fails leaves the operation half applied, which is the
// one outcome a unit exists to prevent, so it is an error with a code
// (STS-STORE-0199), never a debug line. One that answers a promise is
// awaited by nobody: the abort does not yield.
function runCompensations(fns, name) {
  log.debug("Entering runCompensations(). " + fns.length);
  const failed = function (e) {
    unitCounts.compensationsFailed += 1;
    log.error(errorCodes.tag('STS-STORE-0199') + 'persistence: "' +
              String(name || 'an operation') + '" was rolled back and a ' +
              'compensation for what it did failed: ' +
              ((e && e.message) || e) + '. What that compensation was to ' +
              'undo still stands.');
  };
  fns.forEach(function (fn) {
    try {
      const out = scope.exit(fn);
      unitCounts.compensated += 1;
      if (out && typeof out.then === 'function') {
        out.then(null, failed);
      }
    } catch (e) {
      failed(e);
    }
  });
  log.debug("Leaving runCompensations().");
}

// A savepoint's commit: its frames, owners, keys, dependencies and queue
// become its parent's. The parent keeps the older image of a key both
// wrote, which is the frame directly below when nothing came between.
function mergeIntoParent(u) {
  log.debug("Entering mergeIntoParent().");
  const parent = u.parent;
  frames.forEach(function (stack) {
    for (let i = stack.length - 1; i >= 0; i -= 1) {
      if (stack[i].recId !== u.id) {
        continue;
      }
      if (i > 0 && stack[i - 1].recId === parent.id) {
        stack.splice(i, 1);
      } else {
        stack[i].recId = parent.id;
      }
    }
  });
  const relabel = function (writeAt, key) {
    if (owners.get(key) === u.id) {
      owners.set(key, parent.id);
    }
    const had = parent.ids.get(key) || 0;
    if (!parent.overflow && parent.ids.size >= MAX_IDS && !had) {
      parent.overflow = true;
    } else if (!parent.overflow || had) {
      parent.ids.set(key, Math.max(had, writeAt || 0));
    }
  };
  if (u.overflow) {
    parent.overflow = true;
    owners.forEach(function (owner, key) {
      if (owner === u.id) {
        owners.set(key, parent.id);
      }
    });
  }
  u.ids.forEach(relabel);
  u.saved.forEach(function (key) {
    parent.saved.add(key);
  });
  const mine = topOf(parent);
  u.deps.forEach(function (id) {
    const dep = live.get(id);
    if (dep && topOf(dep) !== mine) {
      parent.deps.add(id);
      dep.dependants.delete(u.id);
      dep.dependants.add(parent.id);
    }
  });
  u.dependants.forEach(function (id) {
    const one = live.get(id);
    if (one) {
      one.deps.delete(u.id);
      one.deps.add(parent.id);
      parent.dependants.add(id);
    }
  });
  u.dependants.clear();
  u.deps.clear();
  Array.prototype.push.apply(parent.after, u.after.splice(0));
  Array.prototype.push.apply(parent.compensations,
                             u.compensations.splice(0));
  // Its rows are held for the parent now (#1590 P4a).
  mergedInto.set(u.id, parent.id);
  parent.merged.push(u.id);
  Array.prototype.push.apply(parent.merged, u.merged.splice(0));
  if (u.degraded && !parent.degraded) {
    degrade(parent, 'a savepoint');
  }
  log.debug("Leaving mergeIntoParent().");
}

// A top-level unit's commit: the frames a save has already committed are
// freed, and their owners with them. A frame no save has committed yet
// stays for that save to release (`releaseKey()`), which now frees it,
// since the unit is no longer open; so does the owner, which still names
// the unit for the flush that groups its rows.
function settleCommitted(u) {
  log.debug("Entering settleCommitted().");
  const settle = function (writeAt, key) {
    const stack = frames.get(key);
    let freed = false;
    if (stack) {
      let keep = 0;
      for (let i = 0; i < stack.length; i += 1) {
        if (stack[i].recId === u.id && stack[i].saved) {
          freed = true;
        } else {
          stack[keep] = stack[i];
          keep += 1;
        }
      }
      stack.length = keep;
      if (!keep) {
        frames.delete(key);
      }
    }
    if (owners.get(key) === u.id && !frames.has(key) &&
        (freed || u.saved.has(key))) {
      dropOwner(key);
    }
  };
  if (u.overflow) {
    Array.from(frames.keys()).forEach(function (key) {
      settle(0, key);
    });
    u.saved.forEach(function (key) {
      settle(0, key);
    });
  } else {
    u.ids.forEach(settle);
  }
  log.debug("Leaving settleCommitted().");
}

// The after-commit queue, each outside every unit, each failure its own.
function runAfterCommit(fns) {
  log.debug("Entering runAfterCommit(). " + fns.length);
  fns.forEach(function (fn) {
    try {
      const out = scope.exit(fn);
      if (out && typeof out.then === 'function') {
        out.then(null, function (e) {
          unitCounts.afterCommitFailed += 1;
          log.debug("Caught in runAfterCommit(): " +
                    ((e && e.message) || e));
        });
      }
    } catch (e) {
      unitCounts.afterCommitFailed += 1;
      log.debug("Caught in runAfterCommit(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving runAfterCommit().");
}

/**
 * Decides a unit (#1590 P1): `commit` keeps what it wrote and runs its
 * after-commit queue (a savepoint's goes to its parent); `abort` puts back
 * every key it wrote, and every key of every unit that wrote on top of it.
 * A doomed unit asked to commit is aborted. Synchronous and never yields.
 * Ending a unit that has already ended changes nothing.
 * @param u - the unit
 * @param outcome - `commit` or `abort`
 * @param why - for the log: what failed
 * @returns `{ state, doom }`: `committed` or `rolledBack`, and the doom
 *   that turned a commit into an abort, or null
 */
function end(u, outcome, why) {
  log.debug("Entering end(). " + outcome);
  if (!u || !u.deps) {
    log.debug("Leaving end(). Not a unit.");
    return { state: 'record', doom: null };
  }
  if (!isOpen(u)) {
    log.debug("Leaving end(). Already " + u.state + ".");
    return { state: u.state, doom: u.doom };
  }
  // What followed a rolled-back savepoint is undone before the unit it was
  // given to is decided (#2934, `lateHome()`).
  (u.ghosts || []).splice(0).forEach(function (ghost) {
    end(ghost, 'abort', 'it followed a savepoint that was rolled back');
  });
  const doomed = u.doom;
  if (outcome !== 'commit' || doomed) {
    const reason = doomed ? doomed.why : String(why || 'it failed');
    log.debug("end(): " + u.name + " is rolled back: " + reason + ".");
    abortUnit(u, reason);
    log.debug("Leaving end(). Rolled back.");
    return { state: 'rolledBack', doom: doomed || null };
  }
  if (u.parent) {
    mergeIntoParent(u);
    close(u, 'committed');
    log.debug("Leaving end(). Merged into its parent.");
    return { state: 'committed', doom: null };
  }
  settleCommitted(u);
  const queued = u.after.splice(0);
  u.compensations.length = 0;
  close(u, 'committed');
  unitCounts.committed += 1;
  runAfterCommit(queued);
  log.debug("Leaving end(). Committed.");
  return { state: 'committed', doom: null };
}

/**
 * Runs `fn` as one unit of work: committed when it returns or resolves,
 * rolled back when it throws or rejects (#1590 P1). Inside a unit it is a
 * SAVEPOINT: its abort undoes only its own writes, and it answers as `fn`
 * does, synchronously for a synchronous `fn`. At top level it answers a
 * promise, because its commit may wait for a unit it wrote on top of; a
 * doomed commit rejects with an error carrying `code`, `status` 503 and
 * `retryAfter`. With `persistence.atomicUnits` off it runs `fn` in the
 * record it is called in, as #2454 did.
 * @param name - what the unit is, for the log
 * @param fn - the work
 * @returns what `fn` returns, or a promise of it
 */
function unit(name, fn) {
  log.debug("Entering unit(). " + name);
  if (!atomicUnits()) {
    log.debug("Leaving unit(). Units are off.");
    return fn();
  }
  const outer = scope.getStore();
  const u = begin(name, isOpen(outer) ? outer : null);
  const nested = !!u.parent;
  const failed = function (e) {
    end(u, 'abort', (e && e.message) || String(e));
  };
  const refusedBy = function (doomed) {
    const err = new Error(u.name + ' was rolled back: ' + doomed.why + '.');
    Object.assign(err, { code: doomed.code,
                         status: HttpStatus.SERVICE_UNAVAILABLE,
                         retryAfter: 5, unitRefused: true });
    return err;
  };
  const finish = function (value) {
    if (nested) {
      // A SAVEPOINT THE STORE ROLLED BACK FAILS (#2737). A cycle its write
      // closed, or a unit it wrote on top of rolled back, dooms the
      // savepoint and not its operation (`noteDependency()`,
      // `abortUnit()`'s dependants): answered as success here, its writes
      // were undone and the operation around it committed the rest — the
      // partial commit #1590 exists to prevent. It throws as the top level
      // refuses, so the operation fails unless it chose to handle it. A
      // savepoint that aborted itself (`abort()`) is the operation's
      // choice and still answers.
      const ended = end(u, 'commit');
      if (ended.state === 'rolledBack' && ended.doom && ended.doom.refuse) {
        throw refusedBy(ended.doom);
      }
      return value;
    }
    return ready(u).then(function (doomed) {
      const ended = end(u, 'commit');
      if (doomed && doomed.refuse) {
        throw refusedBy(doomed);
      }
      log.debug("unit(): " + u.name + " ended " + ended.state + ".");
      return value;
    });
  };
  let out;
  try {
    out = scope.run(u, fn);
  } catch (e) {
    log.debug("Caught in unit(): " + ((e && e.message) || e));
    failed(e);
    log.debug("Leaving unit(). Threw.");
    throw e;
  }
  if (out && typeof out.then === 'function') {
    log.debug("Leaving unit(). Asynchronous.");
    return out.then(finish, function (e) {
      log.debug("Caught in unit(): " + ((e && e.message) || e));
      failed(e);
      throw e;
    });
  }
  log.debug("Leaving unit().");
  return finish(out);
}

/**
 * Runs one item of a multi-step job as a unit of its own (#1590 P7, rcbj's
 * Q6): a rotation, a renewal. A job stays writer 0, so one item's failure
 * is only that item's, and what the item had written before it failed is
 * undone with it: when `fn` throws, and when it answers `{ ok: false }`,
 * the register's way of saying it was refused. A commit the store refuses
 * (a unit this one wrote on top of rolled back) answers `{ ok: false }`
 * with the refusal's code, never a rejection: the job goes on to its next
 * item. With `persistence.atomicUnits` off it runs `fn` as before.
 * @param name - what the item is, for the log
 * @param fn - the item's work, synchronous or not
 * @returns a promise of what `fn` answers
 */
function item(name, fn) {
  log.debug("Entering item(). " + name);
  if (!atomicUnits()) {
    log.debug("Leaving item(). Units are off.");
    return Promise.resolve().then(fn);
  }
  const done = Promise.resolve(unit(name, async function () {
    const result = await fn();
    if (result && result.ok === false) {
      abort(name + ' was refused');
    }
    return result;
  }));
  log.debug("Leaving item().");
  return done.catch(function (e) {
    log.debug("Caught in item(): " + ((e && e.message) || e));
    if (!(e && e.unitRefused)) {
      throw e;
    }
    // Rolled back by the store, not by the item: its refusal, as a result.
    return { ok: false, code: e.code, errors: [String(e.message)] };
  });
}

/**
 * Marks the unit the caller runs in to be rolled back at its end: an
 * operation that decided to undo what it wrote, and answers as it chose.
 * @param reason - for the log
 * @returns true when there was an open unit to abort
 */
function abort(reason) {
  log.debug("Entering abort(). " + reason);
  const u = current();
  if (!u) {
    log.debug("Leaving abort(). No open unit.");
    return false;
  }
  doom(u, 'aborted');
  log.debug("Leaving abort().");
  return true;
}

// The unit that decides the caller's operation: the open one it runs in;
// for a savepoint that has ended, what the unit it merged into came to;
// null for no unit.
//
// A CONTINUATION THAT OUTLIVES ITS OPERATION BY LONG IS NOT IT. The scope
// is inherited by everything a request starts, so a connection or a timer
// first opened inside a request that was later rolled back would carry that
// unit for the life of the process. Past MAX_HOLD_MS an ended unit is
// nobody's.
function operation() {
  log.debug("Entering operation().");
  let u = scope.getStore();
  while (u && u.deps && u.state === 'committed' && u.parent) {
    u = u.parent;
  }
  const out = u && u.deps && (isOpen(u) ||
    Date.now() - (u.endedAt || 0) <= MAX_HOLD_MS) ? u : null;
  log.debug("Leaving operation(). " + (out ? out.state : 'None.'));
  return out;
}

/**
 * Whether the operation the caller belongs to has been rolled back: asked
 * by work that goes on after its operation answered (a signature, a timer)
 * before it does something that cannot be taken back.
 * @returns true when it has
 */
function rolledBack() {
  log.debug("Entering rolledBack().");
  const u = operation();
  log.debug("Leaving rolledBack().");
  return !!u && u.state === 'rolledBack';
}

/**
 * Runs `fn` once the unit the caller runs in has committed, and never if
 * it is rolled back (#1590 P1), a continuation that asks after the rollback
 * included. With no unit, or one that has committed, it runs now. Outside
 * every unit either way, so what it writes is nobody's operation, and in
 * the caller's own context otherwise: the trust realm it was asked in, not
 * the one the unit happens to end in.
 * @param fn - the effect
 * @returns true when deferred or dropped, false when run now
 */
function afterCommit(fn) {
  log.debug("Entering afterCommit().");
  const u = operation();
  if (u && u.state === 'rolledBack') {
    unitCounts.effectsDropped += 1;
    log.debug("Leaving afterCommit(). Dropped: " + u.name + " was rolled " +
              "back.");
    return true;
  }
  if (!u || !isOpen(u)) {
    runAfterCommit([fn]);
    log.debug("Leaving afterCommit(). Run now.");
    return false;
  }
  u.after.push(AsyncResource.bind(fn));
  log.debug("Leaving afterCommit(). Deferred.");
  return true;
}

// Hot path: whether a key this writer wrote is HELD out of the store
// (#1590 P4a) — its unit, or the unit a committed savepoint of it merged
// into, is open and has not handed its answer over. A unit held past
// MAX_HOLD_MS is degraded and holds nothing. No Entering/Leaving pair.
function heldBack(writer) {
  let id = typeof writer === 'number' ? writer : 0;
  if (!id || degraded.has(id)) {
    return false;
  }
  let u = live.get(id);
  for (let hops = 0; !u && mergedInto.has(id) && hops < 64; hops += 1) {
    id = mergedInto.get(id);
    u = live.get(id);
  }
  if (!u || u.state !== 'open' || u.degraded) {
    return false;
  }
  const top = topOf(u);
  if (top.handedOver || top.degraded) {
    return false;
  }
  if (Date.now() - top.openedAt > MAX_HOLD_MS) {
    degrade(top, 'its rows were held for ' + Math.round(MAX_HOLD_MS /
                                                        1000) +
            ' seconds without its answer being handed over');
    return false;
  }
  return true;
}

/**
 * Passes every undo image of a key through `fn`: another process changed
 * the key, and what a rollback puts back must keep that change (the #2767
 * review).
 * @param kind - the kind
 * @param id - the key
 * @param fn - `(image) => image`
 */
function rebase(kind, id, fn) {
  log.debug("Entering rebase(). " + kind);
  (frames.get(kind + '\u0000' + id) || []).forEach(function (frame) {
    frame.image = fn(frame.image);
  });
  log.debug("Leaving rebase().");
}

// Hot path, once per held key of a flush: what a key was before the first
// open unit whose writes of it are held back, which is the value whatever
// wrote it before left (the #2767 review), an operation or not. `{ image,
// at, writer, owed }`: the image, the clock it was taken at, who wrote it (0
// for no unit), and whether it is still to be stored. Null when no frame
// says, as for a ring. No Entering/Leaving pair.
//
// A COMMITTED OPERATION'S ROW IS NOT HELD FOR A LATER ONE'S SAKE. The later
// one cannot be waited for: it waits for the earlier to end before it hands
// its own rows over. So a flush sends this in place of the live value.
function underHeld(kind, id) {
  const stack = frames.get(kind + '\u0000' + id);
  for (let i = 0; stack && i < stack.length; i += 1) {
    if (heldBack(stack[i].recId)) {
      const below = i > 0 ? stack[i - 1] : null;
      return { image: stack[i].image, at: stack[i].at,
               writer: below ? writerOf(below.recId) : 0,
               owed: !!stack[i].owed };
    }
  }
  return null;
}

/**
 * Says that the value under the first held write of a key has been stored:
 * `underHeld()`'s value, taken at `at`.
 * @param kind - the kind
 * @param id - the key
 * @param at - the clock that value was taken at
 */
function underSaved(kind, id, at) {
  log.debug("Entering underSaved(). " + kind);
  (frames.get(kind + '\u0000' + id) || []).forEach(function (frame) {
    if (frame.at === at) {
      frame.owed = false;
    }
  });
  log.debug("Leaving underSaved().");
}

/**
 * Installs a kind's answer to "is this key's value still to be stored":
 * `true`, `'out'` while a save is carrying it, or false. Asked at the first
 * write of a key in a unit, so it is a lookup.
 * @param kind - the kind
 * @param ask - `(id) => boolean | 'out'`
 */
function setOwed(kind, ask) {
  log.debug("Entering setOwed(). " + kind);
  owedAsks.set(kind, ask);
  log.debug("Leaving setOwed().");
}

/**
 * Whether an open operation holds an undo image of a key, so that a change
 * of it another process made has to reach `rebase()`.
 * Hot path, once per change applied: no Entering/Leaving pair.
 * @param kind - the kind
 * @param id - the key
 * @returns true when there is one
 */
function hasImage(kind, id) {
  return frames.has(kind + '\u0000' + id);
}

// The kind-qualified keys a unit wrote, for its renote: its own ids, which
// a savepoint's commit relabelled onto it, or every key it owns where its
// list overflowed.
function heldIdsOf(u) {
  log.debug("Entering heldIdsOf().");
  const out = [];
  if (u.overflow) {
    const family = new Set([u.id].concat(u.merged || []));
    owners.forEach(function (owner, key) {
      if (family.has(owner)) {
        out.push(key);
      }
    });
  } else {
    u.ids.forEach(function (writeAt, key) {
      out.push(key);
    });
  }
  log.debug("Leaving heldIdsOf(). " + out.length);
  return out;
}

// Each key noted again by its kind's renoter. Never throws: a renoter that
// fails leaves its key for the next note of it, and says so.
function renote(ids) {
  log.debug("Entering renote(). " + ids.length);
  ids.forEach(function (key) {
    const at = key.indexOf('\u0000');
    const fn = at > 0 ? renoters.get(key.slice(0, at)) : null;
    if (!fn) {
      return;
    }
    try {
      fn(key.slice(at + 1));
    } catch (e) {
      log.error(errorCodes.tag('STS-STORE-0200') + 'persistence: a ' +
                'held row could not be noted for the flush: ' +
                ((e && e.message) || e) + '. It is written with the next ' +
                'write of the same key.');
    }
  });
  log.debug("Leaving renote().");
}

/**
 * Registers what notes a key of one kind again for the flush, so a held
 * row is written once its unit hands its answer over (#1590 P4a).
 * @param kind - 'm', 'd', 'r', 's' or 'p'
 * @param fn - called with the key
 */
function setRenoter(kind, fn) {
  log.debug("Entering setRenoter(). " + kind);
  renoters.set(String(kind), fn);
  log.debug("Leaving setRenoter().");
}

/**
 * The unit's answer is handed over to wait for the store (#1590 P4a): from
 * here its rows are no longer held, and each is noted again at a fresh
 * generation, so the wait that follows covers them. Called BEFORE the
 * store's generation is read for that wait. Once per top-level unit; a
 * record that is not an open unit is left alone.
 * @param rec - the request's record or unit
 * @returns true when its rows were released now
 */
function handOver(rec) {
  log.debug("Entering handOver().");
  if (!rec || !rec.deps || !isOpen(rec)) {
    log.debug("Leaving handOver(). Not an open unit.");
    return false;
  }
  const top = topOf(rec);
  if (top.handedOver) {
    log.debug("Leaving handOver(). Already.");
    return false;
  }
  top.handedOver = true;
  unitCounts.handedOver += 1;
  renote(heldIdsOf(top));
  runReleased(top);
  log.debug("Leaving handOver().");
  return true;
}

// What waited for a top-level unit's rows to be released, outside every
// unit, each failure its own, and once only.
function runReleased(top) {
  log.debug("Entering runReleased(). " + top.released.length);
  top.released.splice(0).forEach(function (fn) {
    try {
      scope.exit(fn);
    } catch (e) {
      log.debug("Caught in runReleased(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving runReleased().");
}

/**
 * Runs `fn` once the rows of the unit the caller runs in are no longer held
 * out of the store (#1590): when the unit hands its answer over, or at its
 * end, committed or rolled back, whichever is first. Its keys have been
 * noted again, or put back, by then, so a directory generation read in `fn`
 * covers them. With no unit, or one whose rows are not held, it runs now.
 * NOT for a caller that waits for `fn` inside the unit: the unit cannot hand
 * over until that caller has answered (`handOver()` is for it).
 * @param fn - the work, run outside every unit
 * @returns true when it was deferred, false when it ran now
 */
function whenReleased(fn) {
  log.debug("Entering whenReleased().");
  const u = current();
  const top = u ? topOf(u) : null;
  if (!top || top.handedOver || top.degraded) {
    scope.exit(fn);
    log.debug("Leaving whenReleased(). Not held; run now.");
    return false;
  }
  top.released.push(AsyncResource.bind(fn));
  log.debug("Leaving whenReleased(). Deferred.");
  return true;
}

/**
 * Registers what undoes a step no before-image can put back, run if the
 * unit the caller runs in is rolled back, after its frames are undone, and
 * dropped when it commits (#1590 P3): a realm's creation, or (P6) a step a
 * checkpoint committed. With no open unit nothing can roll back, and
 * nothing is registered.
 * @param fn - the compensation; run outside every unit
 * @returns true when registered
 */
function compensate(fn, tag) {
  log.debug("Entering compensate().");
  const u = currentOrLate();
  if (!u || typeof fn !== 'function') {
    log.debug("Leaving compensate(). No unit.");
    return false;
  }
  const bound = AsyncResource.bind(fn);
  if (tag) {
    // WHAT IT UNDOES, for `undoOperation()` (#1590 P8): a caller that
    // would otherwise undo the same step by hand asks for it by this name.
    bound.undoes = String(tag);
  }
  u.compensations.push(bound);
  log.debug("Leaving compensate(). Registered.");
  return true;
}

// ---------------------------------------------------------------------------
// AN OPERATION THAT REFUSES AFTER IT HAS WRITTEN IS ROLLED BACK BY ITS UNIT
// (#1590 P8). Before the units, each such operation undid its own earlier
// steps by hand: SCIM's create, a registration that did not finish, a
// service account that could not be flagged, an LDIF import whose secrets
// would not seal, a product realm whose administrator got no password.
// Each put back the ONE thing it remembered making, and nothing else the
// operation had written (a group membership, a minted row, a policy), and
// the delete it used told the directory's observers about a person who
// never stood unless it remembered `undo: true`.
//
// A refusal is a 4xx, and a 4xx COMMITS its unit (rcbj's Q1), so the unit
// does not undo it unasked. This asks: when the rollback will put back
// everything named, the unit is doomed as `abort()` dooms it, the answer
// the caller gives stands (an abort is not a refusal), and at the unit's
// end every write it made is undone together, with no observer told and
// nothing queued for after the commit sent. When it would not — no unit,
// `persistence.atomicUnits` off, a degraded unit, memory mode's directory
// (which takes no image), a key a job has written since, a compensation
// not held — NOTHING is done, and false says the caller's own undo is still
// owed. So the hand undo stays as the fallback, and runs only where the
// unit cannot.
// ---------------------------------------------------------------------------

/**
 * Marks the open unit as one that carries several operations, each answered
 * on its own (a SCIM Bulk), so that `undoOperation()` never dooms it: each
 * operation inside runs as a savepoint, and only a savepoint is undone
 * (#1590 P8, the review of #2933).
 * @param why - what the operations are, for the log
 * @returns true when a unit was marked
 */
function carriesSeveral(why) {
  log.debug("Entering carriesSeveral(). " + why);
  const u = current();
  if (!u) {
    log.debug("Leaving carriesSeveral(). No unit.");
    return false;
  }
  u.several = String(why || 'several operations');
  log.debug("Leaving carriesSeveral().");
  return true;
}

/**
 * Whether the open unit carries several operations (`carriesSeveral()`).
 * @returns true when it does
 */
function carriesSeveralNow() {
  log.debug("Entering carriesSeveralNow().");
  const u = current();
  log.debug("Leaving carriesSeveralNow().");
  return !!(u && u.several);
}

/**
 * Rolls back the operation the caller runs in, in place of the caller's own
 * undo, when the rollback will put back everything named (#1590 P8).
 * @param why - why the operation is undone, for its rollback row
 * @param keys - `[kind, id]` pairs it created, each of which must hold a
 *   before-image of this unit's and still be this unit's
 * @param tags - compensations (`compensate(fn, tag)`) it must hold
 * @returns true when the unit will undo it; false when the caller must
 */
function undoOperation(why, keys, tags) {
  log.debug("Entering undoOperation(). " + why);
  const u = current();
  if (!u || !atomicUnits() || !u.deps || u.degraded || u.doom) {
    log.debug("Leaving undoOperation(). No unit that can undo it.");
    return false;
  }
  if (u.several) {
    // A UNIT THAT CARRIES SEVERAL OPERATIONS (the review of #2933): a SCIM
    // Bulk is one request and many operations, each answered on its own
    // (RFC 7644 section 3.7). Dooming it undid the creates it had answered
    // 201 beside the one refused. Each operation runs as a savepoint of it
    // (`scim.ts`'s `claimingIngress()`), which is what `current()` is then;
    // a caller that reaches here without one undoes by hand.
    log.debug("Leaving undoOperation(). The unit carries several " +
              "operations: " + u.several);
    return false;
  }
  const imaged = (keys || []).every(function (pair) {
    const stack = frames.get(pair[0] + '\u0000' + pair[1]);
    return !!stack && stack.some(function (frame) {
      return frame.recId === u.id;
    }) && owner(pair[0], pair[1]) === u.id;
  });
  const held = (tags || []).every(function (tag) {
    return u.compensations.some(function (fn) {
      return fn.undoes === String(tag);
    });
  });
  if (!imaged || !held) {
    log.debug("Leaving undoOperation(). Not everything named is the " +
              "unit's to put back.");
    return false;
  }
  doom(u, 'aborted', why);
  // The rollback row says WHY, not only that it aborted itself.
  u.doom.why = 'it was refused: ' + String(why);
  u.toldRolledBack = true;
  unitCounts.undoneByUnit += 1;
  log.debug("Leaving undoOperation(). The unit will undo it.");
  return true;
}

// ---------------------------------------------------------------------------
// A REMOTE CALL IS NEVER INSIDE A UNIT (#1590; rcbj, 2026-12-16: "Our local
// database transaction shouldn't have a remote call wrapped up in it.").
//
// `outside(name, fn)` closes the unit the caller runs in — its writes are
// committed, durably where the store is a database — runs `fn` with no unit
// and no store transaction open, and opens the SAME unit object again with a
// fresh id, so the request's record, the barrier's and the context every
// continuation runs in still name one open unit. What was committed stands:
// a later failure of the request cannot undo it.
//
// `checkpoint()` is `outside()` for a call whose outcome is recorded here:
// the INTENT is committed first, the call is made, and its result is settled
// in a second unit held open until the store has it. A second unit that
// fails is undone at the other party (`compensate`). What finds an intent
// whose process stopped is `persistence/remote_intents.js`.
//
// WHAT IS REFUSED, AND WHY. A savepoint, or a unit with one open: it cannot
// commit alone, and committing the operation around it would break the
// promise that operation made (STS-STORE-0211). A unit whose commit fails:
// the call is not made (STS-STORE-0210). A DEGRADED unit is taken — it can
// commit, and it is opened again as a whole one. With NO unit, units off, or
// an answer already handed over, what is pending is committed and `fn` runs;
// nothing is opened. In MEMORY mode there is nothing to wait for.
// ---------------------------------------------------------------------------

/**
 * Registers how a unit's rows are made durable before a remote call.
 * @param fn - takes the unit, answers a promise of `{ failed, lost }`
 */
function setCommitter(fn) {
  log.debug("Entering setCommitter().");
  committer = fn;
  log.debug("Leaving setCommitter().");
}

// The error a refused checkpoint throws, `unit()`'s shape.
function checkpointError(code, why) {
  log.debug("Entering checkpointError(). " + code);
  const err = new Error(why);
  Object.assign(err, { code: code, errorCode: code,
                       status: HttpStatus.SERVICE_UNAVAILABLE,
                       retryAfter: 5, unitRefused: true });
  log.debug("Leaving checkpointError().");
  return err;
}

// Waits for the store to hold what `rec` wrote (everything pending, with no
// record). Resolves with '' or why it does not hold it; never rejects.
async function madeDurable(rec) {
  log.debug("Entering madeDurable().");
  let why = '';
  if (committer) {
    try {
      const out = await scope.exit(function () {
        return committer(rec || null);
      });
      why = (out.failed || []).concat(out.lost || []).join('; ');
    } catch (e) {
      log.debug("Caught in madeDurable(): " + ((e && e.message) || e));
      why = String((e && e.message) || e) || 'the store did not answer';
    }
  }
  log.debug("Leaving madeDurable(). " + (why || 'Held.'));
  return why;
}

// Commits an open top-level unit through the store and ends it, or rolls it
// back and throws.
async function commitDurably(u) {
  log.debug("Entering commitDurably(). " + u.name);
  let doomed = await ready(u);
  let why = '';
  if (!doomed && isOpen(u)) {
    handOver(u);
    why = await madeDurable(u);
    if (why) {
      doom(u, 'checkpoint', why);
    }
    doomed = refusal(u);
  }
  if (doomed) {
    end(u, 'abort', doomed.why);
    log.debug("Leaving commitDurably(). Refused: " + (why || doomed.why));
    throw checkpointError(doomed.code || DOOMS.checkpoint.code,
      u.name + ' was rolled back: ' + doomed.why +
      (why ? ' (' + why + ')' : '') + '.');
  }
  end(u, 'commit');
  log.debug("Leaving commitDurably().");
}

// Opens an ended unit again as the same object under a fresh id, unless its
// answer has gone.
function reopen(u) {
  log.debug("Entering reopen(). " + u.name);
  if (u.answered || u.state !== 'committed') {
    log.debug("Leaving reopen(). Its answer has gone, or it failed.");
    return;
  }
  const fresh = begin(u.name, null);
  Object.assign(u, fresh, { spared: undefined, depKinds: undefined });
  live.set(u.id, u);
  log.debug("Leaving reopen(). " + u.id);
}

/**
 * Says that a unit's answer was handed over, or its connection closed: it is
 * not opened again behind it. The barrier's to call.
 * @param u - the unit, or null
 */
function answered(u) {
  log.debug("Entering answered().");
  if (u && u.deps) {
    u.answered = true;
  }
  log.debug("Leaving answered().");
}

/**
 * Runs `fn` — a remote call — with no unit and no store transaction open:
 * the caller's unit is committed first, durably, and opened again after it.
 * Rejects without calling `fn` when that commit fails or the caller is in a
 * savepoint; otherwise settles as `fn` does.
 * @param name - what the call is, for the log
 * @param fn - the call
 * @returns a promise of what `fn` returns
 */
async function outside(name, fn) {
  log.debug("Entering outside(). " + name);
  const rec = scope.getStore();
  if (rec && rec.state === 'rolledBack' && rec.doom && rec.doom.refuse) {
    log.debug("Leaving outside(). Its unit was rolled back.");
    throw checkpointError(rec.doom.code, rec.name + ' was rolled back: ' +
                          rec.doom.why + '.');
  }
  // A second call of the same operation while its unit is closed for the
  // first (`Promise.all`): the last one out opens it again.
  const shared = !!rec && Number(rec.outside) > 0;
  const own = isOpen(rec) && !rec.answered;
  if (own && (rec.parent || rec.children.size)) {
    log.error(errorCodes.tag('STS-STORE-0211') + 'persistence: "' + name +
              '" was asked for inside a savepoint of "' + topOf(rec).name +
              '", which cannot be committed before a remote call. The call ' +
              'was not made. This is a defect in the caller.');
    log.debug("Leaving outside(). A savepoint.");
    throw checkpointError('STS-STORE-0211', name + ' cannot be called ' +
                          'inside a savepoint.');
  }
  if (own || shared) {
    rec.outside = (Number(rec.outside) || 0) + 1;
  }
  try {
    if (own) {
      await commitDurably(rec);
    } else {
      const why = await madeDurable(rec && rec.deps ? null : rec);
      if (why) {
        throw checkpointError('STS-STORE-0210', name + ' was not called: ' +
          'what was written before it could not be committed (' + why +
          ').');
      }
    }
    return await scope.exit(fn);
  } finally {
    if (own || shared) {
      rec.outside -= 1;
      if (!rec.outside) {
        reopen(rec);
      }
    }
    log.debug("Leaving outside(). " + name);
  }
}

/**
 * Runs `fn` as a top-level unit of its own that stays open until the store
 * holds what it wrote, so a commit that fails is put back here too. Never
 * part of the caller's unit.
 * @param name - what it is, for the log
 * @param fn - the work
 * @returns a promise of what `fn` returns; rejects when it was rolled back
 */
function durably(name, fn) {
  log.debug("Entering durably(). " + name);
  log.debug("Leaving durably().");
  return scope.exit(async function () {
    if (!atomicUnits()) {
      const value = await fn();
      const why = await madeDurable(null);
      if (why) {
        throw checkpointError('STS-STORE-0210', name + ' could not be ' +
                              'committed (' + why + ').');
      }
      return value;
    }
    const u = begin(name, null);
    let out;
    try {
      out = await scope.run(u, fn);
    } catch (e) {
      log.debug("Caught in durably(): " + ((e && e.message) || e));
      end(u, 'abort', (e && e.message) || String(e));
      throw e;
    }
    await commitDurably(u);
    return out;
  });
}

/**
 * A remote call whose outcome is recorded here, made between two units.
 * `intend()` writes what is about to be done, in the caller's unit, and that
 * unit is committed; `call()` runs with none; `settle(answer)` records the
 * outcome in a unit of its own. When `settle` fails, `compensate(answer,
 * error)` undoes the call at the other party and the failure is thrown on.
 * @param name - what it is, for the log
 * @param {{ intend?: Function, call: Function, settle: Function,
 *   compensate: Function }} steps - the four steps
 * @returns a promise of what `settle` returns
 */
async function checkpoint(name, steps) {
  log.debug("Entering checkpoint(). " + name);
  const rec = scope.getStore();
  if (steps.intend) {
    if (isOpen(rec) && !rec.answered) {
      steps.intend();
    } else {
      await durably(name + ': intent', steps.intend);
    }
  }
  const out = await outside(name, async function () {
    const answer = await steps.call();
    try {
      return await durably(name + ': result', function () {
        return steps.settle(answer);
      });
    } catch (e) {
      log.debug("Caught in checkpoint(): " + ((e && e.message) || e));
      await steps.compensate(answer, e);
      throw e;
    }
  });
  log.debug("Leaving checkpoint(). " + name);
  return out;
}

/**
 * The rule, at a funnel an outbound WRITE passes through: none is made while
 * a unit is open (`outside()`, `checkpoint()` or `afterCommit()` is how).
 * @param what - the call, for the log: never a URL's query or a credential
 * @returns '' when it may go, or why it was refused, which is already logged
 */
function insideUnit(what) {
  log.debug("Entering insideUnit().");
  const u = currentOrLate();
  if (!u) {
    log.debug("Leaving insideUnit(). No.");
    return '';
  }
  log.error(errorCodes.tag('STS-STORE-0212') + 'persistence: ' + what +
            ' was about to be sent while the operation "' + topOf(u).name +
            '" was open, at ' + callSite() + '. It was not sent: a rollback ' +
            'could not take it back. Send it from writeScope.outside(), ' +
            'checkpoint() or afterCommit().');
  log.debug("Leaving insideUnit(). Yes.");
  return 'it was asked for inside an operation that has not committed';
}

/**
 * Runs `fn` as writer 0, outside every unit: a write that must survive the
 * operation's abort, such as the audit log's row of an attempt (#1590).
 * @param fn - the work
 * @returns what `fn` returns
 */
function independent(fn) {
  log.debug("Entering independent().");
  unitCounts.independent += 1;
  const out = scope.exit(fn);
  log.debug("Leaving independent().");
  return out;
}

/**
 * Says whether an operation still open has written a key.
 * @param kind - the kind of key
 * @param id - the key's id
 * @returns true when one has
 */
function writtenByOpen(kind, id) {
  log.debug("Entering writtenByOpen().");
  let by = owners.get(kind + '\u0000' + id) || 0;
  let held = live.get(by);
  for (let hops = 0; by && !held && mergedInto.has(by) && hops < 64;
       hops += 1) {
    by = mergedInto.get(by);
    held = live.get(by);
  }
  const out = !!(held && isOpen(held));
  log.debug("Leaving writtenByOpen(). " + out);
  return out;
}

/**
 * Runs a write that only records that a row was USED — a session's
 * `lastSeenAt`, a call counted — outside the caller's unit (#1590). Every
 * request of one caller writes that row, so inside the unit each would wait
 * for the others and be rolled back with one that failed. NOT when an open
 * operation has written the row: it may be creating it or raising it, which
 * this use rests on, and a write over it as no unit's would keep it through
 * that operation's rollback. Then `fn` runs in the caller's unit, as any
 * write does.
 * @param kind - the kind of key
 * @param id - the key's id
 * @param fn - the write, run once, now
 * @returns true when it ran outside the unit
 */
function touch(kind, id, fn) {
  log.debug("Entering touch().");
  if (writtenByOpen(kind, id)) {
    fn();
    log.debug("Leaving touch(). An open operation wrote it.");
    return false;
  }
  independent(fn);
  log.debug("Leaving touch(). Apart.");
  return true;
}

/**
 * What the units of this thread did, for a test and a later status.
 * @returns the counts and the number open now
 */
function unitStats() {
  log.debug("Entering unitStats().");
  const out = Object.assign({ open: live.size }, unitCounts);
  log.debug("Leaving unitStats().");
  return out;
}

/**
 * What the scope holds now, for the persistence status (#2483).
 * @returns {{ frames: number, owners: number, degraded: number,
 *   overflows: number, skipped: number, maxFrames: number,
 *   maxOwners: number }}
 */
function stats() {
  log.debug("Entering stats().");
  const out = {
    frames: frames.size,
    owners: owners.size,
    degraded: degraded.size,
    overflows: counts.overflows,
    skipped: counts.skipped,
    maxFrames: MAX_FRAMES,
    maxOwners: MAX_OWNERS
  };
  log.debug("Leaving stats().");
  return out;
}

/**
 * The clock as of now, without advancing it. A flush stamps this when it
 * reads the values it is about to write, and the drop carries that stamp:
 * a write made after the read is not the value that was dropped.
 * @returns the current write position
 */
function takePosition() {
  log.debug("Entering takePosition().");
  log.debug("Leaving takePosition(). " + clock);
  return clock;
}

function prune(now) {
  log.debug("Entering prune().");
  for (const [key, one] of drops) {
    if (drops.size <= MAX_DROPS && now - one.at <= KEPT_MS) {
      break;
    }
    drops.delete(key);
  }
  log.debug("Leaving prune().");
}

/**
 * Notes that the store dropped a key's value.
 * @param kind - `m` minted, `d` directory, `r` realm, `s` settings
 * @param id - the key, as `wrote()` was given it
 * @param what - the sentence a refusal names it by (no key, no value)
 * @param takenAt - the `takePosition()` at which the value was read; omitted
 *   means "now", which is what a test that drops a key it just wrote wants
 */
function dropped(kind, id, what, takenAt) {
  log.debug("Entering dropped(). " + kind);
  noteDrop(kind, id, what, takenAt, false);
  log.debug("Leaving dropped().");
}

/**
 * Notes that a change was not stored because the entry it changed is no
 * longer the store's: another process deleted it, or deleted it and made
 * another one there (#3327). Unlike a `dropped()` value it can be sent again,
 * so the request that made it is answered as a transient failure.
 * @param kind - `d` directory
 * @param id - the key, as `wrote()` was given it
 * @param what - the sentence a refusal's log line names it by
 * @param takenAt - as `dropped()`'s
 */
function replaced(kind, id, what, takenAt) {
  log.debug("Entering replaced(). " + kind);
  noteDrop(kind, id, what, takenAt, true);
  log.debug("Leaving replaced().");
}

// A KEY HAS TWO RECORDS, one of each kind: a value that can never be stored
// is not forgotten because a later change of the same key can be sent again,
// and the later change's own request is still told. Asked once per key of a
// record, so no Entering/Leaving pair: they would drown the log.
function dropKey(key, again) {
  return (again ? 'again' : 'lost') + '\u0000' + key;
}

function noteDrop(kind, id, what, takenAt, again) {
  log.debug("Entering noteDrop().");
  const now = Date.now();
  const key = kind + '\u0000' + id;
  const taken = typeof takenAt === 'number' ? takenAt : clock;
  const at = dropKey(key, again);
  drops.delete(at);
  drops.set(at, { at: now, taken: taken, what: String(what),
                  again: again });
  // Not to be sent again from under a held write: the store refused it.
  (frames.get(key) || []).forEach(function (frame) {
    if (frame.at === taken || frame.owed === 'out') {
      frame.owed = false;
    }
  });
  prune(now);
  log.debug("Leaving noteDrop().");
}

/**
 * What the store dropped of a request's writes after it began.
 * @param rec - the request's record, or null
 * @returns {string[]} one sentence per dropped value, empty when none
 */
function lostFor(rec) {
  log.debug("Entering lostFor().");
  log.debug("Leaving lostFor().");
  return dropsOf(rec, false);
}

/**
 * What a request changed of an entry the store no longer holds, after it
 * began (#3327): `replaced()`'s half of `lostFor()`.
 * @param rec - the request's record, or null
 * @returns {string[]} one sentence per change not stored, empty when none
 */
function replacedFor(rec) {
  log.debug("Entering replacedFor().");
  log.debug("Leaving replacedFor().");
  return dropsOf(rec, true);
}

function dropsOf(rec, again) {
  log.debug("Entering dropsOf().");
  if (!rec) {
    log.debug("Leaving dropsOf(). No record.");
    return [];
  }
  prune(Date.now());
  const seen = new Set();
  // The callbacks stay anonymous: a named visit() would need an
  // Entering/Leaving pair on a path that runs once per key of the record.
  if (rec.overflow) {
    drops.forEach(function (one) {
      if (one && one.again === again && one.taken > rec.seq) {
        seen.add(one.what);
      }
    });
  } else {
    rec.ids.forEach(function (writeAt, key) {
      const one = drops.get(dropKey(key, again));
      if (one && writeAt <= one.taken && one.taken > rec.seq) {
        seen.add(one.what);
      }
    });
  }
  log.debug("Leaving dropsOf(). " + seen.size);
  return Array.from(seen);
}

module.exports = {
  record: record,
  begin: begin,
  end: end,
  unit: unit,
  item: item,
  ready: ready,
  waiting: waiting,
  refusal: refusal,
  abort: abort,
  afterCommit: afterCommit,
  rolledBack: rolledBack,
  underHeld: underHeld,
  underSaved: underSaved,
  setOwed: setOwed,
  rebase: rebase,
  hasImage: hasImage,
  independent: independent,
  touch: touch,
  writtenByOpen: writtenByOpen,
  compensate: compensate,
  undoOperation: undoOperation,
  carriesSeveral: carriesSeveral,
  carriesSeveralNow: carriesSeveralNow,
  setCommitter: setCommitter,
  answered: answered,
  outside: outside,
  durably: durably,
  checkpoint: checkpoint,
  insideUnit: insideUnit,
  onRolledBack: onRolledBack,
  heldBack: heldBack,
  handOver: handOver,
  setRenoter: setRenoter,
  declareIndependent: declareIndependent,
  independentAttributes: independentAttributes,
  independentDeclared: independentDeclared,
  writerFor: writerFor,
  current: current,
  atomicUnits: atomicUnits,
  dependencyWaitMs: dependencyWaitMs,
  unitStats: unitStats,
  run: run,
  exit: exit,
  wrote: wrote,
  remember: remember,
  active: active,
  currentId: currentId,
  owner: owner,
  releaseKey: releaseKey,
  releaseKind: releaseKind,
  whenReleased: whenReleased,
  writerOf: writerOf,
  setApplier: setApplier,
  setBusy: setBusy,
  rollback: rollback,
  stats: stats,
  takePosition: takePosition,
  dropped: dropped,
  lostFor: lostFor,
  replaced: replaced,
  replacedFor: replacedFor,
  KEPT_MS: KEPT_MS,
  MAX_DROPS: MAX_DROPS,
  MAX_FRAMES: MAX_FRAMES,
  MAX_OWNERS: MAX_OWNERS
};
