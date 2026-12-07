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
// A leaf: `async_hooks` and bunyan. The undo image is opaque. The module
// that owns the store registers the function that puts it back.
// ===========================================================================

const { AsyncLocalStorage } = require('async_hooks');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'sts-write-scope' });

const KEPT_MS = 120000;
const MAX_DROPS = 10000;
const MAX_IDS = 100000;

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
// kind + NUL + id -> [{ recId, image }], oldest first. The first write of
// a key in a record keeps the image; a later write of the same record does
// not replace it.
const frames = new Map();
// kind -> (id, image, nextOwner) puts the image back. nextOwner is the
// record that owned the key before this one, or 0.
const appliers = new Map();

/**
 * A new record for one request's writes.
 * @returns {{ at: number, seq: number, id: number,
 *   ids: Map<string, number>, overflow: boolean }}
 */
function record() {
  log.debug("Entering record().");
  const rec = { at: Date.now(), seq: clock, id: nextRecord,
                ids: new Map(), overflow: false };
  nextRecord += 1;
  log.debug("Leaving record().");
  return rec;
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
// drown the log. A write with no record stamps owner 0, so a background
// note of a key a request still holds is no longer that request's to undo.
function wrote(kind, id) {
  const key = kind + '\u0000' + id;
  const rec = scope.getStore();
  if (!rec) {
    owners.set(key, 0);
    return;
  }
  clock += 1;
  owners.set(key, rec.id);
  if (rec.ids.size >= MAX_IDS && !rec.ids.has(key)) {
    rec.overflow = true;
    return;
  }
  rec.ids.set(key, clock);
}

// Hot path: the first write of a key inside a request. No Entering/Leaving
// pair. A later write of the same key in the same record keeps the first
// image, which is the value the operation replaced.
function remember(kind, id, image) {
  const rec = scope.getStore();
  if (!rec) {
    return;
  }
  const key = kind + '\u0000' + id;
  let stack = frames.get(key);
  if (!stack) {
    stack = [];
    frames.set(key, stack);
  }
  for (let i = 0; i < stack.length; i += 1) {
    if (stack[i].recId === rec.id) {
      return;
    }
  }
  stack.push({ recId: rec.id, image: image });
  owners.set(key, rec.id);
}

// Hot path: a facade asks before it clones. No Entering/Leaving pair.
function active() {
  return !!scope.getStore();
}

// Hot path: stamped onto a journalled row. No Entering/Leaving pair.
function currentId() {
  const rec = scope.getStore();
  return rec && rec.id ? rec.id : 0;
}

// Hot path: which request last wrote this key. No Entering/Leaving pair.
// 0 when the key has no owner, which is the bisect's path.
function owner(kind, id) {
  const value = owners.get(kind + '\u0000' + id);
  return typeof value === 'number' ? value : 0;
}

// Hot path: a committed key's earlier images are obsolete. No
// Entering/Leaving pair. Dropping the whole stack is the point: an earlier
// request must not undo a value a later one has committed.
function releaseKey(kind, id) {
  const key = kind + '\u0000' + id;
  frames.delete(key);
  owners.delete(key);
}

/**
 * The function that puts one kind of key back. `fn(id, image, nextOwner)`.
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
 * Puts back every key `id` wrote, or splices its frame out when a later
 * write owns the key. The applier runs after the frame is gone, so it
 * reads the owner underneath.
 *
 * Synchronous on purpose. The copies were already taken on the write.
 * Yielding here lets the next turn of this event loop write the same key
 * before the old value is back, and a directory or minted note runs only
 * after the mutation, so the key cannot be locked in time (#2454).
 * @param id - the record's id
 */
function rollback(id) {
  log.debug("Entering rollback(). " + id);
  const keys = Array.from(frames.keys());
  keys.forEach(function (key) {
    const stack = frames.get(key);
    if (!stack) {
      return;
    }
    let idx = -1;
    for (let i = 0; i < stack.length; i += 1) {
      if (stack[i].recId === id) {
        idx = i;
        break;
      }
    }
    if (idx < 0) {
      return;
    }
    const frame = stack[idx];
    const owns = owners.get(key) === id && idx === stack.length - 1;
    if (!owns) {
      // A later write owns the live value. Skipping this frame means that
      // later undo restores what was here BEFORE this write, not what this
      // write left.
      if (stack[idx + 1]) {
        stack[idx + 1].image = frame.image;
      }
      stack.splice(idx, 1);
      if (!stack.length) {
        frames.delete(key);
      }
      return;
    }
    stack.pop();
    if (stack.length) {
      owners.set(key, stack[stack.length - 1].recId);
    } else {
      frames.delete(key);
      owners.delete(key);
    }
    const cut = key.indexOf('\u0000');
    const kind = cut < 0 ? key : key.slice(0, cut);
    const keyId = cut < 0 ? '' : key.slice(cut + 1);
    const nextOwner = owners.has(key) ? owners.get(key) : 0;
    const apply = appliers.get(kind);
    if (!apply) {
      return;
    }
    try {
      apply(keyId, frame.image, nextOwner);
    } catch (e) {
      log.debug("Caught in rollback(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving rollback().");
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
  const now = Date.now();
  const key = kind + '\u0000' + id;
  const taken = typeof takenAt === 'number' ? takenAt : clock;
  drops.delete(key);
  drops.set(key, { at: now, taken: taken, what: String(what) });
  prune(now);
  log.debug("Leaving dropped().");
}

/**
 * What the store dropped of a request's writes after it began.
 * @param rec - the request's record, or null
 * @returns {string[]} one sentence per dropped value, empty when none
 */
function lostFor(rec) {
  log.debug("Entering lostFor().");
  if (!rec) {
    log.debug("Leaving lostFor(). No record.");
    return [];
  }
  prune(Date.now());
  const seen = new Set();
  // The callbacks stay anonymous: a named visit() would need an
  // Entering/Leaving pair on a path that runs once per key of the record.
  if (rec.overflow) {
    drops.forEach(function (one) {
      if (one && one.taken > rec.seq) {
        seen.add(one.what);
      }
    });
  } else {
    rec.ids.forEach(function (writeAt, key) {
      const one = drops.get(key);
      if (one && writeAt <= one.taken && one.taken > rec.seq) {
        seen.add(one.what);
      }
    });
  }
  log.debug("Leaving lostFor(). " + seen.size);
  return Array.from(seen);
}

module.exports = {
  record: record,
  run: run,
  exit: exit,
  wrote: wrote,
  remember: remember,
  active: active,
  currentId: currentId,
  owner: owner,
  releaseKey: releaseKey,
  setApplier: setApplier,
  rollback: rollback,
  takePosition: takePosition,
  dropped: dropped,
  lostFor: lostFor,
  KEPT_MS: KEPT_MS,
  MAX_DROPS: MAX_DROPS
};
