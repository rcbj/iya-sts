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
// ===========================================================================

const { AsyncLocalStorage } = require('async_hooks');
const bunyan = require('bunyan');
const errorCodes = require('../common/error_codes');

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

/**
 * A new record for one request's writes.
 * @returns {{ at: number, seq: number, id: number,
 *   ids: Map<string, number>, overflow: boolean, degraded: boolean }}
 */
function record() {
  log.debug("Entering record().");
  const rec = { at: Date.now(), seq: clock, id: nextRecord,
                ids: new Map(), overflow: false, degraded: false };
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
  const rec = scope.getStore();
  if (!rec) {
    stealOrForget(key);
    return;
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
function stealOrForget(key) {
  if (frames.has(key)) {
    setOwner(key, 0);
  } else {
    dropOwner(key);
  }
}

// Hot path: the first write of a key inside a request. No Entering/Leaving
// pair. A later write of the same key in the same record keeps the first
// image, which is the value the operation replaced. The frame carries the
// clock it was taken at: a save that read the key at or after that clock
// committed this write, and one that read it before did not (#2483).
function remember(kind, id, image) {
  const rec = scope.getStore();
  if (!rec || rec.degraded) {
    return;
  }
  const key = kind + '\u0000' + id;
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
  stack.push({ recId: rec.id, image: image, at: clock });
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
  return !!scope.getStore();
}

// Hot path: stamped onto a journalled row. No Entering/Leaving pair. A
// degraded record stamps 0, which is the bisect's path.
function currentId() {
  const rec = scope.getStore();
  return rec && rec.id && !rec.degraded ? rec.id : 0;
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
function releaseKey(kind, id, takenAt) {
  const key = kind + '\u0000' + id;
  const stack = frames.get(key);
  if (stack && typeof takenAt === 'number') {
    let keep = 0;
    for (let i = 0; i < stack.length; i += 1) {
      if (stack[i].at >= takenAt) {
        stack[keep] = stack[i];
        keep += 1;
      }
    }
    stack.length = keep;
    if (keep) {
      // A later write holds the key; its owner is that write's or later.
      return;
    }
  }
  frames.delete(key);
  if (typeof takenAt === 'number' && (ownedAt.get(key) || 0) > takenAt) {
    // A write the save did not read, with no image (a ring, a realm as a
    // whole). Its owner stays for its own save.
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
 * @param id - the record's id
 * @param options - `{ kind, own }`: the kind of the save that failed, and
 *   the keys (`kind + NUL + id`) that save holds, which are always put back
 */
function rollback(id, options) {
  log.debug("Entering rollback(). " + id);
  const opts = options || {};
  const own = opts.own instanceof Set ? opts.own : null;
  const failingKind = typeof opts.kind === 'string' ? opts.kind : '';
  const asked = new Map();
  let skipped = 0;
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
        // A write no request owns stole the key. With no frame left there
        // is nothing for it to protect (#2483).
        if (owners.get(key) === 0) {
          dropOwner(key);
        }
      }
      return;
    }
    const cut = key.indexOf('\u0000');
    const kind = cut < 0 ? key : key.slice(0, cut);
    const keyId = cut < 0 ? '' : key.slice(cut + 1);
    if (!(own && own.has(key)) && sentElsewhere(kind, keyId, frame.image)) {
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
    if (!apply) {
      return;
    }
    try {
      apply(keyId, frame.image, nextOwner);
    } catch (e) {
      log.debug("Caught in rollback(): " + ((e && e.message) || e));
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
  log.debug("Leaving rollback(). " + skipped + " left to a save in flight.");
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
  releaseKind: releaseKind,
  writerOf: writerOf,
  setApplier: setApplier,
  setBusy: setBusy,
  rollback: rollback,
  stats: stats,
  takePosition: takePosition,
  dropped: dropped,
  lostFor: lostFor,
  KEPT_MS: KEPT_MS,
  MAX_DROPS: MAX_DROPS,
  MAX_FRAMES: MAX_FRAMES,
  MAX_OWNERS: MAX_OWNERS
};
