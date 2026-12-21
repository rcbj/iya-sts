// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ca_store.ts
//
// ---------------------------------------------------------------------------
// WHAT CONDITIONAL ACCESS REMEMBERS, PER REALM (#1396).
//
// Four stores, each `realms.map({ persist })` at load, which is the
// declaration `tests/realm_isolation.js` requires of per-realm state. A
// `new Map()` here would be one map for every realm. A get returns a
// clone, so a caller that mutates what it was given does not mutate the
// row. Nothing here is a token or a password.
//
// THE POLICIES carry a `revision`: a SHA-256 of the document's canonical
// JSON. Two nodes that save the same document agree on it, and a stored
// restriction names the revisions it came from, so a policy changed or
// removed takes its restrictions with it (`CaService.restrictionValid()`).
//
// THE HISTORY is one row per decision under a random key stamped with the
// cell, never one array two nodes rewrite. Bounded at the insert
// (`makeRoom()`), and the sweep job drops what is past its retention and
// the oldest past the cap, which another node's inserts can overrun here.
//
// THE SIGNALS are keyed by the person's entryUUID, never by a name: a
// person deleted and made again under the name inherits nothing (#1612's
// rule). A row is `{ types: { type: { at, epoch } }, epoch, gen,
// changedAt }` and two nodes' copies MERGE WITHOUT A CLOCK: a clear is a
// generation (`epoch` + 1), each type carries the epoch it was recorded
// under, and a type survives only at the latest epoch either side has
// seen. So a signal recorded after a node had seen a clear is kept, and
// one recorded concurrently with a clear it had not seen is dropped,
// whatever the two nodes' clocks say (#1396 re-review: comparing
// `clearedAt` with each type's time dropped a real signal under 5 ms of
// skew, and a deny on it then failed open). `at` is used only for the
// lifetime: a signal past `conditionalAccess.signalTtlMinutes` is not
// answered, whatever the sweep last did. `gen` counts the changes.
//
// THE RESTRICTIONS are the session-age caps an enforcing allow stored,
// keyed by `entryUUID|kind|scope` where the scope is the application the
// decision was for (or the session, when none was named): a cap applies
// to that application and nowhere else. Token caps are not stored at all;
// they are recomputed on every issuance and carried on the gate's answer
// (`common/issuance_gate.js`). A row carries `gen`, and a lift is a row of
// its own (`cleared`) at the next generation, so a node writing the cap
// it held before the lift loses the merge rather than undoing it.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import P = require('./properties');

const log = helpers.log;

type Json = any;

// A number, or 0. A hot path — every merge and every read of a row calls
// it per member — so no Entering/Leaving pair, which would drown the log.
/**
 * A number, or 0.
 *
 * @param value - anything
 * @returns the finite number, or 0
 */
function num(value: unknown): number {
  const n = Number(value);
  return isFinite(n) ? n : 0;
}

/**
 * JSON with every object's keys sorted, so equal documents are equal text.
 *
 * @param value - the value
 * @returns the canonical text
 */
function canonical(value: Json): string {
  log.debug('Entering canonical().');
  const walk = function (one: Json): Json {
    if (Array.isArray(one)) {
      return one.map(walk);
    }
    if (one && typeof one === 'object') {
      const out: Json = {};
      Object.keys(one).sort().forEach(function (key) {
        out[key] = walk(one[key]);
      });
      return out;
    }
    return one;
  };
  const text = JSON.stringify(walk(value));
  log.debug('Leaving canonical().');
  return text;
}

/**
 * Two nodes' copies of one person's signals, merged. Pure, and it
 * converges: merging the answer with either side again gives the answer.
 *
 * @param mine - this node's row
 * @param theirs - the other node's row
 * @returns the merged row, a new object
 */
function mergeSignals(mine: Json, theirs: Json): Json {
  log.debug('Entering mergeSignals().');
  const rows = [signalRow(mine), signalRow(theirs)];
  const epoch = Math.max(rows[0].epoch, rows[1].epoch);
  const seen: { [type: string]: number } = {};
  rows.forEach(function (row) {
    Object.keys(row.types).forEach(function (type) {
      const one = row.types[type];
      // Recorded under an older epoch: a clear this side had not seen
      // when it recorded it wipes it.
      if (one.epoch >= epoch && (!(type in seen) || one.at > seen[type])) {
        seen[type] = one.at;
      }
    });
  });
  // The newest SIGNAL_CAP, ties by name, so both sides keep the same.
  const kept = Object.keys(seen).sort(function (a, b) {
    return seen[b] - seen[a] || (a < b ? -1 : (a > b ? 1 : 0));
  }).slice(0, P.SIGNAL_CAP).sort();
  const types: Json = {};
  kept.forEach(function (type) {
    types[type] = { at: seen[type], epoch: epoch };
  });
  log.debug('Leaving mergeSignals().');
  return {
    types: types,
    epoch: epoch,
    gen: Math.max(rows[0].gen, rows[1].gen),
    changedAt: Math.max(rows[0].changedAt, rows[1].changedAt)
  };
}

/**
 * A signal row in its current shape. A row written before epochs (a type
 * mapped to its instant, and `clearedAt`) is read as epoch 1 when it was
 * ever cleared, its types recorded before that clear as epoch 0 — which
 * is what that row meant on the clock of the node that wrote it.
 *
 * @param row - a stored row, or nothing
 * @returns `{ types: { type: { at, epoch } }, epoch, gen, changedAt }`
 */
function signalRow(row: Json): Json {
  log.debug('Entering signalRow().');
  const given = row && typeof row === 'object' ? row : {};
  const legacyClear = num(given.clearedAt);
  const epoch = given.epoch !== undefined ? num(given.epoch) :
    (legacyClear > 0 ? 1 : 0);
  const raw = given.types && typeof given.types === 'object' &&
    !Array.isArray(given.types) ? given.types : {};
  const types: Json = {};
  Object.keys(raw).forEach(function (type) {
    const value = raw[type];
    if (value && typeof value === 'object') {
      types[type] = { at: num(value.at), epoch: num(value.epoch) };
      return;
    }
    const at = num(value);
    types[type] = { at: at, epoch: at > legacyClear ? epoch : epoch - 1 };
  });
  log.debug('Leaving signalRow().');
  return {
    types: types, epoch: epoch, gen: num(given.gen),
    changedAt: Math.max(num(given.changedAt), legacyClear)
  };
}

/**
 * Two nodes' copies of one restriction, merged: the later generation;
 * at the same generation a lift; then the smaller canonical text. Pure,
 * and it converges.
 *
 * @param mine - this node's row
 * @param theirs - the other node's row
 * @returns the winning row, copied
 */
function mergeRestrictions(mine: Json, theirs: Json): Json {
  log.debug('Entering mergeRestrictions().');
  const a = mine || {};
  const b = theirs || {};
  let win = a;
  if (num(b.gen) !== num(a.gen)) {
    win = num(b.gen) > num(a.gen) ? b : a;
  } else if (!!b.cleared !== !!a.cleared) {
    win = b.cleared ? b : a;
  } else {
    win = canonical(b) < canonical(a) ? b : a;
  }
  log.debug('Leaving mergeRestrictions().');
  return JSON.parse(JSON.stringify(win));
}

// Policies, by id. The document an administrator saved, with its revision.
const policies = realms.map({ persist: 'conditionalAccess.policies' });

// One row per decision, under a random key. Never written twice, so a
// deleted key is ended (`tombstone`), and the row's `expiresAtMs` is its
// own retention.
const history = realms.map({
  persist: 'conditionalAccess.history', tombstone: true,
  expiresAt: realms.expiryField('expiresAtMs', 1)
});

// entryUUID to `{ types, epoch, gen, changedAt }`.
const signals = realms.map({
  persist: 'conditionalAccess.signals',
  mergeRow: mergeSignals, mergeOnApply: true
});

// `entryUUID|kind|scope` to `{ maxAgeSeconds, policies, gen, at }`, or a
// lift `{ cleared: true, gen, at }`.
const restrictions = realms.map({
  persist: 'conditionalAccess.restrictions',
  mergeRow: mergeRestrictions, mergeOnApply: true
});

const historyCount = cacheRegistry.counter('conditional-access.history');

/**
 * The four per-realm stores. Static: the maps are the module's, and the
 * realm is ambient, the way every other `realms.map` is read.
 */
class CaStore {
  static readonly mergeSignals = mergeSignals;

  static readonly mergeRestrictions = mergeRestrictions;

  /**
   * A clone, so a caller cannot write the row through the object it
   * was given.
   *
   * @param value - the row
   * @returns the clone, or null when there is nothing to clone
   */
  static clone(value: Json): Json {
    log.debug('Entering CaStore.clone().');
    if (value === undefined || value === null) {
      log.debug('Leaving CaStore.clone(). Empty.');
      return null;
    }
    log.debug('Leaving CaStore.clone().');
    return JSON.parse(JSON.stringify(value));
  }

  /**
   * The revision of a document: SHA-256 of its canonical JSON, without
   * the revision itself.
   *
   * @param doc - the normalized document
   * @returns the lower-case hex digest
   */
  static revisionOf(doc: Json): string {
    log.debug('Entering CaStore.revisionOf().');
    const body = Object.assign({}, doc || {});
    delete body.revision;
    const digest = require('../common/crypto').sha256Hex(
      Buffer.from(canonical(body), 'utf8'));
    log.debug('Leaving CaStore.revisionOf().');
    return String(digest);
  }

  /**
   * Every policy document in the ambient realm, cloned.
   *
   * @returns the documents, in store order
   */
  static policies(): Json[] {
    log.debug('Entering CaStore.policies().');
    const out: Json[] = [];
    try {
      policies.forEach(function (value: Json) {
        const copy = CaStore.clone(value);
        if (copy) {
          out.push(copy);
        }
      });
    } catch (e) {
      // A store that cannot be read is not an empty policy set: an
      // empty set would permit. The caller treats a throw as a defect.
      log.debug('Caught in CaStore.policies(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaStore.policies(). Unreadable.');
      throw e;
    }
    log.debug('Leaving CaStore.policies(). ' + out.length);
    return out;
  }

  /**
   * How many documents the ambient realm holds.
   *
   * @returns the count
   */
  static policyCount(): number {
    log.debug('Entering CaStore.policyCount().');
    const count = Number(policies.size) || 0;
    log.debug('Leaving CaStore.policyCount(). ' + count);
    return count;
  }

  /**
   * One document, cloned.
   *
   * @param id - the policy id
   * @returns the document, or null
   */
  static policy(id: string): Json {
    log.debug('Entering CaStore.policy().');
    const row = policies.get(id);
    log.debug('Leaving CaStore.policy().');
    return CaStore.clone(row);
  }

  /**
   * Stores a document under its id, with its revision.
   *
   * @param doc - the normalized document
   * @returns the stored document, cloned
   */
  static save(doc: Json): Json {
    log.debug('Entering CaStore.save().');
    const stored = CaStore.clone(doc);
    stored.revision = CaStore.revisionOf(stored);
    policies.set(stored.id, stored);
    log.debug('Leaving CaStore.save().');
    return CaStore.clone(stored);
  }

  /**
   * Removes one document.
   *
   * @param id - the policy id
   * @returns whether a row was there
   */
  static remove(id: string): boolean {
    log.debug('Entering CaStore.remove().');
    const gone = policies.delete(id);
    log.debug('Leaving CaStore.remove(). ' + gone);
    return !!gone;
  }

  /**
   * Drops every document in the ambient realm.
   */
  static clearPolicies(): void {
    log.debug('Entering CaStore.clearPolicies().');
    const ids: string[] = [];
    policies.forEach(function (_value: Json, key: string) {
      ids.push(key);
    });
    ids.forEach(function (id) {
      policies.delete(id);
    });
    log.debug('Leaving CaStore.clearPolicies(). ' + ids.length);
  }

  /**
   * Records one decision as a row of its own, making room first.
   *
   * @param row - the decision, already free of secrets and of codes
   * @param now - the instant, in milliseconds
   */
  static remember(row: Json, now?: number): void {
    log.debug('Entering CaStore.remember().');
    const at = typeof now === 'number' ? now : Date.now();
    const expiresAtMs = at + P.HISTORY_RETENTION_DAYS * 24 * 60 *
      P.SECONDS_IN_MINUTE * P.MS_IN_SECOND;
    cacheRegistry.makeRoom(history, P.HISTORY_CAP, {
      name: 'conditional-access.history', counter: historyCount,
      expired: function (value: Json): boolean {
        return !value || num(value.expiresAtMs) <= at;
      }
    });
    history.set(CaStore.historyKey(), Object.assign(
      CaStore.clone(row) || {}, { atMs: at, expiresAtMs: expiresAtMs }));
    log.debug('Leaving CaStore.remember().');
  }

  /**
   * The newest decision rows, cloned. Newest first.
   *
   * @param limit - how many to return
   * @returns the rows, without their bookkeeping members
   */
  static history(limit: number): Json[] {
    log.debug('Entering CaStore.history().');
    const now = Date.now();
    const rows: Json[] = [];
    history.forEach(function (value: Json) {
      if (value && num(value.expiresAtMs) > now) {
        rows.push(value);
      }
    });
    rows.sort(function (a, b) {
      return num(b.atMs) - num(a.atMs);
    });
    const cap = limit > 0 ? limit : rows.length;
    const out = rows.slice(0, cap).map(function (one) {
      const copy = CaStore.clone(one);
      delete copy.atMs;
      delete copy.expiresAtMs;
      return copy;
    });
    log.debug('Leaving CaStore.history(). ' + out.length);
    return out;
  }

  /**
   * The signal types recorded for a person and still in force.
   *
   * @param uuid - the person's entryUUID
   * @param now - the instant, in milliseconds
   * @param ttlMs - how long a signal is in force
   * @returns `{ types }`, an empty list when nothing is stored, or null
   *   when the store cannot be read
   */
  static signals(uuid: string, now: number, ttlMs: number): Json {
    log.debug('Entering CaStore.signals().');
    const key = String(uuid || '').trim();
    if (!key) {
      log.debug('Leaving CaStore.signals(). No subject.');
      return { types: [] };
    }
    try {
      const live = CaStore.liveTypes(signals.get(key), now, ttlMs);
      log.debug('Leaving CaStore.signals(). ' + live.length);
      return { types: live };
    } catch (e) {
      // Null, not an empty list. An empty list is "no signal", and a
      // deny-on-this-signal would miss. The caller fail-closes.
      log.debug('Caught in CaStore.signals(): ' +
                ((e && (e as Error).message) || e));
      log.debug('Leaving CaStore.signals(). Unreadable.');
      return null;
    }
  }

  /**
   * Records one signal type for a person, as a change of the row.
   *
   * @param uuid - the person's entryUUID
   * @param type - the CAEP or RISC type, already a short name
   * @param now - the instant, in milliseconds
   */
  static noteSignal(uuid: string, type: string, now: number): void {
    log.debug('Entering CaStore.noteSignal().');
    const key = String(uuid || '').trim();
    const name = String(type || '').trim();
    if (!key || !name) {
      log.debug('Leaving CaStore.noteSignal(). Nothing to store.');
      return;
    }
    const held = signalRow(signals.get(key));
    const types: Json = {};
    // Recorded under the epoch this node has seen: a clear it has seen
    // does not wipe it, one it has not does.
    types[name] = { at: now, epoch: held.epoch };
    const next = mergeSignals(held, { types: types, epoch: held.epoch,
                                      gen: held.gen, changedAt: now });
    next.gen = held.gen + 1;
    signals.set(key, next);
    log.debug('Leaving CaStore.noteSignal().');
  }

  /**
   * Lifts every signal recorded for a person before now.
   *
   * @param uuid - the person's entryUUID
   * @param now - the instant, in milliseconds
   * @returns whether a row was there
   */
  static clearSignals(uuid: string, now: number): boolean {
    log.debug('Entering CaStore.clearSignals().');
    const key = String(uuid || '').trim();
    const held = key ? signals.get(key) : null;
    if (!held) {
      log.debug('Leaving CaStore.clearSignals(). None.');
      return false;
    }
    const row = signalRow(held);
    // A clear is a generation, not an instant.
    signals.set(key, { types: {}, epoch: row.epoch + 1, gen: row.gen + 1,
                       changedAt: Math.max(now, row.changedAt) });
    log.debug('Leaving CaStore.clearSignals().');
    return true;
  }

  /**
   * The key of one stored restriction.
   *
   * @param uuid - the subject's entryUUID
   * @param kind - the subject's kind
   * @param scope - `app:<id>` or `sid:<session>`
   * @returns the key
   */
  static restrictionKey(uuid: string, kind: string, scope: string): string {
    log.debug('Entering CaStore.restrictionKey().');
    log.debug('Leaving CaStore.restrictionKey().');
    return String(uuid) + '|' + String(kind) + '|' + String(scope);
  }

  /**
   * The restriction stored under a key, cloned, or null for none or a
   * lift.
   *
   * @param key - from `restrictionKey()`
   * @returns the row, or null
   */
  static restriction(key: string): Json {
    log.debug('Entering CaStore.restriction().');
    const row = key ? restrictions.get(key) : null;
    if (!row || row.cleared) {
      log.debug('Leaving CaStore.restriction(). None.');
      return null;
    }
    log.debug('Leaving CaStore.restriction().');
    return CaStore.clone(row);
  }

  /**
   * Stores a restriction under a key, at the next generation.
   *
   * @param key - from `restrictionKey()`
   * @param row - `{ maxAgeSeconds, policies }`
   * @param now - the instant, in milliseconds
   */
  static setRestriction(key: string, row: Json, now: number): void {
    log.debug('Entering CaStore.setRestriction().');
    const held = restrictions.get(key) || {};
    restrictions.set(key, Object.assign(CaStore.clone(row) || {}, {
      gen: num(held.gen) + 1, at: now
    }));
    log.debug('Leaving CaStore.setRestriction().');
  }

  /**
   * Lifts the restriction under a key: a row of its own at the next
   * generation, which a stale copy of the cap cannot outrank.
   *
   * @param key - from `restrictionKey()`
   * @param now - the instant, in milliseconds
   * @returns whether a live restriction was there
   */
  static liftRestriction(key: string, now: number): boolean {
    log.debug('Entering CaStore.liftRestriction().');
    const held = restrictions.get(key);
    if (!held || held.cleared) {
      log.debug('Leaving CaStore.liftRestriction(). None.');
      return false;
    }
    restrictions.set(key, { cleared: true, gen: num(held.gen) + 1, at: now });
    log.debug('Leaving CaStore.liftRestriction().');
    return true;
  }

  /**
   * Lifts every live restriction a test accepts.
   *
   * @param which - `(key, row) => boolean`
   * @param now - the instant, in milliseconds
   * @returns how many were lifted
   */
  static liftWhere(which: (key: string, row: Json) => boolean,
                   now: number): number {
    log.debug('Entering CaStore.liftWhere().');
    const keys: string[] = [];
    restrictions.forEach(function (value: Json, key: string) {
      if (value && !value.cleared && which(key, value)) {
        keys.push(key);
      }
    });
    keys.forEach(function (key) {
      CaStore.liftRestriction(key, now);
    });
    log.debug('Leaving CaStore.liftWhere(). ' + keys.length);
    return keys.length;
  }

  /**
   * The sweep: drops signal rows with nothing in force, lifted
   * restrictions kept long enough, history past its retention or past
   * the cap, and lifts restrictions whose policies changed.
   *
   * @param now - the instant, in milliseconds
   * @param ttlMs - how long a signal is in force
   * @param valid - `(row) => boolean`, whether a restriction still stands
   * @returns what was dropped, by store
   */
  static sweep(now: number, ttlMs: number,
               valid: (row: Json) => boolean): Json {
    log.debug('Entering CaStore.sweep().');
    const dropSignals: string[] = [];
    signals.forEach(function (value: Json, key: string) {
      if (!CaStore.liveTypes(value, now, ttlMs).length &&
          now - signalRow(value).changedAt > ttlMs) {
        dropSignals.push(key);
      }
    });
    dropSignals.forEach(function (key) {
      signals.delete(key);
    });
    const dropRestrictions: string[] = [];
    const liftRestrictions: string[] = [];
    restrictions.forEach(function (value: Json, key: string) {
      if (!value) {
        return;
      }
      if (value.cleared) {
        if (now - num(value.at) > P.CLEARED_KEPT_MS) {
          dropRestrictions.push(key);
        }
      } else if (!valid(value)) {
        liftRestrictions.push(key);
      }
    });
    dropRestrictions.forEach(function (key) {
      restrictions.delete(key);
    });
    liftRestrictions.forEach(function (key) {
      CaStore.liftRestriction(key, now);
    });
    const rows: Json[] = [];
    const dropHistory: string[] = [];
    history.forEach(function (value: Json, key: string) {
      if (!value || num(value.expiresAtMs) <= now) {
        dropHistory.push(key);
      } else {
        rows.push({ key: key, at: num(value.atMs) });
      }
    });
    rows.sort(function (a, b) {
      return b.at - a.at;
    }).slice(P.HISTORY_CAP).forEach(function (one) {
      dropHistory.push(one.key);
    });
    dropHistory.forEach(function (key) {
      history.delete(key);
    });
    const out = {
      signals: dropSignals.length,
      restrictions: dropRestrictions.length + liftRestrictions.length,
      history: dropHistory.length
    };
    log.debug('Leaving CaStore.sweep(). ' + JSON.stringify(out));
    return out;
  }

  /**
   * Drops every row of the four stores in the ambient realm. The tests
   * call it between cases. It is not a management operation.
   */
  static reset(): void {
    log.debug('Entering CaStore.reset().');
    policies.clear();
    history.clear();
    signals.clear();
    restrictions.clear();
    log.debug('Leaving CaStore.reset().');
  }

  private static liveTypes(row: Json, now: number, ttlMs: number): string[] {
    log.debug('Entering CaStore.liveTypes().');
    const held = signalRow(row);
    const live = Object.keys(held.types).filter(function (type) {
      const one = held.types[type];
      return one.epoch >= held.epoch && now - one.at < ttlMs;
    }).sort();
    log.debug('Leaving CaStore.liveTypes(). ' + live.length);
    return live;
  }

  private static historyKey(): string {
    log.debug('Entering CaStore.historyKey().');
    const raw = helpers.randomId(P.HISTORY_KEY_BYTES);
    let key = raw;
    try {
      key = require('../common/cell_locator').stamp(raw);
    } catch (e) {
      // A process without the locator is a single cell: the random part
      // alone is the key.
      log.debug('Caught in CaStore.historyKey(): ' +
                ((e && (e as Error).message) || e));
      key = raw;
    }
    log.debug('Leaving CaStore.historyKey().');
    return key;
  }
}

export = CaStore;
