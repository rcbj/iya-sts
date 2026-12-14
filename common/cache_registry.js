// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cache_registry.js
//
// ===========================================================================
// THE CACHE REGISTRY: ONE PLACE WHERE EVERY CACHE THIS SERVICE HOLDS SAYS
// WHAT IT IS, HOW BIG IT IS, AND HOW OFTEN IT WAS USEFUL (#74, rule 3ap).
//
// TWO KINDS, and `docs/v1.2.0/caches.md` is the list of both — a store it names
// is a store registered here, and the page is how an operator checks the
// document against the running process:
//
//   * `cache` — something held in memory that could be REBUILT from
//     somewhere else (a fetch, a parse, the directory, the key store) and is
//     consulted before rebuilding. A hit is a lookup answered from it.
//   * `replay` — a store that makes a one-time value work once: used
//     assertions, authenticators, DPoP proofs, nonces, redeemed codes. Its
//     entries CANNOT be rebuilt, which is why it is a kind of its own rather
//     than a cache with a flag: a hit there is a value found already held —
//     for a replay history a replay REFUSED, for a nonce store a nonce
//     honoured — and each descriptor says which in `hitMeaning`.
//
// Registers that are the RECORD of something — sessions, tokens, the audit
// log, consent, the directory — are neither, and are not registered.
//
// There was no shared cache class before this file, and the caches it was
// written for are still not one. Each stays the `Map`, `realms.map()` or
// `realms.keyed()` it was, in the module that owns it, and DESCRIBES itself
// here once, beside its declaration. (`common/bounded_lru.ts`, #349, is the
// one class since: for a cache whose victim is the entry least recently READ,
// which `makeRoom()` below does not do. It registers through the same door.)
//
//   * `register(descriptor)` — a name, a title, a description, the owning
//     file, a scope (`process` or `realm`), a `maxEntries()`, a `lifetime()`
//     sentence, and an `entries()` that answers the rows held NOW, each
//     `{ realm, key, validUntil, valid, basis }`. The functions are called
//     when the page is drawn and never before, so a descriptor costs nothing
//     on a request.
//   * `maxEntries()` IS A FINITE NUMBER, ALWAYS (2026-09-18). It was allowed
//     to answer `null` for "unbounded", and twenty-four stores did — so the
//     page said *unbounded* two dozen times about a service meant to run for
//     months. Every store has a bound now, of one of two kinds, and the
//     descriptor's `bound` member says which in a sentence:
//       - ENFORCED: the owner makes room before it inserts, through
//         `makeRoom()` below, and either drops the oldest entry or refuses
//         the insert — which one is the owner's call and is argued there
//         (a store that decides a REPLAY refuses, because forgetting a live
//         entry reopens the replay; a store of things this service handed
//         out, or could rebuild, drops the oldest).
//       - STRUCTURAL: the store cannot outgrow something else that is
//         bounded — one key set per realm, one index per realm over a
//         directory `ldap.maxEntries` caps, one row per setting that names a
//         file. Nothing is evicted because nothing can grow.
//     A descriptor answering anything but a finite number is shown with the
//     problem `STS-CORE-0096`, and `tests/cache_registry.js` fails on it.
//   * FOR A `realm` SCOPE THE BOUND IS PER REALM. `size` counts every
//     realm's rows; `largestRealm` is the one partition to compare with the
//     bound, and the page draws both.
//   * `counter(name)` — `{ hit(), miss(), evicted(n), refused() }`, called
//     at the ONE place each cache is looked up (and, for the last two, by
//     `makeRoom()`). Two integers per cache, process-wide, cumulative
//     since the process started. A store whose lookup sits in a Kerberos
//     module this repository did not edit until #1280 registers with
//     `counted: false`, and that arrangement stands. Those modules are this
//     service's own now and are not re-synced. The page says "not counted"
//     rather than a ratio of nothing.
//
// **A ROW NEVER CARRIES A VALUE.** `entries()` answers a key and how long it
// has left, and `rowsOf()` below copies only the five named members, so a
// descriptor that handed back a whole cached object — a decrypted key, a
// signed document — still could not put it on the page.
// `tests/cache_registry.js` holds that.
//
// **A LEAF (rule 3), AND JAVASCRIPT.** Several owners — `helpers.js`,
// `keystore.js`, `revocation_status.js`, `krb5_principals.js` — were in the
// parent project's Kerberos COPY closure and loaded there by plain node,
// which is why this file was written in JavaScript (an obligation until
// #1280; nothing is owed now, and it may be converted). It requires nothing
// of this service but `config` (for the logger, as `client_address.js`
// does), so it can close no cycle.
//
// **THE FIGURES ARE THE ANSWERING PROCESS'S.** A request worker and a cluster
// node each hold caches of their own; nothing here is coordinated, because a
// cache is exactly the thing a store is not (root CLAUDE.md, *One front
// process*). The page says so. What crosses to another node is `snapshot()`
// below — sizes and counters, never a row — which `cluster/cluster.js` puts
// on the node's membership row (2026-09-18).
// ===========================================================================

const bunyan = require('bunyan');
const config = require('./config');
// The one place this service hashes (#453). A leaf over `config`, so this
// require cannot close a cycle.
const stsCrypto = require('./crypto');
const errorCodes = require('./error_codes');
// This thread's identity (#364); see common/worker_channel.ts.
const WorkerChannel = require('./worker_channel');

const log = bunyan.createLogger({ name: 'sts-cache-registry' });
config.registerLogger(log);

/**
 * The scopes a cache may declare: `process` or `realm`.
 */
const SCOPES = ['process', 'realm'];
/**
 * The kinds a store may declare: `cache` (rebuildable) or `replay` (a
 * one-time-value history).
 */
const KINDS = ['cache', 'replay'];

/**
 * What a descriptor that leaves `hitMeaning` or `notCountedWhy` out is said
 * to mean (#543: one copy, which `summaryOf()` reads and `prose()` hands to
 * the translators).
 */
const DEFAULTS = Object.freeze({
  hitMeaning: 'a lookup answered from the cache',
  notCountedWhy: 'the lookup is in a file this repository does not edit'
});

/** @type {Map<string, any>} */
const descriptors = new Map();

/**
 * @type {Map<string, {hits: number, misses: number, evictions: number,
 *   refusals: number}>}
 */
const counts = new Map();

function countsFor(name) {
  log.debug("Entering countsFor().");
  if (!counts.has(name)) {
    counts.set(name, { hits: 0, misses: 0, evictions: 0, refusals: 0 });
  }
  log.debug("Leaving countsFor().");
  return counts.get(name);
}

// A descriptor is checked WHOLE when it is registered, for the reason rule 3e
// gives for a slot: one registered with half its members draws a row that
// looks right and fails when its drill-down is opened.
/**
 * Registers a cache or replay store's descriptor, replacing any earlier one of
 * the same name.
 *
 * @param descriptor - the store's `name`, `title`, `description`, `owner`,
 *   `scope`, `kind`, `maxEntries()`, `lifetime()`, `entries()`, and optionally
 *   `eject()`, `bound`, `settings`, `hitMeaning`, `persisted`, `counted`
 *   and `sentences` (the templates a computed member is filled from, for
 *   the translators — see `prose()`)
 * @returns the store's counter, as `counter()` answers
 * @throws an Error tagged STS-CORE-0094 when a required member is missing
 */
function register(descriptor) {
  log.debug("Entering register().");
  const d = descriptor || {};
  const missing = ['name', 'title', 'description', 'owner']
    .filter(function (k) {
      return typeof d[k] !== 'string' || !d[k];
    })
    .concat(['maxEntries', 'lifetime', 'entries'].filter(function (k) {
      return typeof d[k] !== 'function';
    }));
  if (SCOPES.indexOf(d.scope) < 0) {
    missing.push('scope');
  }
  if (d.kind !== undefined && KINDS.indexOf(d.kind) < 0) {
    missing.push('kind');
  }
  if (d.eject !== undefined && typeof d.eject !== 'function') {
    missing.push('eject as a function');
  }
  if (missing.length) {
    log.debug("Leaving register(). Incomplete.");
    throw new Error(errorCodes.tag('STS-CORE-0094') +
                    'A cache descriptor (' + String(d.name) +
                    ') is missing: ' + missing.join(', ') + '.');
  }
  // A second registration of the same name REPLACES the first: a test that
  // reloads a module, or a module whose instance the composition root
  // rebuilds, must not leave two rows for one cache.
  descriptors.set(d.name, d);
  countsFor(d.name);
  log.debug("Leaving register().");
  return counter(d.name);
}

// Hot path: called on every lookup of every registered cache, so no
// Entering/Leaving pair here — it would drown the log with two lines per
// cached read.
/**
 * Returns the counter an owner calls at its one lookup and when its bound acts.
 *
 * @param name - the store's name
 * @returns `hit()`, `miss()`, `evicted(n)` and `refused()`
 */
function counter(name) {
  const c = countsFor(name);
  return {
    hit: function () {
      c.hits += 1;
    },
    miss: function () {
      c.misses += 1;
    },
    evicted: function (n) {
      c.evictions += Math.max(0, Number(n) || 0);
    },
    refused: function () {
      c.refusals += 1;
    }
  };
}

// ---------------------------------------------------------------------------
// MAKING ROOM BEFORE AN INSERT (2026-09-18) — the one way an owner enforces
// its bound, so every enforced bound on the page behaves the same way.
//
// Called before a NEW key is set (an update of a key already held needs no
// room). `store` is a Map, or a `realms.map()` (whose methods act on the
// ambient realm's partition, which is what a per-realm bound means), and
// `max` the bound. In order:
//
//   1. `options.expired(value, key)`, when given, drops what is already past
//      its deadline. Owners that already prune on the same path pass nothing.
//   2. Below the bound: room, nothing else happens.
//   3. At the bound, `options.policy`:
//        * 'evict-oldest' (the default) — the entry INSERTED first goes (a
//          Map iterates in insertion order), repeatedly, until there is room.
//          Returns `{ ok: true, evicted: n }`.
//        * 'refuse' — nothing is dropped and `{ ok: false }` is returned; the
//          owner refuses the request in its own protocol's words.
//
// `options.counter`, the object `register()` returned, has the eviction or
// the refusal added to the figures the page draws. A refusal is also LOGGED,
// once per store per minute at most — a full replay store refusing traffic is
// a state an operator has to hear about, and a line per refused request is
// the flood `no per-event failure logs` forbids.
// ---------------------------------------------------------------------------
/** @type {Map<string, number>} */
const lastRefusalLog = new Map();

// Hot path: called before every insert into a bounded store, so no
// Entering/Leaving pair — it would add two log lines per cached write.
/**
 * Makes room in a bounded store before a new key is inserted.
 *
 * Drops expired entries when `options.expired` is given; at the bound, either
 * evicts the oldest inserted entries (the default) or, with `policy: 'refuse'`,
 * drops nothing and logs the refusal at most once a minute.
 *
 * @param store - a Map or a `realms.map()` store
 * @param max - the bound
 * @param options - `expired(value, key)`, `policy`, `counter`, `name` and
 *   `setting`
 * @returns `ok` (false only when refused) and the number evicted
 */
function makeRoom(store, max, options) {
  const o = options || {};
  const limit = Number(max);
  if (typeof o.expired === 'function' && store.size >= limit) {
    const stale = [];
    store.forEach(function (value, key) {
      if (o.expired(value, key)) {
        stale.push(key);
      }
    });
    stale.forEach(function (key) {
      store.delete(key);
    });
  }
  if (!(isFinite(limit) && limit > 0) || store.size < limit) {
    return { ok: true, evicted: 0 };
  }
  if (o.policy === 'refuse') {
    if (o.counter && typeof o.counter.refused === 'function') {
      o.counter.refused();
    }
    const name = String(o.name || 'a bounded store');
    const now = Date.now();
    if (!(now - (lastRefusalLog.get(name) || 0) < 60000)) {
      lastRefusalLog.set(name, now);
      log.warn(errorCodes.tag('STS-CORE-0097') + 'Cache ' + name + ' is ' +
               'full (' + store.size + ' of ' + limit + ' live entries) and ' +
               'refuses new ones rather than forgetting a live one. ' +
               (o.setting ? 'Raise ' + o.setting + ' if this load is ' +
                'legitimate. ' : '') + 'Logged at most once a minute.');
    }
    return { ok: false, evicted: 0 };
  }
  let evicted = 0;
  while (store.size >= limit) {
    const first = store.keys().next();
    if (first.done) {
      break;
    }
    store.delete(first.value);
    evicted += 1;
  }
  if (evicted && o.counter && typeof o.counter.evicted === 'function') {
    o.counter.evicted(evicted);
  }
  return { ok: true, evicted: evicted };
}

/**
 * Lists the registered stores' names, sorted.
 *
 * @returns the names
 */
function names() {
  log.debug("Entering names().");
  log.debug("Leaving names().");
  return Array.from(descriptors.keys()).sort();
}

/**
 * Says whether a store of that name is registered.
 *
 * @param name - the store's name
 * @returns true when registered
 */
function has(name) {
  log.debug("Entering has().");
  log.debug("Leaving has().");
  return descriptors.has(String(name));
}

// The five members a row may carry, and nothing else (see the header).
function rowsOf(d, now) {
  log.debug("Entering rowsOf().");
  let raw;
  try {
    raw = d.entries(now) || [];
  } catch (e) {
    // A descriptor that throws must not take the page with it; the page
    // shows the cache with no rows and says why.
    log.debug("Caught in rowsOf(): " + ((e && e.message) || e));
    log.error(errorCodes.tag('STS-CORE-0095') + 'Cache ' + d.name +
              ' could not list its entries: ' + ((e && e.message) || e));
    log.debug("Leaving rowsOf(). The descriptor threw.");
    return { rows: [], problem: String((e && e.message) || e) };
  }
  const rows = raw.map(function (r) {
    const until = typeof r.validUntil === 'number' &&
      isFinite(r.validUntil) ? r.validUntil : null;
    const valid = typeof r.valid === 'boolean'
      ? r.valid
      : (until === null || until > now);
    return {
      realm: r.realm === undefined || r.realm === null
        ? null : String(r.realm),
      key: String(r.key),
      validUntil: until,
      valid: valid,
      basis: r.basis ? String(r.basis) : (until === null
        ? 'no expiry' : 'time')
    };
  });
  log.debug("Leaving rowsOf().");
  return { rows: rows, problem: null };
}

function numberOrNull(f) {
  log.debug("Entering numberOrNull().");
  let v = null;
  try {
    v = f();
  } catch (e) {
    log.debug("Caught in numberOrNull(): " + ((e && e.message) || e));
    v = null;
  }
  log.debug("Leaving numberOrNull().");
  return typeof v === 'number' && isFinite(v) ? v : null;
}

function textOf(f) {
  log.debug("Entering textOf().");
  let v = '';
  try {
    v = f();
  } catch (e) {
    log.debug("Caught in textOf(): " + ((e && e.message) || e));
    v = '';
  }
  log.debug("Leaving textOf().");
  return String(v || '');
}

// The rows of the fullest realm, for a per-realm bound (see the header).
function largestRealmOf(rows) {
  log.debug("Entering largestRealmOf().");
  const per = new Map();
  rows.forEach(function (r) {
    const id = r.realm === null ? '' : r.realm;
    per.set(id, (per.get(id) || 0) + 1);
  });
  let most = 0;
  per.forEach(function (n) {
    most = Math.max(most, n);
  });
  log.debug("Leaving largestRealmOf().");
  return most;
}

function summaryOf(d, held) {
  log.debug("Entering summaryOf().");
  const c = countsFor(d.name);
  const lookups = c.hits + c.misses;
  const valid = held.rows.filter(function (r) {
    return r.valid;
  }).length;
  const max = numberOrNull(d.maxEntries);
  let problem = held.problem;
  if (max === null) {
    // Every store has a bound (see the header). One that reports none is a
    // regression, shown on its row rather than drawn as "unbounded".
    log.error(errorCodes.tag('STS-CORE-0096') + 'Cache ' + d.name +
              ' reports no bound: its maxEntries() answered no finite ' +
              'number.');
    problem = (problem ? problem + ' ' : '') + 'It reports no bound ' +
      '(STS-CORE-0096).';
  }
  const largest = d.scope === 'realm' ? largestRealmOf(held.rows)
    : held.rows.length;
  const out = {
    name: d.name,
    title: d.title,
    description: d.description,
    owner: d.owner,
    scope: d.scope,
    kind: d.kind || 'cache',
    persisted: !!d.persisted,
    size: held.rows.length,
    largestRealm: largest,
    valid: valid,
    expired: held.rows.length - valid,
    maxEntries: max,
    bound: typeof d.bound === 'function' ? textOf(d.bound)
      : String(d.bound || ''),
    atBound: max !== null && largest >= max,
    lifetime: textOf(d.lifetime),
    settings: Array.isArray(d.settings) ? d.settings.slice() : [],
    counted: d.counted !== false,
    notCountedWhy: d.counted === false
      ? String(d.notCountedWhy || DEFAULTS.notCountedWhy) : '',
    hitMeaning: String(d.hitMeaning || DEFAULTS.hitMeaning),
    hits: d.counted === false ? null : c.hits,
    misses: d.counted === false ? null : c.misses,
    hitRatio: d.counted === false || !lookups ? null : c.hits / lookups,
    evictions: c.evictions,
    refusals: c.refusals,
    problem: problem
  };
  log.debug("Leaving summaryOf().");
  return out;
}

// Every cache, summarised. `now` is a parameter so a test can hold the clock.
/**
 * Summarises every registered store: size, validity, bound, lifetime and
 * counters.
 *
 * @param now - the time to judge expiry against, in milliseconds; now when
 *   omitted
 * @returns one summary per store, in name order
 */
function report(now) {
  log.debug("Entering report().");
  const at = typeof now === 'number' ? now : Date.now();
  const out = names().map(function (n) {
    const d = descriptors.get(n);
    return summaryOf(d, rowsOf(d, at));
  });
  log.debug("Leaving report().");
  return out;
}

// THE COMPACT FORM ANOTHER CLUSTER NODE READS (2026-09-18). `cluster.js`
// puts it in this node's membership row, which is the only channel between
// nodes (`cluster/CLAUDE.md`), so it is small on purpose: per store the name,
// the size, the fullest realm, the valid count, the bound and the four
// counters — about sixty bytes a store and nothing that grows with the store.
// Titles, descriptions and rows stay here; the page takes those from its own
// registry, which lists the same stores on every node of one build.
//
// **IT COUNTS, IT DOES NOT LIST (#704).** It was `report()` cut down: every
// row of every store built as an object — a SHA-256 for every key that is a
// credential (`digestKey()`) — only for the rows to be counted and dropped,
// every 30 s in every front process (`cluster.cache-report`). A store whose
// ejector the two helpers below built is now TALLIED instead (`tallyOf()`):
// its size and its fullest realm are the Maps' own `size`, kept by the Map
// and read, never recomputed; its valid count is one walk with the owner's
// own expiry test and no allocation. A store that declares `tally(now)`
// answers for itself; any other is still listed, as before. The valid count
// of a tallied store is therefore "not yet past the owner's ejection test",
// where a listed store's is its rows' `valid` — the same thing for every
// store the helpers serve, since the ejector is the reader's own test.
//
// `snapshotAsync()` is what the job calls: the same answer, with a turn of
// the event loop between stores and every TALLY_SLICE entries inside one,
// so a request on the process that reports waits for one slice, never for
// every store at once. `snapshot()` stays synchronous for the join, which
// takes the first one before the first heartbeat, when the stores are empty.
/**
 * Returns the compact form of `report()` another cluster node reads: per store
 * the name, sizes, bound and counters, never a row.
 *
 * @param now - the time in milliseconds; now when omitted
 * @returns the time, this process's pid and one array per store
 */
function snapshot(now) {
  log.debug("Entering snapshot().");
  const at = typeof now === 'number' ? now : Date.now();
  const out = names().map(function (n) {
    return snapshotRowOf(descriptors.get(n), tallyOf(descriptors.get(n), at),
                         at);
  });
  log.debug("Leaving snapshot().");
  return { at: at, pid: WorkerChannel.processTag(), caches: out };
}

/**
 * `snapshot()`, yielding to the event loop between stores and every
 * TALLY_SLICE entries within one (#704); what `cluster.cache-report` runs.
 *
 * @param now - the time in milliseconds; now when omitted
 * @returns a promise of what `snapshot()` answers
 */
async function snapshotAsync(now) {
  log.debug("Entering snapshotAsync().");
  const at = typeof now === 'number' ? now : Date.now();
  const out = [];
  for (const n of names()) {
    const d = descriptors.get(n);
    if (!d) {
      continue;
    }
    const counted = await tallyOfAsync(d, at);
    out.push(snapshotRowOf(d, counted, at));
    await nextTurn();
  }
  log.debug("Leaving snapshotAsync(). " + out.length + " store(s).");
  return { at: at, pid: WorkerChannel.processTag(), caches: out };
}

// One store's snapshot array, from a tally when there is one and from its
// listed rows otherwise.
function snapshotRowOf(d, counted, at) {
  log.debug("Entering snapshotRowOf().");
  const c = countsFor(d.name);
  let size;
  let largest;
  let valid;
  if (counted) {
    size = counted.size;
    largest = d.scope === 'realm' ? counted.largestRealm : counted.size;
    valid = counted.valid;
  } else {
    const held = rowsOf(d, at);
    size = held.rows.length;
    largest = d.scope === 'realm' ? largestRealmOf(held.rows) : size;
    valid = held.rows.filter(function (r) {
      return r.valid;
    }).length;
  }
  const uncounted = d.counted === false;
  log.debug("Leaving snapshotRowOf().");
  return [d.name, size, largest, valid, numberOrNull(d.maxEntries),
          uncounted ? null : c.hits, uncounted ? null : c.misses,
          c.evictions, c.refusals];
}

// ---------------------------------------------------------------------------
// TALLIES (#704): what a store holds, COUNTED rather than listed. A store's
// own `tally(now)` when it declares one — `{ size, largestRealm, valid }` —
// and otherwise the plan its ejector carries when `mapEjector()` or
// `realmMapEjector()` built it: the Maps it walks and the owner's expiry
// test. Null when neither, and the caller lists the rows instead.
// ---------------------------------------------------------------------------
/** Entries walked between two turns of the event loop (#704). */
const CommonProperties = require('./properties');
const TALLY_SLICE = CommonProperties.TALLY_SLICE;

function nextTurn() {
  log.debug("Entering nextTurn().");
  log.debug("Leaving nextTurn().");
  return new Promise(function (resolve) {
    setImmediate(resolve);
  });
}

// A declared tally, checked; null when it is absent or answers nonsense.
function declaredTallyOf(d, at) {
  log.debug("Entering declaredTallyOf().");
  if (typeof d.tally !== 'function') {
    log.debug("Leaving declaredTallyOf(). None declared.");
    return null;
  }
  let t = null;
  try {
    t = d.tally(at);
  } catch (e) {
    log.debug("Caught in declaredTallyOf(): " + ((e && e.message) || e));
    t = null;
  }
  const ok = t && [t.size, t.largestRealm, t.valid].every(function (v) {
    return typeof v === 'number' && isFinite(v) && v >= 0;
  });
  log.debug("Leaving declaredTallyOf(). " + (ok ? 'Counted.' : 'Unusable.'));
  return ok ? { size: t.size, largestRealm: t.largestRealm, valid: t.valid }
            : null;
}

// The plan a helper-built ejector carries, or null.
function planOf(d) {
  log.debug("Entering planOf().");
  const plan = typeof d.eject === 'function' ? d.eject.plan : null;
  log.debug("Leaving planOf().");
  return plan && typeof plan.parts === 'function' &&
    typeof plan.expired === 'function' ? plan : null;
}

// Sizes from the Maps' own `size`: the store's total and its fullest
// partition.
function sizesOf(parts) {
  log.debug("Entering sizesOf().");
  let size = 0;
  let largest = 0;
  parts.forEach(function (p) {
    size += p.map.size;
    largest = Math.max(largest, p.map.size);
  });
  log.debug("Leaving sizesOf().");
  return { size: size, largestRealm: largest };
}

/**
 * Counts a store without listing it, synchronously: its declared tally, or
 * its helper-built ejector's plan; null when it has neither.
 *
 * @param d - the descriptor
 * @param at - the time in milliseconds
 * @returns `{ size, largestRealm, valid }`, or null
 */
function tallyOf(d, at) {
  log.debug("Entering tallyOf().");
  const declared = declaredTallyOf(d, at);
  const plan = declared ? null : planOf(d);
  if (declared || !plan) {
    log.debug("Leaving tallyOf().");
    return declared;
  }
  let expired = 0;
  let parts = [];
  try {
    parts = plan.parts();
    parts.forEach(function (p) {
      plan.within(p, function () {
        p.map.forEach(function (value, key) {
          if (plan.expired(value, key, at)) {
            expired += 1;
          }
        });
      });
    });
  } catch (e) {
    log.debug("Caught in tallyOf(): " + ((e && e.message) || e));
    log.debug("Leaving tallyOf(). The plan threw; listed instead.");
    return null;
  }
  const sizes = sizesOf(parts);
  log.debug("Leaving tallyOf().");
  return { size: sizes.size, largestRealm: sizes.largestRealm,
           valid: Math.max(0, sizes.size - expired) };
}

/**
 * `tallyOf()`, yielding every TALLY_SLICE entries.
 *
 * @param d - the descriptor
 * @param at - the time in milliseconds
 * @returns a promise of `{ size, largestRealm, valid }`, or of null
 */
async function tallyOfAsync(d, at) {
  log.debug("Entering tallyOfAsync().");
  const declared = declaredTallyOf(d, at);
  const plan = declared ? null : planOf(d);
  if (declared || !plan) {
    log.debug("Leaving tallyOfAsync().");
    return declared;
  }
  let expired = 0;
  let parts = [];
  try {
    parts = plan.parts();
    for (const p of parts) {
      await slicedWalk(plan, p, function (value, key) {
        if (plan.expired(value, key, at)) {
          expired += 1;
        }
      });
    }
  } catch (e) {
    log.debug("Caught in tallyOfAsync(): " + ((e && e.message) || e));
    log.debug("Leaving tallyOfAsync(). The plan threw; listed instead.");
    return null;
  }
  const sizes = sizesOf(parts);
  log.debug("Leaving tallyOfAsync().");
  return { size: sizes.size, largestRealm: sizes.largestRealm,
           valid: Math.max(0, sizes.size - expired) };
}

// Walks one part of a plan TALLY_SLICE entries at a time, each slice inside
// the part's realm, a turn of the event loop between slices. A Map's
// iterator survives the writes other code makes during those turns: an entry
// deleted before it is reached is not visited, one added is visited at the
// end, and deleting the entry just visited — what the ejector does — is
// safe. `visit` answering true deletes that entry through the part's own Map,
// so a persisted store journals the deletion.
async function slicedWalk(plan, part, visit) {
  log.debug("Entering slicedWalk().");
  const it = part.map.entries();
  let deleted = 0;
  let done = false;
  while (!done) {
    plan.within(part, function () {
      for (let i = 0; i < TALLY_SLICE; i++) {
        const step = it.next();
        if (step.done) {
          done = true;
          return;
        }
        if (visit(step.value[1], step.value[0]) === true) {
          part.map.delete(step.value[0]);
          deleted += 1;
        }
      }
    });
    if (!done) {
      await nextTurn();
    }
  }
  log.debug("Leaving slicedWalk(). " + deleted + " deleted.");
  return deleted;
}

// The reverse of `snapshot()`'s rows, for the page.
/**
 * Turns one of `snapshot()`'s arrays back into named members.
 *
 * @param row - the array
 * @returns the name, sizes, bound and counters
 */
function unpackSnapshotRow(row) {
  log.debug("Entering unpackSnapshotRow().");
  const r = Array.isArray(row) ? row : [];
  const num = function (v) {
    return typeof v === 'number' && isFinite(v) ? v : null;
  };
  log.debug("Leaving unpackSnapshotRow().");
  return { name: String(r[0] || ''), size: num(r[1]) || 0,
           largestRealm: num(r[2]) || 0, valid: num(r[3]) || 0,
           maxEntries: num(r[4]), hits: num(r[5]), misses: num(r[6]),
           evictions: num(r[7]) || 0, refusals: num(r[8]) || 0 };
}

// One cache: its summary and every row it holds now, oldest deadline first
// (rows with no deadline last), so the rows about to go are on page one.
/**
 * Returns one store's summary and every row it holds now, soonest deadline
 * first.
 *
 * Rows carry a key and its validity, never a value.
 *
 * @param name - the store's name
 * @param now - the time in milliseconds; now when omitted
 * @returns the summary and rows, or null when no such store is registered
 */
function detail(name, now) {
  log.debug("Entering detail().");
  const at = typeof now === 'number' ? now : Date.now();
  const d = descriptors.get(String(name));
  if (!d) {
    log.debug("Leaving detail(). Unknown.");
    return null;
  }
  const held = rowsOf(d, at);
  const rows = held.rows.slice().sort(function (a, b) {
    const x = a.validUntil === null ? Infinity : a.validUntil;
    const y = b.validUntil === null ? Infinity : b.validUntil;
    if (x !== y) {
      return x < y ? -1 : 1;
    }
    return (a.realm || '').localeCompare(b.realm || '') ||
      a.key.localeCompare(b.key);
  });
  log.debug("Leaving detail().");
  return { summary: summaryOf(d, held), rows: rows };
}

// For tests only: drop one cache's descriptor and counts.
/**
 * Drops one store's descriptor and counts; for tests only.
 *
 * @param name - the store's name
 * @returns true when a descriptor was removed
 */
function forget(name) {
  log.debug("Entering forget().");
  const gone = descriptors.delete(String(name));
  counts.delete(String(name));
  log.debug("Leaving forget().");
  return gone;
}

// For tests only: zero the counters, keep the descriptors.
/**
 * Zeroes every store's counters and keeps the descriptors; for tests only.
 */
function resetCounts() {
  log.debug("Entering resetCounts().");
  counts.forEach(function (c) {
    c.hits = 0;
    c.misses = 0;
    c.evictions = 0;
    c.refusals = 0;
  });
  log.debug("Leaving resetCounts().");
}

// A key clipped for display. A cache key can be a whole claims document or a
// URL with a long query; the page shows the front and the length.
/**
 * Clips a key for display, keeping its front and stating its length.
 *
 * @param text - the key
 * @param max - the most characters shown; 160 when omitted
 * @returns the key, clipped
 */
function clipKey(text, max) {
  log.debug("Entering clipKey().");
  const s = String(text);
  const limit = max || 160;
  log.debug("Leaving clipKey().");
  return s.length <= limit
    ? s
    : s.slice(0, limit) + '… (' + s.length + ' characters)';
}

// The rows of a per-realm Map (`realms.map()`), every realm's partition.
// `ids` is the realm ids to walk and `mapOf(id)` one realm's Map — passed in,
// because this file requires `realms.js` no more than anything else here.
// `rowOf(value, key)` answers one row's other members.
/**
 * Lists the rows of a per-realm store across every realm given.
 *
 * @param ids - the realm ids to walk
 * @param mapOf - returns one realm's Map
 * @param rowOf - returns a row's other members from a value and key
 * @returns the rows, each with its `realm`
 */
function realmRows(ids, mapOf, rowOf) {
  log.debug("Entering realmRows().");
  const out = [];
  ids.forEach(function (id) {
    const held = mapOf(id);
    if (!held) {
      return;
    }
    held.forEach(function (value, key) {
      out.push(Object.assign({ realm: id }, rowOf(value, key)));
    });
  });
  log.debug("Leaving realmRows().");
  return out;
}

// A key that is itself a credential — a session id, a flow's state value, an
// authorization code — shown as the part before its first colon (a kind, where
// the owner uses one) and the first twelve hex characters of its SHA-256, so
// two rows can be told apart and neither can be used.
/**
 * Shows a key that is itself a credential as its kind prefix and the first
 * twelve hex characters of its SHA-256.
 *
 * @param text - the key
 * @returns the digested key
 */
function digestKey(text) {
  log.debug("Entering digestKey().");
  const s = String(text);
  const colon = s.indexOf(':');
  const kind = colon > 0 && colon <= 16 ? s.slice(0, colon + 1) : '';
  log.debug("Leaving digestKey().");
  return kind + 'sha256:' + stsCrypto.digest('sha256', s, 'hex')
    .slice(0, 12) + '…';
}

// The same for a `realms.map()` store, walked over every realm the owner's
// `realms` module lists. The owner passes its module in, for `realmRows()`'s
// reason.
/**
 * Lists the rows of a `realms.map()` store across every realm the realms module
 * lists.
 *
 * @param realmsModule - the owner's `realms` module
 * @param store - the `realms.map()` store
 * @param rowOf - returns a row's other members from a value and key
 * @returns the rows, each with its `realm`
 */
function realmMapRows(realmsModule, store, rowOf) {
  log.debug("Entering realmMapRows().");
  const ids = realmsModule.list().map(function (r) {
    return r.id;
  });
  log.debug("Leaving realmMapRows().");
  return realmRows(ids, function (id) {
    return store.realmMap(id);
  }, rowOf);
}

// ---------------------------------------------------------------------------
// EJECTING WHAT HAS EXPIRED (#49 P5, rcbj's directive of 2026-09-21: "cache
// and store clean-up is included"). A descriptor whose entries expire carries
// `eject(nowMs)`, which deletes them and answers how many; the scheduler job
// `caches.eject-expired` (`admin-ui/caches_admin.ts`) calls `ejectExpired()`
// in every process, because every process holds its own copy.
//
// **IT IS HOUSEKEEPING AND NEVER CORRECTNESS.** Every owner still refuses an
// expired entry where it READS it, whenever the job last ran, and still
// bounds its store where it INSERTS (`makeRoom()`); ejection only stops an
// idle store holding dead rows until its next lookup. So an ejector must
// delete nothing its reader would still honour, and an entry exactly at its
// boundary is left to the reader. The two helpers below take the owner's own
// expiry test, the same one its reader applies.
// ---------------------------------------------------------------------------
/**
 * Calls every registered store's `eject()`, deleting what has expired; run by
 * the `caches.eject-expired` scheduler job in every process.
 *
 * @param now - the time in milliseconds; now when omitted
 * @returns the total ejected, the count per store, and the stores whose ejector
 *   threw
 */
function ejectExpired(now) {
  log.debug("Entering ejectExpired().");
  const at = Number(now) || Date.now();
  const byCache = {};
  const failed = [];
  let total = 0;
  descriptors.forEach(function (d, name) {
    if (typeof d.eject !== 'function') {
      return;
    }
    let n = 0;
    try {
      n = Number(d.eject(at)) || 0;
    } catch (e) {
      log.debug("Caught in ejectExpired(): " + ((e && e.message) || e));
      failed.push(name + ': ' + ((e && e.message) || e));
      return;
    }
    if (n > 0) {
      byCache[name] = n;
      total += n;
      countsFor(name).evictions += n;
    }
  });
  log.debug("Leaving ejectExpired(). " + total + " ejected.");
  return { ejected: total, byCache: byCache, failed: failed };
}

// **AND IN SLICES (#704).** `ejectExpired()` walked every store in one turn
// of the event loop, every minute in every process — a request on that
// process waited for the whole walk. `ejectExpiredAsync()`, which the job
// runs, gives the loop a turn between stores and, for a store whose ejector
// `mapEjector()` or `realmMapEjector()` built, every TALLY_SLICE entries
// inside it, deleting as it goes (`slicedWalk()`). An ejector written by hand
// is still called whole, one store per turn. `ejectExpired()` stays, for a
// caller that wants the answer now.
/**
 * `ejectExpired()`, yielding to the event loop between stores and every
 * TALLY_SLICE entries within a helper-built ejector's store; run by the
 * `caches.eject-expired` scheduler job.
 *
 * @param now - the time in milliseconds; now when omitted
 * @returns a promise of what `ejectExpired()` answers
 */
async function ejectExpiredAsync(now) {
  log.debug("Entering ejectExpiredAsync().");
  const at = Number(now) || Date.now();
  const byCache = {};
  const failed = [];
  let total = 0;
  for (const name of Array.from(descriptors.keys())) {
    const d = descriptors.get(name);
    if (!d || typeof d.eject !== 'function') {
      continue;
    }
    const plan = planOf(d);
    let n = 0;
    try {
      if (plan) {
        for (const part of plan.parts()) {
          n += await slicedWalk(plan, part, function (value, key) {
            return plan.expired(value, key, at) === true;
          });
        }
      } else {
        n = Number(d.eject(at)) || 0;
      }
    } catch (e) {
      log.debug("Caught in ejectExpiredAsync(): " + ((e && e.message) || e));
      failed.push(name + ': ' + ((e && e.message) || e));
      await nextTurn();
      continue;
    }
    if (n > 0) {
      byCache[name] = n;
      total += n;
      countsFor(name).evictions += n;
    }
    await nextTurn();
  }
  log.debug("Leaving ejectExpiredAsync(). " + total + " ejected.");
  return { ejected: total, byCache: byCache, failed: failed };
}

// The names of the stores that eject, for the page and the test.
/**
 * Lists the stores that carry an ejector, sorted.
 *
 * @returns the names
 */
function ejecting() {
  log.debug("Entering ejecting().");
  const out = [];
  descriptors.forEach(function (d, name) {
    if (typeof d.eject === 'function') {
      out.push(name);
    }
  });
  log.debug("Leaving ejecting().");
  return out.sort();
}

// An `eject` for a plain Map: deletes each entry for which
// `expired(value, key, now)` is true. Collected first and deleted after, so
// the walk never sees a map it is changing.
/**
 * Builds an `eject` for a plain Map that deletes each entry the owner's expiry
 * test marks.
 *
 * @param map - the Map
 * @param expired - `(value, key, now)` answering true for an expired entry
 * @returns the ejector, answering how many it deleted
 */
function mapEjector(map, expired) {
  log.debug("Entering mapEjector().");
  log.debug("Leaving mapEjector().");
  const eject = function (now) {
    log.debug("Entering eject().");
    const gone = [];
    map.forEach(function (value, key) {
      if (expired(value, key, now)) {
        gone.push(key);
      }
    });
    gone.forEach(function (key) {
      map.delete(key);
    });
    log.debug("Leaving eject(). " + gone.length + ".");
    return gone.length;
  };
  // THE PLAN (#704): the Map and the test, so the registry can count the
  // store and eject from it in slices (`tallyOf()`, `slicedWalk()`).
  eject.plan = {
    parts: function () {
      log.debug("Entering parts().");
      log.debug("Leaving parts().");
      return [{ realm: null, map: map }];
    },
    expired: expired,
    within: function (part, fn) {
      log.debug("Entering within().");
      log.debug("Leaving within().");
      return fn();
    }
  };
  return eject;
}

// The same for a `realms.map()` store: every realm's partition, each deleted
// through the store's own map so a persisted store records the deletion, and
// each ASKED INSIDE ITS REALM (`realms.run()`), because an owner's lifetime is
// usually a setting and a setting is the realm's.
/**
 * Builds an `eject` for a `realms.map()` store, asking the expiry test inside
 * each realm.
 *
 * @param realmsModule - the owner's `realms` module
 * @param store - the `realms.map()` store
 * @param expired - `(value, key, now)` answering true for an expired entry
 * @returns the ejector, answering how many it deleted
 */
function realmMapEjector(realmsModule, store, expired) {
  log.debug("Entering realmMapEjector().");
  log.debug("Leaving realmMapEjector().");
  const eject = function (now) {
    log.debug("Entering eject().");
    let total = 0;
    realmsModule.list().forEach(function (r) {
      const map = store.realmMap(r.id);
      if (map) {
        total += realmsModule.run(r, function () {
          return mapEjector(map, expired)(now);
        });
      }
    });
    log.debug("Leaving eject(). " + total + ".");
    return total;
  };
  // THE PLAN (#704), as `mapEjector()`'s: a part per realm, each walked
  // inside its realm and deleted from through the store's own view.
  eject.plan = {
    parts: function () {
      log.debug("Entering parts().");
      const out = [];
      realmsModule.list().forEach(function (r) {
        const map = store.realmMap(r.id);
        if (map) {
          out.push({ realm: r, map: map });
        }
      });
      log.debug("Leaving parts(). " + out.length + ".");
      return out;
    },
    expired: expired,
    within: function (part, fn) {
      log.debug("Entering within().");
      log.debug("Leaving within().");
      return realmsModule.run(part.realm, fn);
    }
  };
  return eject;
}

// ---------------------------------------------------------------------------
// THE PAGE'S PROSE, FOR THE TRANSLATORS (#543 phase 2c). `GET
// /admin-api/caches` answers each store's descriptor members as they were
// registered, so the `caches` namespace's English is READ FROM THIS
// REGISTRY rather than kept in a table: the catalog extractor loads the
// whole protocol stack first, by which time every store has registered.
//
// What is harvested, per store: `title`, `description`, `hitMeaning`,
// `notCountedWhy`, a `bound` given as a string, and a `bound` or `lifetime`
// FUNCTION only when it returns nothing but string literals — which
// `literalOnly()` decides from the function's own source. A function that
// puts a setting's value, a count or a constant into its sentence answers a
// different string from one configuration to the next, so it is either
// filled from a template its owner declares in the descriptor's optional
// `sentences` member (harvested here as well), or left English.
//
// NOT harvested: a store's `name`, `owner` and `settings` (identifiers), a
// member that is the same text as some store's name (a `BoundedLru` with no
// title is titled by its name, and translating that string would translate
// the `name` beside it too), and `problem` — the text a descriptor threw,
// and the STS-CORE-0096 sentence appended to it, are failures, and errors
// stay English (#539).
// ---------------------------------------------------------------------------
/**
 * The `/admin-api` routes whose answers carry the caches namespace's prose
 * (#543).
 */
const PROSE_ROUTES = ['/admin-api/caches'];

// The source text of a function as a stream of tokens, each string literal
// replaced by `S` and each comment dropped, or null when it holds a template
// literal with a substitution (which is computed by definition).
function tokensOf(src) {
  log.debug("Entering tokensOf().");
  let out = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') {
      const end = src.indexOf('\n', i);
      i = end < 0 ? src.length : end;
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end < 0 ? src.length : end + 2;
      out += ' ';
    } else if (c === '\'' || c === '"' || c === '`') {
      let j = i + 1;
      while (j < src.length && src[j] !== c) {
        if (c === '`' && src[j] === '$' && src[j + 1] === '{') {
          log.debug("Leaving tokensOf(). A substitution.");
          return null;
        }
        j += src[j] === '\\' ? 2 : 1;
      }
      out += ' S ';
      i = j + 1;
    } else {
      out += c;
      i += 1;
    }
  }
  log.debug("Leaving tokensOf().");
  return out.replace(/\s+/g, ' ').trim();
}

// Whether a descriptor's function returns nothing but string literals (its
// sentence is the same in every configuration), judged from its source: a
// body of `return 'a' + 'b';`, after the Entering/Leaving lines a named
// function carries, or an arrow function answering such a sum.
function literalOnly(f) {
  log.debug("Entering literalOnly().");
  if (typeof f !== 'function') {
    log.debug("Leaving literalOnly(). Not a function.");
    return false;
  }
  let src = '';
  try {
    src = Function.prototype.toString.call(f);
  } catch (e) {
    log.debug("Caught in literalOnly(): " + ((e && e.message) || e));
    log.debug("Leaving literalOnly(). No source.");
    return false;
  }
  const arrowAt = src.indexOf('=>');
  const braceAt = src.indexOf('{');
  let body;
  if (arrowAt >= 0 && (braceAt < 0 || arrowAt < braceAt) &&
      src.slice(arrowAt + 2).trim()[0] !== '{') {
    body = 'return ' + src.slice(arrowAt + 2) + ';';
  } else {
    body = braceAt < 0 ? '' : src.slice(braceAt + 1, src.lastIndexOf('}'));
  }
  const tokens = tokensOf(body);
  const rest = tokens === null ? null : tokens
    .replace(/(?:[\w$]+\.)*debug ?\( ?S(?: ?\+ ?S)* ?\) ?;?/g, '')
    .trim();
  const yes = rest !== null && /^return S(?: ?\+ ?S)* ?;?$/.test(rest);
  log.debug("Leaving literalOnly(). " + yes);
  return yes;
}

/**
 * Extracts the caches namespace (#543 phase 2c) from the registry itself:
 * every registered store's prose members, the defaults, and the templates a
 * store declares in `sentences` for a member it computes. See the comment
 * above `PROSE_ROUTES` for what is left out and why.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // Lazily: this file is loaded by `helpers.js`, long before what
  // `server_prose.ts` requires, and by the parent project's Kerberos copy,
  // which has neither module and never calls this.
  const serverProse = require('./server_prose');
  const BoundedLru = require('./bounded_lru');
  const harvest = serverProse.harvest;
  const out = harvest('caches.registry.default', DEFAULTS,
                      Object.keys(DEFAULTS));
  // A store that kept a default says it in the default's words: held once,
  // under the default's own key, not again under each store's.
  const lru = BoundedLru.prose();
  const held = new Set(Object.keys(out).map(function (k) {
    return out[k];
  }).concat(Object.keys(lru).map(function (k) {
    return lru[k];
  })));
  const ids = new Set(names());
  names().forEach(function (name) {
    const d = descriptors.get(name);
    const one = {
      title: d.title,
      description: d.description,
      bound: typeof d.bound === 'function'
        ? (literalOnly(d.bound) ? textOf(d.bound) : null)
        : d.bound,
      lifetime: literalOnly(d.lifetime) ? textOf(d.lifetime) : null,
      hitMeaning: d.hitMeaning,
      notCountedWhy: d.counted === false ? d.notCountedWhy : null
    };
    Object.keys(one).forEach(function (member) {
      const v = one[member];
      if (typeof v !== 'string' || held.has(v) || ids.has(v)) {
        delete one[member];
      }
    });
    Object.assign(out, harvest('caches.store.' + name, one,
                               Object.keys(one)));
    if (d.sentences && typeof d.sentences === 'object') {
      Object.assign(out, harvest('caches.store.' + name + '.sentences',
                                 d.sentences, Object.keys(d.sentences)));
    }
  });
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * The cache registry: one place where every cache and replay store says what it
 * is, how big it is and how often it was useful (rule 3ap).
 *
 * A JavaScript leaf that `/admin/caches` and the cluster snapshot read. A row
 * never carries a value.
 *
 * @namespace
 */
module.exports = {
  register: register,
  makeRoom: makeRoom,
  snapshot: snapshot,
  unpackSnapshotRow: unpackSnapshotRow,
  digestKey: digestKey,
  realmMapRows: realmMapRows,
  realmRows: realmRows,
  ejectExpired: ejectExpired,
  ejectExpiredAsync: ejectExpiredAsync,
  snapshotAsync: snapshotAsync,
  tallyOf: tallyOf,
  TALLY_SLICE: TALLY_SLICE,
  ejecting: ejecting,
  mapEjector: mapEjector,
  realmMapEjector: realmMapEjector,
  counter: counter,
  names: names,
  has: has,
  report: report,
  detail: detail,
  resetCounts: resetCounts,
  forget: forget,
  clipKey: clipKey,
  SCOPES: SCOPES,
  KINDS: KINDS,
  DEFAULTS: DEFAULTS,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose
};
