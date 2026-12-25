// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: audit_store.js
// ---------------------------------------------------------------------------
// THE AUDIT LOG IN ITS OWN TABLE, APPEND-ONLY (#1616, ASVS 5.0.0 16.4.2).
//
// Until #1616 the audit ring was `realms.arr({ persist: 'audit.events' })`,
// sealed segments of 32 events in `sts_minted`, each rewritten in place on
// every push and deleted when it left the ring — so the role holding the
// service's database credential could rewrite or delete audit rows, and the
// keyed chain only said that it had. Now every event is ONE sealed row in
// `sts_audit`, where that role holds INSERT and SELECT and nothing else,
// and rows leave through the owner's two SECURITY DEFINER functions only
// (`postgres/schema.sql`, `mariadb/schema.sql`). rcbj's decisions are on the
// ticket; the four that shape this file:
//
//   * **SEALED PER ROW** under the realm's data key, label `minted-rows` —
//     the label the segments had, so the data-key class is unchanged.
//     `realm`, `origin`, `seq` and `at` are plain columns: retention and
//     ordering are the database's.
//   * **RETENTION IS A CLUSTER SCHEDULER JOB** (`audit.retain`) calling the
//     owner's function, which keeps at least 1000 rows whatever it is asked.
//     A realm's `audit.retentionDays` raises what it is asked to keep to
//     every event of that period (#3028): the job counts them first.
//     The reader caps what it shows at `audit.maxEvents`, so the log a page
//     draws is bounded between runs.
//   * **THE OLD SEGMENTS ARE COPIED IN AT THE FIRST START**, each event with
//     its chain checksums, and then removed (`audit.js`'s `migrateLegacy()`).
//     Idempotent, and asked at EVERY start of the front process: an INSERT
//     meeting its own row does nothing, so a node still on 1.1 during a
//     rolling upgrade has its segments copied at the next start.
//   * **A ROW IS NEVER RE-SEALED.** Data-key rotation re-seals `sts_minted`
//     with UPDATE; this table refuses that, so a retired data key is kept
//     while an audit row still names it (common/keystore.js) and goes when
//     retention has aged those rows out.
//
// WHEN IT IS ACTIVE: wherever minted state persists (`persistence_minted`'s
// `enabled()`), on a driver with the `audit*` methods, whose store holds the
// table. Elsewhere — memory, an LDIF store, a development process — the
// ring is the process's own, in memory, as it always was there.
//
// WRITES ARE BATCHED PER BURST: `append()` queues, and one INSERT a turn
// later carries every row queued since (a debounce, which the scheduler
// rule permits). A failed INSERT keeps the rows for the next, to a bound,
// and says so once per burst (STS-AUDIT-0018). `flush()` is also what a
// test or a stopping process awaits.
//
// A LIBRARY (rule 3): it registers no route. `persistence.js` hands it the
// driver, `common/service_state.ts` starts it after the minted restore, and
// `common/audit.js` writes and reads through it, requiring it lazily.
// ---------------------------------------------------------------------------

// A logger of this file's own, as every module of this directory has:
// `common/helpers.js` is not required from here, which would close a cycle
// through the persistence layer it loads.
const bunyan = require('bunyan');
const log = bunyan.createLogger({ name: 'sts-audit-store',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info' });
const errorCodes = require('../common/error_codes');

// The rows a failing store may hold for its next try, per process: past it
// the oldest are let go, counted, and said (STS-AUDIT-0018).
const PersistenceProperties = require('./properties');
const MAX_PENDING = PersistenceProperties.MAX_PENDING;

// The label the rows are sealed under: the segments', so the DEK class is
// the one they always used.
const LABEL = 'minted-rows';

// The handle the segments had in `sts_minted`, which the copy reads and
// then clears.
const LEGACY_HANDLE = 'audit.events';

let driver = null;
let probed = null;
let pending = [];
let flushing = null;
let scheduled = false;
let droppedPending = 0;
// A flush asked for once the keystore's encryption reservations land, for
// rows kept back because their seal was refused (ASVS 5.0.0 11.3.4): at
// most one waiting at a time.
let encryptionWait = null;
// Rows kept back for a refused seal since the last flush that wrote them
// all, for the one line that says so (no line per event).
let heldForSeal = 0;

/**
 * Hands over the open driver; a driver without the `audit*` methods (memory,
 * LDIF) leaves the store inactive.
 *
 * @param theDriver - the persistence driver, or null
 */
function setDriver(theDriver) {
  log.debug("Entering audit_store.setDriver().");
  driver = theDriver && typeof theDriver.auditInsert === 'function'
    ? theDriver : null;
  probed = null;
  log.debug("Leaving audit_store.setDriver(). " + !!driver);
}

/**
 * Whether events are written to `sts_audit` now.
 *
 * @returns true where minted state persists, on a driver and store that
 *   hold the table
 */
function active() {
  log.debug("Entering audit_store.active().");
  let persisting = false;
  try {
    persisting = !!driver &&
      require('./persistence_minted').enabled() === true;
  } catch (e) {
    log.debug("Caught in audit_store.active(): " + ((e && e.message) || e));
    // No minted persistence loaded (a test of one module): not persisting.
    persisting = false;
  }
  const out = persisting && !(probed && probed.present === false);
  log.debug("Leaving audit_store.active(). " + out);
  return out;
}

/**
 * Queues one event for `sts_audit`; written a turn later with the rest.
 *
 * @param realmId - the realm it was recorded in
 * @param row - the audit row, its chain checksums on it
 * @returns true when it was queued
 */
function append(realmId, row) {
  log.debug("Entering audit_store.append().");
  if (!active()) {
    log.debug("Leaving audit_store.append(). Not active.");
    return false;
  }
  pending.push({ realm: String(realmId || 'default'), row: row });
  if (pending.length > MAX_PENDING) {
    const over = pending.length - MAX_PENDING;
    pending.splice(0, over);
    droppedPending += over;
  }
  if (!scheduled) {
    scheduled = true;
    // A DEBOUNCE, not a repeating timer: one INSERT per burst of events.
    setImmediate(function () {
      scheduled = false;
      flush().catch(function (e) {
        log.debug("Caught in audit_store.append(): " +
                  ((e && e.message) || e));
      });
    });
  }
  log.debug("Leaving audit_store.append().");
  return true;
}

// Whether the keystore's last seal was refused for want of encryptions
// under its data key (ASVS 5.0.0 11.3.4), as against no key at all.
function sealRefused() {
  log.debug("Entering audit_store.sealRefused().");
  const keystore = require('../common/keystore');
  const out = typeof keystore.sealWasRefused === 'function' &&
    keystore.sealWasRefused() === true;
  log.debug("Leaving audit_store.sealRefused(). " + out);
  return out;
}

// RESERVES, PER REALM, THE ENCRYPTIONS A BATCH WILL SEAL (ASVS 5.0.0
// 11.3.4) before it is sealed, so a burst larger than the advance a
// process may seal without a block is not refused half way. Resolves
// whatever happens: a reservation that cannot be made leaves the seals to
// refuse, and the rows are kept (`sealPrefix()`).
function reserveFor(items) {
  log.debug("Entering audit_store.reserveFor(). " + items.length);
  const keystore = require('../common/keystore');
  if (typeof keystore.reserveEncryptions !== 'function') {
    log.debug("Leaving audit_store.reserveFor(). Nothing reserves.");
    return Promise.resolve();
  }
  const counts = new Map();
  items.forEach(function (item) {
    counts.set(item.realm, (counts.get(item.realm) || 0) + 1);
  });
  log.debug("Leaving audit_store.reserveFor().");
  return Promise.all(Array.from(counts.entries()).map(function (pair) {
    return Promise.resolve(keystore.reserveEncryptions(LABEL, 'cell',
      { realm: pair[0], count: pair[1] })).catch(function (e) {
      log.debug("Caught in audit_store.reserveFor(): " +
                ((e && e.message) || e));
      return null;
    });
  }));
}

// THE ROWS OF A BATCH SEALED IN ORDER, UP TO THE FIRST WHOSE SEAL WAS
// REFUSED (ASVS 5.0.0 11.3.4). That row and every one after it are `kept`,
// in order, never dropped: each row's sequence number and chain checksums
// were set when it was recorded, so a row written later is the same row,
// and `auditInsert()`'s INSERT … ON CONFLICT DO NOTHING writes it once.
// Stopping at the first refusal keeps the table's rows in the order the
// process recorded them. A row that does not seal for any other reason (no
// key at all) is left out, as before.
function sealPrefix(batch) {
  log.debug("Entering audit_store.sealPrefix(). " + batch.length);
  const rows = [];
  let kept = [];
  for (let i = 0; i < batch.length; i++) {
    const one = sealed(batch[i]);
    if (one) {
      rows.push(one);
      continue;
    }
    if (sealRefused()) {
      kept = batch.slice(i);
      break;
    }
  }
  log.debug("Leaving audit_store.sealPrefix(). " + rows.length +
            " sealed, " + kept.length + " kept.");
  return { rows: rows, kept: kept };
}

// Asks for a flush once the reservations the keystore is making have
// landed, for rows kept back by a refused seal: a promise, not a timer.
// With none on its way (the key's bound spent and its successor not yet
// current) the rows wait for the next event's flush.
function flushWhenEncryptionsArrive() {
  log.debug("Entering audit_store.flushWhenEncryptionsArrive().");
  const keystore = require('../common/keystore');
  const arriving = !encryptionWait &&
    typeof keystore.encryptionsArriving === 'function'
    ? keystore.encryptionsArriving() : null;
  if (!arriving) {
    log.debug("Leaving audit_store.flushWhenEncryptionsArrive(). " +
              "Nothing to wait for.");
    return;
  }
  encryptionWait = Promise.resolve(arriving).then(function () {
    encryptionWait = null;
    return flush();
  }, function (e) {
    log.debug("Caught in audit_store.flushWhenEncryptionsArrive(): " +
              ((e && e.message) || e));
    encryptionWait = null;
  });
  log.debug("Leaving audit_store.flushWhenEncryptionsArrive().");
}

// The data keys the rows about to be written are sealed under are in the
// store first (#3344, STS-KEYS-0301): a rejection is a refused write, which
// keeps every row for the next.
function keysStored() {
  log.debug("Entering audit_store.keysStored().");
  const keystore = require('../common/keystore');
  log.debug("Leaving audit_store.keysStored().");
  return Promise.resolve(typeof keystore.settleDeks === 'function'
    ? keystore.settleDeks() : null);
}

// The sealed form of one row, or null when it cannot be sealed: refused
// (`sealRefused()`, the row is kept) or no key (it is not written, as an
// unsealable minted row is not).
function sealed(item) {
  log.debug("Entering audit_store.sealed().");
  const keystore = require('../common/keystore');
  const body = keystore.seal(JSON.stringify(item.row), LABEL, 'cell',
                             { realm: item.realm });
  log.debug("Leaving audit_store.sealed(). " + !!body);
  return body ? { realm: item.realm, origin: String(item.row.origin || ''),
                  seq: Number(item.row.seq), at: Number(item.row.at),
                  body: body } : null;
}

/**
 * Writes every queued row; resolves when it has been tried. Never rejects.
 *
 * @returns the count written
 */
function flush() {
  log.debug("Entering audit_store.flush().");
  if (flushing) {
    log.debug("Leaving audit_store.flush(). One is running; after it.");
    return flushing.then(function () {
      return pending.length ? flush() : 0;
    });
  }
  if (!pending.length || !driver) {
    log.debug("Leaving audit_store.flush(). Nothing.");
    return Promise.resolve(0);
  }
  const batch = pending;
  pending = [];
  // NEVER THROWS: sealing, or a driver that throws rather than rejecting,
  // is a refused write like any other — the rows are kept for the next.
  // The encryptions are reserved first, and a refused seal keeps its row
  // and every one after it (`sealPrefix()`), never drops them.
  let kept = [];
  const attempt = reserveFor(batch).then(function () {
    const split = sealPrefix(batch);
    kept = split.kept;
    return split.rows.length ? keysStored().then(function () {
      return driver.auditInsert(split.rows);
    }) : 0;
  });
  log.debug("Leaving audit_store.flush(). " + batch.length + " row(s).");
  flushing = attempt.then(function (n) {
    flushing = null;
    if (kept.length) {
      // AHEAD OF WHAT ARRIVED MEANWHILE, so the order is the record's. One
      // line when rows start being held, none per event.
      pending = kept.concat(pending);
      if (!heldForSeal) {
        log.warn(errorCodes.tag('STS-AUDIT-0018') + 'audit: ' +
                 kept.length + ' event(s) are kept for the next write to ' +
                 'sts_audit: their data key has no encryptions held here ' +
                 '(STS-KEYS-0245). They are written once a reservation ' +
                 'lands.');
      }
      heldForSeal += kept.length;
      flushWhenEncryptionsArrive();
    } else if (heldForSeal) {
      log.info('audit: the events kept back for want of encryptions under ' +
               'their data key have been written to sts_audit.');
      heldForSeal = 0;
    }
    if (droppedPending) {
      log.warn(errorCodes.tag('STS-AUDIT-0018') + 'audit: ' + droppedPending +
               ' event(s) were let go before they reached sts_audit, ' +
               'because the store refused writes for longer than ' +
               MAX_PENDING + ' events.');
      droppedPending = 0;
    }
    return n;
  }, function (err) {
    flushing = null;
    // KEPT FOR THE NEXT TRY, ahead of what arrived meanwhile, to the bound.
    pending = batch.concat(pending);
    if (pending.length > MAX_PENDING) {
      droppedPending += pending.length - MAX_PENDING;
      pending.splice(0, pending.length - MAX_PENDING);
    }
    log.warn(errorCodes.tag('STS-AUDIT-0018') + 'audit: ' + batch.length +
             ' event(s) could not be written to sts_audit and are kept for ' +
             'the next try: ' + ((err && err.message) || err));
    return 0;
  });
  return flushing;
}

// One stored row opened, or null when it will not open — a row sealed
// under an ephemeral development key, or under a data key this process does
// not hold: skipped, as the ring skipped what it could not read.
function opened(stored) {
  log.debug("Entering audit_store.opened().");
  const keystore = require('../common/keystore');
  let row = null;
  try {
    const text = keystore.open(stored.body, LABEL);
    row = text ? JSON.parse(text) : null;
  } catch (e) {
    log.debug("Caught in audit_store.opened(): " + ((e && e.message) || e));
    row = null;
  }
  log.debug("Leaving audit_store.opened(). " + !!row);
  return row;
}

/**
 * A realm's newest events, newest first, opened; rows that will not open are
 * left out. `origin`, when given, narrows to one process's.
 *
 * @param realmId - the realm
 * @param limit - how many
 * @param origin - optional: one process's origin
 * @returns a promise of the rows
 */
function newest(realmId, limit, origin) {
  log.debug("Entering audit_store.newest(). realm=" + realmId);
  if (!active()) {
    log.debug("Leaving audit_store.newest(). Not active.");
    return Promise.resolve(null);
  }
  log.debug("Leaving audit_store.newest().");
  return Promise.resolve(driver.auditNewest(String(realmId || 'default'),
    Math.max(1, Number(limit) || 1), origin === undefined ? undefined
      : String(origin)))
    .then(function (rows) {
      return (rows || []).map(opened).filter(Boolean);
    });
}

/**
 * Retention for one realm, through the owner's function (at least 1000 rows
 * are kept whatever `keep` says).
 *
 * @param realmId - the realm
 * @param keep - its `audit.maxEvents`
 * @returns a promise of the count removed, or null where not active
 */
function retain(realmId, keep) {
  log.debug("Entering audit_store.retain(). realm=" + realmId);
  if (!active()) {
    log.debug("Leaving audit_store.retain(). Not active.");
    return Promise.resolve(null);
  }
  log.debug("Leaving audit_store.retain().");
  return Promise.resolve(driver.auditRetain(String(realmId || 'default'),
                                            Number(keep) || 0));
}

/**
 * A removed realm's rows, through the owner's function, which deletes
 * nothing of a live realm or the default one.
 *
 * @param realmId - the realm
 * @returns a promise of the count removed, or null where not active
 */
function purgeRealm(realmId) {
  log.debug("Entering audit_store.purgeRealm(). realm=" + realmId);
  if (!driver || typeof driver.auditPurgeRealm !== 'function') {
    log.debug("Leaving audit_store.purgeRealm(). No driver.");
    return Promise.resolve(null);
  }
  log.debug("Leaving audit_store.purgeRealm().");
  return Promise.resolve(driver.auditPurgeRealm(String(realmId)));
}

/**
 * What the store says of the table: whether it is there, its functions, and
 * whether THIS role could change a row (decision 7: it keeps running, and
 * `/admin/mode` and STS-AUDIT-0019 say so). Cached; `refresh` asks again.
 *
 * @param refresh - ask the store again
 * @returns a promise of `{ present, functions, writable }`, or null with no
 *   driver
 */
function privileges(refresh) {
  log.debug("Entering audit_store.privileges().");
  if (!driver || typeof driver.auditPrivileges !== 'function') {
    log.debug("Leaving audit_store.privileges(). No driver.");
    return Promise.resolve(null);
  }
  if (probed && !refresh) {
    log.debug("Leaving audit_store.privileges(). Cached.");
    return Promise.resolve(probed);
  }
  log.debug("Leaving audit_store.privileges().");
  return Promise.resolve(driver.auditPrivileges()).then(function (p) {
    probed = p || null;
    return probed;
  });
}

/**
 * The last privilege probe's answer, synchronously, for `/admin/mode`.
 *
 * @returns `{ present, functions, writable }` or null before a probe
 */
function lastProbe() {
  log.debug("Entering audit_store.lastProbe().");
  log.debug("Leaving audit_store.lastProbe().");
  return probed;
}

/**
 * The legacy handle the old segments were written under.
 *
 * @returns 'audit.events'
 */
function legacyHandle() {
  log.debug("Entering audit_store.legacyHandle().");
  log.debug("Leaving audit_store.legacyHandle().");
  return LEGACY_HANDLE;
}

/**
 * Writes rows already shaped as audit rows (the copy of the old ring),
 * sealed one by one; resolves the count written.
 *
 * @param realmId - their realm
 * @param rows - audit rows, each with its own `origin`, `seq`, `at`, chain
 * @returns a promise of the count
 */
function insertRows(realmId, rows) {
  log.debug("Entering audit_store.insertRows(). " + rows.length);
  if (!active() || !rows.length) {
    log.debug("Leaving audit_store.insertRows(). Nothing.");
    return Promise.resolve(0);
  }
  const realm = String(realmId || 'default');
  const items = rows.map(function (row) {
    return { realm: realm, row: row };
  });
  // NEVER SKIPS A ROW: the copy of the old ring is written only when every
  // row seals. A seal refused for want of encryptions (ASVS 5.0.0 11.3.4)
  // is tried again once the reservation it asked for lands, a few rounds;
  // still refused, the copy is REFUSED (STS-KEYS-0245), so `migrateLegacy()`
  // removes nothing and the next start copies it again.
  let round = 0;
  const attempt = function () {
    return reserveFor(items).then(function () {
      const split = sealPrefix(items);
      if (!split.kept.length) {
        return keysStored().then(function () {
          return driver.auditInsert(split.rows);
        });
      }
      round += 1;
      const keystore = require('../common/keystore');
      const arriving = typeof keystore.encryptionsArriving === 'function'
        ? keystore.encryptionsArriving() : null;
      if (round < 5 && arriving) {
        return Promise.resolve(arriving).then(attempt);
      }
      throw errorCodes.mark(new Error(errorCodes.tag('STS-KEYS-0245') +
        'the copy of the old audit ring into sts_audit was not written: ' +
        split.kept.length + ' of its ' + items.length + ' event(s) could ' +
        'not be sealed (no encryptions held under their data key). The ' +
        'old ring is kept and copied again at the next start.'),
                            'STS-KEYS-0245');
    });
  };
  log.debug("Leaving audit_store.insertRows().");
  return attempt();
}

/**
 * Removes the old ring's segments from `sts_minted` once they are copied.
 *
 * @returns a promise of the count removed
 */
function dropLegacy() {
  log.debug("Entering audit_store.dropLegacy().");
  if (!driver || typeof driver.auditDropLegacy !== 'function') {
    log.debug("Leaving audit_store.dropLegacy(). No driver.");
    return Promise.resolve(0);
  }
  log.debug("Leaving audit_store.dropLegacy().");
  return Promise.resolve(driver.auditDropLegacy(LEGACY_HANDLE));
}

// THE RETENTION JOB (#1616): one cluster job for the service, every ten
// minutes. For each live realm it asks the owner's function to remove what
// is past that realm's `audit.maxEvents` (it keeps at least 1000); for each
// realm the table holds rows of and the service no longer has, it asks the
// owner's other function, which deletes only where the realm is gone from
// `sts_realms` or retiring and never the default realm's (rcbj's decision
// 9). A cluster job because the table is shared: one node's run is every
// node's. A realm removed does not wait for this: nothing here reads its
// rows, and the next run takes them.
const RETAIN_JOB = 'audit.retain';

// How many rows arrive between the count below and the deletion, at most. The
// owner's function keeps a NUMBER of rows, so a row that arrived in between
// would push out one still in its period.
const ARRIVING = 1000;

/**
 * How many of a realm's newest rows to keep, so that every row of its
 * retention period stays. The count reads the period's part of the index, so
 * it is made only when a row is a whole day past the period, which is once a
 * day.
 *
 * @param realmId - the realm
 * @param most - its `audit.maxEvents`
 * @param days - its `audit.retentionDays`; 0 is no period
 * @returns a promise of the count, or null when nothing is to be removed
 */
function keepFor(realmId, most, days) {
  log.debug("Entering audit_store.keepFor(). realm=" + realmId);
  if (!(days > 0) || !active()) {
    log.debug("Leaving audit_store.keepFor(). No period.");
    return Promise.resolve(most);
  }
  const day = 24 * 60 * 60 * 1000;
  const since = Date.now() - days * day;
  const realm = String(realmId || 'default');
  log.debug("Leaving audit_store.keepFor().");
  return Promise.resolve(driver.auditOldest(realm)).then(function (at) {
    if (at === null || at >= since - day) {
      return null;
    }
    return Promise.resolve(driver.auditCountSince(realm, since))
      .then(function (count) {
        return Math.max(most, Number(count) + ARRIVING);
      });
  });
}

/**
 * One retention run: every live realm trimmed to its `audit.maxEvents`, or
 * to its `audit.retentionDays` where that keeps more (at
 * least 1000 kept), and every removed realm's rows purged.
 *
 * @returns a promise of `{ realms, removed, purged }`
 */
function runRetention() {
  log.debug("Entering audit_store.runRetention().");
  const realms = require('../common/realms');
  const config = require('../common/config');
  const out = { realms: 0, removed: 0, purged: [] };
  const live = realms.list();
  const liveIds = new Set(live.map(function (realm) {
    return String(realm.id);
  }));
  log.debug("Leaving audit_store.runRetention().");
  return live.reduce(function (chain, realm) {
    return chain.then(function () {
      return realms.run(realm, function () {
        const most = Number(config.value('audit.maxEvents')) || 0;
        const days = Number(config.value('audit.retentionDays')) || 0;
        return keepFor(realm.id, most, days).then(function (keep) {
          return keep === null ? 0 : retain(realm.id, keep);
        }).then(function (gone) {
          out.realms++;
          out.removed += Number(gone) || 0;
        });
      });
    });
  }, Promise.resolve()).then(function () {
    if (!driver || typeof driver.auditRealms !== 'function') {
      return [];
    }
    return driver.auditRealms();
  }).then(function (held) {
    const gone = (held || []).filter(function (id) {
      return !liveIds.has(String(id));
    });
    return gone.reduce(function (chain, id) {
      return chain.then(function () {
        return purgeRealm(id).then(function () {
          out.purged.push(id);
        });
      });
    }, Promise.resolve());
  }).then(function () {
    return out;
  }, function (err) {
    log.warn(errorCodes.tag('STS-AUDIT-0021') + 'audit: retention failed: ' +
             ((err && err.message) || err));
    throw err;
  });
}

/**
 * Registers `audit.retain` with the scheduler, once per process.
 *
 * @returns true when it was registered
 */
function registerJobs() {
  log.debug("Entering audit_store.registerJobs().");
  let scheduler = null;
  try {
    scheduler = require('../cluster/scheduler');
  } catch (e) {
    log.debug("Caught in audit_store.registerJobs(): " +
              ((e && e.message) || e));
    scheduler = null;
  }
  if (!scheduler || typeof scheduler.register !== 'function' ||
      scheduler.job(RETAIN_JOB)) {
    log.debug("Leaving audit_store.registerJobs(). Nothing to do.");
    return false;
  }
  scheduler.register({
    id: RETAIN_JOB,
    title: 'Audit log retention',
    describe: 'For each realm: removes the audit events in sts_audit past ' +
      'the newest audit.maxEvents and past audit.retentionDays, through the table owner\'s function, ' +
      'which keeps at least 1000 whatever it is asked. The service\'s own ' +
      'database role cannot delete audit rows (ASVS 5.0.0 16.4.2).',
    owner: 'persistence/audit_store.js',
    kind: 'cluster',
    scope: 'service',
    everyMs: function () {
      return 10 * 60 * 1000;
    },
    manual: true,
    timeoutS: 120,
    off: function () {
      return active() ? '' : 'the audit log is not written to sts_audit ' +
        'here (memory, an LDIF store, or a development process)';
    },
    run: function () {
      return runRetention();
    }
  });
  log.debug("Leaving audit_store.registerJobs().");
  return true;
}

module.exports = {
  registerJobs: registerJobs,
  runRetention: runRetention,
  RETAIN_JOB: RETAIN_JOB,
  dropLegacy: dropLegacy,
  setDriver: setDriver,
  active: active,
  append: append,
  flush: flush,
  newest: newest,
  retain: retain,
  purgeRealm: purgeRealm,
  privileges: privileges,
  lastProbe: lastProbe,
  legacyHandle: legacyHandle,
  insertRows: insertRows,
  LABEL: LABEL,
  MAX_PENDING: MAX_PENDING
};
