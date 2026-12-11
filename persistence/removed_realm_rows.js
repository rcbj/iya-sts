// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/removed_realm_rows.js
//
// ===========================================================================
// A MERGE INTO AN ENTRY OF A REMOVED REALM IS SUPERSEDED BY THE REMOVAL, AND
// DOES NOT FAIL THE FLUSH EVERY OTHER REALM'S WRITES RIDE IN (#2597).
//
// A directory flush merges a changed entry against the row as it is now, so
// it opens that row (`entryFromRow()`). Opening needs the realm's `directory`
// data key. When the realm is removed, `realms.remove()` takes the realm out
// of the registry and then its purges destroy that key (`keystore.js`), and a
// flush already holding a change to one of its entries cannot open the row:
// STS-STORE-0072. That rolled the whole flush back, retried it six times, and
// answered 503 (STS-STORE-0066) to every request in it, in every realm: the
// cells run of 2026-12-10, where `POST /realm/ykpamli8h814wme/admin-api/users/
// create` failed on an entry of another job's realm being removed.
//
// The 2026-10-02 fix (only a merged row is opened, so a removed realm's
// DELETES do not throw) did not cover a row that is merged AND belongs to a
// realm being removed. This does, narrowly. A row is superseded only when
// BOTH hold:
//
//   * it does not open (STS-STORE-0072), and
//   * its realm is one THIS PROCESS has seen removed and not defined again
//     (`realms.acceptsRows()` false). That is what "a realm that is gone"
//     means on any node or cell: the removal reached this process's
//     registry, locally or replicated, before the purges ran.
//
// A row of a live realm that does not open is NOT superseded: it keeps the
// old behaviour (the data-key rows read again, the flush tried again, then
// refused), because dropping it would lose a change nobody superseded. An id
// this process never heard of is not "gone" either; that is a realm that has
// not arrived yet (`acceptsRows()`'s header). So no row of a live realm is
// ever dropped here, and the dropped row is one the removal deletes in the
// same flush or already deleted: its realm's rows, its registry row and its
// data key all go with the realm.
//
// ---------------------------------------------------------------------------
// AND THE STORE IS ASKED WHEN THIS PROCESS HAS NOT HEARD YET (#2621, rcbj's
// decision of 2026-12-10 to close the window #2610 left).
//
// On a cluster or in cells the removal is made on one node and reaches the
// others a poll later. Until #2621 a node in that window still saw the realm
// live, so its flush retried six times and answered 503 to every request in
// it, in every realm; it dropped the row only at a later flush. Now, when a
// merged row does not open and this process still holds the realm live, the
// driver asks THE STORE, on the transaction's own connection — the one that
// holds the row's lock — whether the realm is gone there. The row is
// superseded (the same STS-STORE-0191, worded to say the store knew) only
// when BOTH of these hold in one statement:
//
//   * `sts_realms` has no row for the id, and
//   * `sts_audit_realm_gone` has one for it with `gone_at` set.
//
// The second is the store's own TOMBSTONE, and it is what keeps "never had"
// apart from "had and removed". Only the schema owner's trigger on
// `sts_realms` writes it (#2585): a DELETE of the realm's row sets `gone_at`,
// and a row written again with `retiring_at` NULL — the realm defined again
// under the same id — clears it. So:
//
//   * AN ID THE STORE NEVER HAD has no tombstone: not superseded, the old
//     throw and retry. A store without the table or the trigger (an older
//     schema, a role that cannot read it, a test double) answers the same,
//     because a probe that fails or finds nothing supersedes nothing.
//   * A LIVE REALM has its `sts_realms` row: not superseded. That includes a
//     RETIRING realm, whose row is still there with `retiring_at` set (its
//     tombstone carries a time, but the row says it is not gone yet).
//   * A REALM REMOVED AND CREATED AGAIN under the same id: once the new row
//     commits it is live (row present, tombstone cleared). Before it commits,
//     the store says gone — and then the change this process holds belongs to
//     the REMOVED incarnation, because it cannot belong to the new one: a
//     realm's registry row commits before any of its directory rows are
//     written (`persistence.js`, "THE REALM AND SETTINGS ROWS COMMIT BEFORE
//     THE DIRECTORY", 2026-10-27), and another process learns of a realm only
//     by reading that row (`realms.js`, #1938). The new incarnation's key is
//     not the old one either, which is why the row does not open.
//   * THE DEFAULT REALM is never asked: it has no row in `sts_realms` and is
//     never removed.
//
// THE ORDER ACROSS PROCESSES. The removing node takes the realm out of its
// registry, which deletes the `sts_realms` row (`saveRealms()`), and its
// flush deletes the realm's directory rows and the registry row again in one
// transaction; the purges destroy the data key. Those land in some order,
// and each order is safe:
//
//   * the key goes first, the registry row is still there: the store says
//     live, the flush throws and retries as before; a retry that runs after
//     the row is deleted supersedes.
//   * the registry row goes first: a row that still opens is merged as
//     always (and deleted by the removal's own flush); one that does not is
//     superseded.
//   * the directory rows go first: the lock finds nothing, so nothing is
//     opened and nothing here is asked.
//
// A probe runs at most once per realm per transaction (`storeAsker()`), and
// only on the path that would otherwise throw STS-STORE-0072, so a flush that
// opens every row sends no extra statement. In PostgreSQL it runs under a
// SAVEPOINT, because a failing statement there aborts the whole transaction;
// MariaDB rolls back the failing statement alone.
//
// CELLS: a cell database's own `sts_realms` is empty or the snapshot the
// conversion left, so it is not asked at all — a stale tombstone there could
// call a realm defined again since the conversion "gone". The tiered driver
// gives the cell driver a probe that asks the GLOBAL registry
// (`setRegistryProbe()`), outside the cell's transaction. That read is still
// safe: a removal is final for the incarnation it removed, and a change this
// process holds cannot belong to an incarnation whose registry row had not
// committed when the probe read (the creation order above).
// ===========================================================================

const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'sts-removed-realm-rows',
  level: process.env.LOG_LEVEL || 'info' });

// What `openOrSuperseded()` answers for a row the removal supersedes.
const SUPERSEDED = Object.freeze({ superseded: true });

// THE STORE'S QUESTION, one statement, the id bound twice: no registry row
// AND a tombstone. PostgreSQL answers a boolean, MariaDB 1 or 0.
const REGISTRY_GONE_SQL = Object.freeze({
  postgres: 'SELECT (NOT EXISTS (SELECT 1 FROM sts_realms WHERE id = $1)) ' +
    'AND EXISTS (SELECT 1 FROM sts_audit_realm_gone WHERE realm = $1 AND ' +
    'gone_at IS NOT NULL) AS gone',
  mariadb: 'SELECT (NOT EXISTS (SELECT 1 FROM sts_realms WHERE id = ?)) ' +
    'AND EXISTS (SELECT 1 FROM sts_audit_realm_gone WHERE realm = ? AND ' +
    'gone_at IS NOT NULL) AS gone'
});

/**
 * Whether `realmId` names a realm this process saw removed and has not
 * defined again. Required lazily: the drivers are loaded before the registry
 * is in some tools, and a registry that cannot be read supersedes nothing.
 *
 * @param {string} realmId - the stored row's realm
 * @returns {boolean} true for a removed realm
 */
function realmRemoved(realmId) {
  log.debug("Entering realmRemoved().");
  let removed = false;
  try {
    const realms = require('../common/realms');
    removed = typeof realms.acceptsRows === 'function' &&
      realms.acceptsRows(String(realmId)) === false;
  } catch (e) {
    // Nothing is superseded on a registry this process cannot ask: the row
    // then fails the flush as it always did, which loses nothing.
    log.debug("Caught in realmRemoved(): " + ((e && e.message) || e));
    removed = false;
  }
  log.debug("Leaving realmRemoved(). " + removed);
  return removed;
}

/**
 * Whether the store may be asked about `realmId` at all: never the default
 * realm (no registry row, never removed) and never an empty id.
 *
 * @param {any} realmId - the stored row's realm
 * @returns {boolean} true when a probe may be sent
 */
function askable(realmId) {
  log.debug("Entering askable().");
  const id = realmId === null || realmId === undefined ? '' : String(realmId);
  log.debug("Leaving askable().");
  return id !== '' && id !== 'default';
}

/**
 * Whether a probe's answer row says gone: `true` from PostgreSQL, 1 (a
 * number, a string or a bigint) from MariaDB. Anything else is not gone.
 *
 * @param {any} row - the first row of the probe's answer, or undefined
 * @returns {boolean} true only for an unambiguous yes
 */
function goneOfRow(row) {
  log.debug("Entering goneOfRow().");
  const value = row ? row.gone : undefined;
  const gone = value === true || value === 1 || value === '1' ||
    value === 't' || (typeof value === 'bigint' && value === BigInt(1));
  log.debug("Leaving goneOfRow(). " + gone);
  return gone;
}

/**
 * A probe asked at most once per realm: a transaction that meets several
 * unopenable rows of one realm sends one statement. Build one per
 * transaction body, so a retry asks again. A probe that rejects answers
 * false (nothing is superseded on a store that cannot be asked).
 *
 * @param {(realmId: string) => Promise<boolean>} probe - the driver's
 * @returns {(realmId: string) => Promise<boolean>} the memoised probe
 */
function storeAsker(probe) {
  log.debug("Entering storeAsker().");
  const asked = new Map();
  const ask = function storeAsk(realmId) {
    log.debug("Entering storeAsk().");
    const id = String(realmId);
    if (!asked.has(id)) {
      asked.set(id, Promise.resolve().then(function () {
        return probe(id);
      }).then(function (gone) {
        return gone === true;
      }, function (e) {
        log.debug("Caught in storeAsk(): " + ((e && e.message) || e));
        return false;
      }));
    }
    log.debug("Leaving storeAsk().");
    return asked.get(id);
  };
  log.debug("Leaving storeAsker().");
  return ask;
}

/**
 * The warning for a superseded row, saying who knew of the removal.
 *
 * @param {any} stored - the locked row
 * @param {boolean} byStore - true when the store knew and this process not
 */
function warnSuperseded(stored, byStore) {
  log.debug("Entering warnSuperseded().");
  const who = byStore
    ? 'removed realm "' + String(stored.realm) + '", which the store ' +
      'already lists as removed although this process has not heard of ' +
      'the removal yet (#2621),'
    : 'removed realm "' + String(stored.realm) + '"';
  log.warn(errorCodes.tag('STS-STORE-0191') + 'persistence: a change to ' +
           'the directory entry ' + String(stored.dn_key) + ' of the ' +
           who + ' was left out of the flush. Its data key went with the ' +
           'realm, so the stored row does not open, and the removal ' +
           'deletes the realm\'s rows. Every other row of the flush is ' +
           'written (#2597).');
  log.debug("Leaving warnSuperseded().");
}

/**
 * Opens a stored row being merged, or answers `SUPERSEDED` when it does not
 * open because its realm was removed: removed in this process, or — asked
 * only then, and only with `askStore` — removed in the store (#2621).
 * Anything else `entryFromRow()` throws is thrown on, STS-STORE-0072 for a
 * live realm's row included.
 *
 * @param {(row: any) => any} entryFromRow - the driver's opener
 * @param {any} stored - the locked row (`realm`, `dn_key`, ...)
 * @param {((realmId: string) => Promise<boolean>)|null} [askStore] - the
 *   driver's probe on the transaction that holds the lock (`storeAsker()`)
 * @returns {Promise<any>} the opened entry, or `SUPERSEDED`
 */
async function openOrSuperseded(entryFromRow, stored, askStore) {
  log.debug("Entering openOrSuperseded().");
  let failure = null;
  try {
    const entry = entryFromRow(stored);
    log.debug("Leaving openOrSuperseded(). Opened.");
    return entry;
  } catch (e) {
    log.debug("Caught in openOrSuperseded(): " + ((e && e.message) || e));
    failure = e;
  }
  if (errorCodes.codeOf(failure) !== 'STS-STORE-0072') {
    log.debug("Leaving openOrSuperseded(). Thrown on.");
    throw failure;
  }
  if (realmRemoved(stored && stored.realm)) {
    warnSuperseded(stored, false);
    log.debug("Leaving openOrSuperseded(). Superseded.");
    return SUPERSEDED;
  }
  if (typeof askStore === 'function' && askable(stored && stored.realm) &&
      await askStore(String(stored.realm)) === true) {
    warnSuperseded(stored, true);
    log.debug("Leaving openOrSuperseded(). Superseded by the store.");
    return SUPERSEDED;
  }
  log.debug("Leaving openOrSuperseded(). Thrown on.");
  throw failure;
}

module.exports = {
  SUPERSEDED: SUPERSEDED,
  REGISTRY_GONE_SQL: REGISTRY_GONE_SQL,
  realmRemoved: realmRemoved,
  askable: askable,
  goneOfRow: goneOfRow,
  storeAsker: storeAsker,
  openOrSuperseded: openOrSuperseded
};
