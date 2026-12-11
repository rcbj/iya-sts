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
// What is left: a process that has not yet heard of a removal another node
// made still retries and refuses as before, and drops the row on a later
// flush once the removal has arrived.
// ===========================================================================

const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'sts-removed-realm-rows',
  level: process.env.LOG_LEVEL || 'info' });

// What `openOrSuperseded()` answers for a row the removal supersedes.
const SUPERSEDED = Object.freeze({ superseded: true });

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
 * Opens a stored row being merged, or answers `SUPERSEDED` when it does not
 * open because its realm was removed. Anything else `entryFromRow()` throws
 * is thrown on, STS-STORE-0072 for a live realm's row included.
 *
 * @param {(row: any) => any} entryFromRow - the driver's opener
 * @param {any} stored - the locked row (`realm`, `dn_key`, ...)
 * @returns {any} the opened entry, or `SUPERSEDED`
 */
function openOrSuperseded(entryFromRow, stored) {
  log.debug("Entering openOrSuperseded().");
  try {
    const entry = entryFromRow(stored);
    log.debug("Leaving openOrSuperseded(). Opened.");
    return entry;
  } catch (e) {
    log.debug("Caught in openOrSuperseded(): " + ((e && e.message) || e));
    if (errorCodes.codeOf(e) !== 'STS-STORE-0072' ||
        !realmRemoved(stored && stored.realm)) {
      log.debug("Leaving openOrSuperseded(). Thrown on.");
      throw e;
    }
    log.warn(errorCodes.tag('STS-STORE-0191') + 'persistence: a change to ' +
             'the directory entry ' + String(stored.dn_key) + ' of the ' +
             'removed realm "' + String(stored.realm) + '" was left out of ' +
             'the flush. Its data key went with the realm, so the stored ' +
             'row does not open, and the removal deletes the realm\'s rows. ' +
             'Every other row of the flush is written (#2597).');
    log.debug("Leaving openOrSuperseded(). Superseded.");
    return SUPERSEDED;
  }
}

module.exports = {
  SUPERSEDED: SUPERSEDED,
  realmRemoved: realmRemoved,
  openOrSuperseded: openOrSuperseded
};
