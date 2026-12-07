// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: transactions_portable.js
//
// ---------------------------------------------------------------------------
// THE TRANSACTION REGISTRY'S STATEMENTS (#2447), ONE SET FOR BOTH ENGINES.
//
// The winner of a redeem is one conditional UPDATE, and MariaDB's answer to
// that is the affected-row count rather than `UPDATE … RETURNING` (InnoDB
// re-reads the locked row before it applies the WHERE, the same fact
// `persistence/risk_portable.js` relies on). PostgreSQL's `rowCount` and
// MariaDB's `affectedRows` are the same fact through `dialect.affected`, so
// both engines run these builders. The postgres driver attaches them on
// every engine: `clusterStore()` is that driver, and a request worker that
// cannot find `redeemTransaction` on it fails closed instead of consulting
// a map no other process can see.
//
// Times are the statement clock (`dialect.now()`), never a time the process
// sent. The binding columns are clipped to the MariaDB widths before they
// are written and before they are compared, so a redeem on PostgreSQL's
// unbounded `text` still equals the value MariaDB stored.
//
// Nothing in a statement is the identifier or the status secret. Callers
// pass the SHA-256 (`id_hash`, `status_hash`) and the redemption id.
// ---------------------------------------------------------------------------

const bunyan = require('bunyan');
const errorCodes = require('../common/error_codes');

const log = bunyan.createLogger({ name: 'sts-transactions-portable' });

// The MariaDB widths. PostgreSQL stores `text`; clipping here is what keeps
// the two engines' equality the same. Hashes are 43 characters, a tombstone
// status hash is `tombstone:` (10) plus the id hash (53), and 80 holds both.
/** @type {Record<string, number>} */
const WIDTH = {
  id_hash: 80,
  status_hash: 80,
  type: 16,
  realm: 64,
  client_id: 128,
  subject: 256,
  session_id: 128,
  operation: 256,
  resource: 256,
  redemption: 16,
  outcome: 16,
  redemption_id: 32,
  origin: 255
};

const COLUMNS = [
  'id_hash', 'status_hash', 'type', 'realm', 'client_id', 'subject',
  'session_id', 'operation', 'resource', 'redemption', 'outcome',
  'redemption_id', 'created_at', 'expires_at', 'redeemed_at', 'finished_at',
  'revoked_at', 'tombstoned_at', 'origin'
];

/**
 * A binding value clipped to the column both engines share.
 *
 * @param {string} name - a key of `WIDTH`
 * @param {unknown} value
 * @returns {string}
 */
function clip(name, value) {
  log.debug("Entering clip(). " + name);
  const text = value === undefined || value === null ? '' : String(value);
  const max = WIDTH[name] || text.length;
  log.debug("Leaving clip().");
  return text.length > max ? text.slice(0, max) : text;
}

/**
 * A bigint the driver may have returned as a string.
 *
 * @param {unknown} value
 * @returns {number}
 */
function num(value) {
  log.debug("Entering num().");
  const n = Number(value);
  log.debug("Leaving num().");
  return Number.isFinite(n) ? n : 0;
}

/**
 * One registry row in the names the library uses, or null.
 *
 * @param {Record<string, unknown> | undefined} raw
 * @returns {object | null}
 */
function rowOf(raw) {
  log.debug("Entering rowOf().");
  if (!raw) {
    log.debug("Leaving rowOf(). None.");
    return null;
  }
  log.debug("Leaving rowOf().");
  return {
    idHash: String(raw.id_hash || ''),
    statusHash: String(raw.status_hash || ''),
    type: String(raw.type || ''),
    realm: String(raw.realm || ''),
    clientId: String(raw.client_id || ''),
    subject: String(raw.subject || ''),
    sessionId: String(raw.session_id || ''),
    operation: String(raw.operation || ''),
    resource: String(raw.resource || ''),
    redemption: String(raw.redemption || ''),
    outcome: String(raw.outcome || ''),
    redemptionId: String(raw.redemption_id || ''),
    createdAt: num(raw.created_at),
    expiresAt: num(raw.expires_at),
    redeemedAt: num(raw.redeemed_at),
    finishedAt: num(raw.finished_at),
    revokedAt: num(raw.revoked_at),
    tombstonedAt: num(raw.tombstoned_at),
    origin: String(raw.origin || ''),
    dbNow: num(raw.db_now)
  };
}

/**
 * The statements for one open driver.
 *
 * @param {{ dialect: any, pool: any, processId?: () => string }} opts
 * @returns {any}
 */
function forDriver(opts) {
  log.debug("Entering forDriver().");
  const dialect = opts.dialect;
  const pool = opts.pool;
  const kx = dialect.kx;

  /**
   * `tombstone:` plus the primary key, so the status secret stops naming
   * the row and the unique column stays unique.
   *
   * @returns {any}
   */
  function tombstoneExpr() {
    log.debug("Entering tombstoneExpr().");
    log.debug("Leaving tombstoneExpr().");
    return dialect.engine === 'postgres'
      ? kx.raw("'tombstone:' || id_hash")
      : kx.raw("CONCAT('tombstone:', id_hash)");
  }

  /**
   * The columns of one row plus the statement clock as `db_now`.
   *
   * @param {string} column
   * @param {string} value
   * @param {string} name
   * @returns {Promise<object | null>}
   */
  function readOne(column, value, name) {
    log.debug("Entering readOne(). " + name);
    const built = kx('sts_transactions').select(COLUMNS.concat([
      kx.raw('(' + dialect.nowText + ') AS db_now')
    ])).where(column, value).limit(1);
    log.debug("Leaving readOne().");
    return dialect.run(pool, name, built).then(function (result) {
      const rows = dialect.rowsOf(result);
      return rowOf(rows[0]);
    });
  }

  log.debug("Leaving forDriver().");
  return {
    /**
     * Insert one ISSUED row. A conflicting hash inserts nothing: the caller
     * redraws. Any other refusal propagates.
     *
     * @param {any} row
     * @returns {Promise<{ inserted: boolean }>}
     */
    insertTransaction: function (row) {
      log.debug("Entering insertTransaction().");
      const ttl = Math.floor(Number(row.ttlMs) || 0);
      const built = kx('sts_transactions').insert({
        id_hash: clip('id_hash', row.idHash),
        status_hash: clip('status_hash', row.statusHash),
        type: clip('type', row.type),
        realm: clip('realm', row.realm),
        client_id: clip('client_id', row.clientId),
        subject: clip('subject', row.subject),
        session_id: clip('session_id', row.sessionId),
        operation: clip('operation', row.operation),
        resource: clip('resource', row.resource),
        redemption: 'ISSUED',
        outcome: '',
        redemption_id: '',
        created_at: dialect.now(),
        expires_at: dialect.now(ttl),
        redeemed_at: 0,
        finished_at: 0,
        revoked_at: 0,
        tombstoned_at: 0,
        origin: clip('origin', row.origin)
      }).onConflict('id_hash').ignore();
      log.debug("Leaving insertTransaction().");
      return dialect.run(pool, 'transactions.insert', built).then(
        function (result) {
          return { inserted: dialect.affected(result) > 0 };
        },
        function (err) {
          // A unique `status_hash` is not the `id_hash` conflict PostgreSQL's
          // ON CONFLICT names, so it arrives as an error. It means the same
          // thing as inserting nothing: redraw. Anything else is the store
          // refusing, and the caller fails closed.
          log.debug("Caught in insertTransaction(): " +
                    ((err && err.message) || err));
          if (dialect.isUniqueViolation(err)) {
            return { inserted: false };
          }
          throw err;
        });
    },

    /**
     * ISSUED to REDEEMED, one statement, only while the binding matches and
     * the row is still inside its lifetime. `redeemed` is `affected > 0`.
     *
     * @param {any} bind
     * @returns {Promise<{ redeemed: boolean }>}
     */
    redeemTransaction: function (bind) {
      log.debug("Entering redeemTransaction().");
      const built = kx('sts_transactions').update({
        redemption: 'REDEEMED',
        outcome: 'PENDING',
        redemption_id: clip('redemption_id', bind.redemptionId),
        redeemed_at: dialect.now()
      }).where({
        id_hash: clip('id_hash', bind.idHash),
        redemption: 'ISSUED',
        type: clip('type', bind.type),
        realm: clip('realm', bind.realm),
        client_id: clip('client_id', bind.clientId),
        subject: clip('subject', bind.subject),
        session_id: clip('session_id', bind.sessionId),
        operation: clip('operation', bind.operation),
        resource: clip('resource', bind.resource)
      }).where('expires_at', '>', dialect.now());
      log.debug("Leaving redeemTransaction().");
      return dialect.run(pool, 'transactions.redeem', built).then(
        function (result) {
          return { redeemed: dialect.affected(result) > 0 };
        });
    },

    /**
     * PENDING to a terminal outcome, only for the redemption that won.
     * A second writer matches nothing.
     *
     * @param {string} idHash
     * @param {string} redemptionId
     * @param {string} outcome
     * @returns {Promise<number>}
     */
    settleTransaction: function (idHash, redemptionId, outcome) {
      log.debug("Entering settleTransaction(). " + outcome);
      const built = kx('sts_transactions').update({
        outcome: clip('outcome', outcome),
        finished_at: dialect.now()
      }).where({
        id_hash: clip('id_hash', idHash),
        redemption: 'REDEEMED',
        outcome: 'PENDING',
        redemption_id: clip('redemption_id', redemptionId)
      });
      log.debug("Leaving settleTransaction().");
      return dialect.run(pool, 'transactions.settle', built).then(
        function (result) {
          return dialect.affected(result);
        });
    },

    /**
     * ISSUED to REVOKED for the bound caller. A redeemed row matches nothing.
     *
     * @param {string} statusHash
     * @param {string} realm
     * @param {string} clientId
     * @param {string} subject
     * @returns {Promise<number>}
     */
    revokeTransaction: function (statusHash, realm, clientId, subject) {
      log.debug("Entering revokeTransaction().");
      const built = kx('sts_transactions').update({
        redemption: 'REVOKED',
        revoked_at: dialect.now()
      }).where({
        status_hash: clip('status_hash', statusHash),
        redemption: 'ISSUED',
        realm: clip('realm', realm),
        client_id: clip('client_id', clientId),
        subject: clip('subject', subject)
      });
      log.debug("Leaving revokeTransaction().");
      return dialect.run(pool, 'transactions.revoke', built).then(
        function (result) {
          return dialect.affected(result);
        });
    },

    /**
     * @param {string} idHash
     * @returns {Promise<object | null>}
     */
    readByIdHash: function (idHash) {
      log.debug("Entering readByIdHash().");
      log.debug("Leaving readByIdHash().");
      return readOne('id_hash', clip('id_hash', idHash),
                     'transactions.read-id');
    },

    /**
     * @param {string} statusHash
     * @returns {Promise<object | null>}
     */
    readByStatusHash: function (statusHash) {
      log.debug("Entering readByStatusHash().");
      log.debug("Leaving readByStatusHash().");
      return readOne('status_hash', clip('status_hash', statusHash),
                     'transactions.read-status');
    },

    /**
     * ISSUED rows whose lifetime has passed become EXPIRED. The count is
     * how many this sweep moved.
     *
     * @returns {Promise<number>}
     */
    expireTransactions: function () {
      log.debug("Entering expireTransactions().");
      const built = kx('sts_transactions').update({
        redemption: 'EXPIRED'
      }).where('redemption', 'ISSUED')
        .where('expires_at', '<=', dialect.now());
      log.debug("Leaving expireTransactions().");
      return dialect.run(pool, 'transactions.expire', built).then(
        function (result) {
          return dialect.affected(result);
        });
    },

    /**
     * Terminal rows older than `retentionMs` become tombstones. PENDING is
     * not a listed outcome, so a crash window is never selected.
     *
     * @param {number} retentionMs
     * @returns {Promise<number>}
     */
    purgeTransactionBodies: function (retentionMs) {
      log.debug("Entering purgeTransactionBodies().");
      const cutoff = dialect.now(Math.floor(Number(retentionMs) || 0), '-');
      const built = kx('sts_transactions').update({
        status_hash: tombstoneExpr(),
        redemption: 'TOMBSTONE',
        tombstoned_at: dialect.now(),
        type: '',
        realm: '',
        client_id: '',
        subject: '',
        session_id: '',
        operation: '',
        resource: '',
        outcome: '',
        redemption_id: '',
        origin: ''
      }).where(function () {
        this.where(function () {
          this.where('redemption', 'EXPIRED')
            .where('expires_at', '<=', cutoff)
            .where('expires_at', '>', 0);
        }).orWhere(function () {
          this.where('redemption', 'REVOKED')
            .where('revoked_at', '<=', cutoff)
            .where('revoked_at', '>', 0);
        }).orWhere(function () {
          this.where('redemption', 'REDEEMED')
            .whereIn('outcome', ['COMPLETED', 'FAILED', 'UNKNOWN'])
            .where('finished_at', '<=', cutoff)
            .where('finished_at', '>', 0);
        });
      });
      log.debug("Leaving purgeTransactionBodies().");
      return dialect.run(pool, 'transactions.purge-body', built).then(
        function (result) {
          return dialect.affected(result);
        });
    },

    /**
     * Tombstones older than `retentionMs` are deleted. The hash is then
     * free, and a later insert of the same hash is a new row the redeem
     * still refuses while any live row holds it.
     *
     * @param {number} retentionMs
     * @returns {Promise<number>}
     */
    purgeTransactionTombstones: function (retentionMs) {
      log.debug("Entering purgeTransactionTombstones().");
      const cutoff = dialect.now(Math.floor(Number(retentionMs) || 0), '-');
      const built = kx('sts_transactions')
        .where('redemption', 'TOMBSTONE')
        .where('tombstoned_at', '<=', cutoff)
        .where('tombstoned_at', '>', 0)
        .del();
      log.debug("Leaving purgeTransactionTombstones().");
      return dialect.run(pool, 'transactions.purge-tombstone', built).then(
        function (result) {
          return dialect.affected(result);
        });
    },

    /**
     * Live rows are ISSUED plus REDEEMED whose outcome is not UNKNOWN.
     * UNKNOWN leaves the live count at once. Tombstones are the other count.
     *
     * @returns {Promise<{ live: number, tombstones: number }>}
     */
    countTransactions: function () {
      log.debug("Entering countTransactions().");
      const built = kx('sts_transactions').select(
        kx.raw("SUM(CASE WHEN redemption = 'ISSUED' OR " +
               "(redemption = 'REDEEMED' AND outcome <> 'UNKNOWN') " +
               "THEN 1 ELSE 0 END) AS live"),
        kx.raw("SUM(CASE WHEN redemption = 'TOMBSTONE' THEN 1 ELSE 0 END) " +
               "AS tombstones"));
      log.debug("Leaving countTransactions().");
      return dialect.run(pool, 'transactions.count', built).then(
        function (result) {
          const row = dialect.rowsOf(result)[0] || {};
          return {
            live: num(row.live),
            tombstones: num(row.tombstones)
          };
        });
    },

    /**
     * REDEEMED rows still PENDING, older than `olderThanMs`, become UNKNOWN.
     * The redemption stays REDEEMED. A thrown update is STS-TXN-0025: the
     * sweep could not record the outcome, and the rows stay PENDING.
     *
     * @param {number} olderThanMs
     * @returns {Promise<number>}
     */
    retirePendingTransactions: function (olderThanMs) {
      log.debug("Entering retirePendingTransactions().");
      const cutoff = dialect.now(Math.floor(Number(olderThanMs) || 0), '-');
      const built = kx('sts_transactions').update({
        outcome: 'UNKNOWN',
        finished_at: dialect.now()
      }).where({
        redemption: 'REDEEMED',
        outcome: 'PENDING'
      }).where('redeemed_at', '<=', cutoff)
        .where('redeemed_at', '>', 0);
      log.debug("Leaving retirePendingTransactions().");
      return dialect.run(pool, 'transactions.retire', built).then(
        function (result) {
          return dialect.affected(result);
        },
        function (err) {
          log.debug("Caught in retirePendingTransactions(): " +
                    ((err && err.message) || err));
          throw new Error(errorCodes.tag('STS-TXN-0025') +
                          ((err && err.message) || err));
        });
    }
  };
}

module.exports = {
  forDriver: forDriver,
  WIDTH: WIDTH,
  clip: clip
};
