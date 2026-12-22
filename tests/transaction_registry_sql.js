// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/transaction_registry_sql.js
//
// ===========================================================================
// EXACTLY ONE OF MANY CONCURRENT REDEEMS WINS, ON THE STATEMENTS THE STORE
// RUNS (#2482).
//
// tests/transaction_registry.js holds the registry on its in-process map,
// where a redeem is a synchronous compare-and-set on one thread and so
// cannot race. The guarantee #2447 makes — one redemption per identifier,
// across every worker and every node — rests on the conditional UPDATE in
// persistence/transactions_portable.js, and nothing exercised that against
// a server. This file does, on PostgreSQL when `STS_TEST_POSTGRES_URL`
// names one and on MariaDB when `STS_TEST_MARIADB_URL` does (the in-process
// suite has neither; the convention is tests/knex_store.js's). In the
// tests image the MariaDB driver is tests/node_modules' (tests/package.json
// says why), so a MariaDB run sets NODE_PATH=/usr/src/sts/tests/node_modules:
//
//   0. on the map, sixteen barrier-started enforce() calls of one
//      identifier, twenty rounds: one winner each round (always run);
//   A. sixteen barrier-started redeemTransaction() calls of one row on a
//      pool of sixteen connections, twenty-five rounds: exactly one
//      `redeemed`, and the row names that one's redemption id;
//   B. the registry itself (create, then sixteen enforce() calls) with the
//      store as its writer, ten rounds: one handler runs, every loser is
//      409 STS-TXN-0010 and none is told the registry is down;
//   C. a connection closed before the response finished settles the row
//      UNKNOWN in the database, and a later finish changes nothing;
//   D. a realm's live count is bounded by the cap asked, counts only
//      issued-unexpired and pending rows, and never another realm's;
//   E. a pending row older than the bound is retired to UNKNOWN by the
//      statement the `transactions.retire-pending` job runs, and a young
//      one is not.
//
// Every row this file writes is in a realm named for this run, and removed
// at the end. The tombstone trim deletes across realms, so it is NOT run
// against a server here; tests/transaction_registry.js holds it on the map.
// ===========================================================================

const crypto = require('../common/crypto');
const log = require('bunyan').createLogger({
  name: 'transaction_registry_sql',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const Transactions = require('../common/transactions').Transactions;
const portable = require('../persistence/transactions_portable');

const PROBE = 'postTransactionsProbe';
const RACERS = 16;

function hashOf(secret) {
  log.debug("Entering hashOf().");
  log.debug("Leaving hashOf().");
  return crypto.digest('sha256', String(secret), 'base64url');
}

// A gate every racer awaits, opened once all of them are queued on it.
function barrier() {
  log.debug("Entering barrier().");
  let open = null;
  const gate = new Promise(function (resolve) {
    open = resolve;
  });
  log.debug("Leaving barrier().");
  return { gate: gate, open: open };
}

function flush() {
  log.debug("Entering flush().");
  log.debug("Leaving flush().");
  return new Promise(function (resolve) {
    setTimeout(resolve, 50);
  });
}

// The registry's dependencies with `store` as its writer (null for the
// map), everything else a stand-in that asks nothing of the service.
function depsWith(store) {
  log.debug("Entering depsWith().");
  const values = {
    'transactions.maxLive': 100000,
    'transactions.maxTombstones': 5000000,
    'transactions.bodyRetentionS': 86400,
    'transactions.tombstoneRetentionS': 31622400,
    'transactions.maxTtlS': 3600,
    'transactions.defaultTtlS': 600,
    'transactions.createsPerSubject': 0,
    'transactions.createWindowS': 60,
    'transactions.pendingRetireS': 900
  };
  log.debug("Leaving depsWith().");
  return {
    log: log,
    scheduler: function () {
      return null;
    },
    config: function () {
      return {
        value: function (key) {
          return values[key];
        }
      };
    },
    audit: function () {
      return {
        record: function () {
          return undefined;
        }
      };
    },
    errorCodes: function () {
      return {
        mark: function () {
          return undefined;
        },
        tag: function (code) {
          return code + ' ';
        },
        codeOf: function () {
          return '';
        }
      };
    },
    websecurity: function () {
      return {
        subjectActShared: function () {
          return Promise.resolve({ ok: true });
        }
      };
    },
    crypto: function () {
      return crypto;
    },
    realms: function () {
      return {
        current: function () {
          return null;
        },
        currentId: function () {
          return 'default';
        },
        bind: function (realm, fn) {
          return fn;
        }
      };
    },
    persistence: function () {
      return {
        clusterStore: function () {
          return store;
        }
      };
    },
    workerInThread: function () {
      return false;
    },
    stats: function () {
      return {
        sessionIdOfJti: function (jti) {
          return jti ? ('sid-' + String(jti)) : '';
        }
      };
    }
  };
}

function caller(sub, realm) {
  log.debug("Entering caller().");
  log.debug("Leaving caller().");
  return {
    sub: sub, realm: realm, clientId: 'sts-user-portal',
    scopes: ['account:manage'], jti: 'jti-' + sub
  };
}

function response() {
  log.debug("Entering response().");
  const listeners = {};
  const res = {
    statusCode: HttpStatus.OK,
    headers: {},
    once: function (event, fn) {
      listeners[event] = fn;
    },
    set: function (name, value) {
      res.headers[String(name)] = String(value);
      return res;
    },
    finish: function () {
      res.writableFinished = true;
      if (listeners.finish) {
        listeners.finish();
      }
      if (listeners.close) {
        listeners.close();
      }
    },
    close: function () {
      if (listeners.close) {
        listeners.close();
      }
    }
  };
  log.debug("Leaving response().");
  return res;
}

function enforceInput(sub, realm, id, res, box) {
  log.debug("Entering enforceInput().");
  log.debug("Leaving enforceInput().");
  return {
    document: 'account', operationId: PROBE, method: 'POST',
    req: { headers: { 'iya-transaction-id': id },
           socket: { remoteAddress: '192.0.2.9' } },
    res: res, caller: caller(sub, realm),
    refuse: function (r, status, code, errors, extra) {
      box.status = status;
      box.code = code;
      box.error = extra && extra.error;
    }
  };
}

// Sixteen enforce() calls of one identifier released together; the count
// of handlers that would run and the refusals of the rest.
async function race(reg, sub, realm, id) {
  log.debug("Entering race().");
  const b = barrier();
  const boxes = [];
  const responses = [];
  const runs = [];
  for (let i = 0; i < RACERS; i++) {
    const box = {};
    const res = response();
    boxes.push(box);
    responses.push(res);
    runs.push(b.gate.then(function () {
      return reg.enforce(enforceInput(sub, realm, id, res, box));
    }));
  }
  b.open();
  const won = await Promise.all(runs);
  // The winner's handler "ran": its response finishes 200 and settles
  // COMPLETED. A loser's finish settles nothing.
  responses.forEach(function (res) {
    res.finish();
  });
  await flush();
  log.debug("Leaving race().");
  return {
    winners: won.filter(Boolean).length,
    losers: boxes.filter(function (box, i) {
      return !won[i];
    })
  };
}

async function onTheMap(t) {
  log.debug("Entering onTheMap().");
  t.log.info('=== 0. the map, sixteen racers, twenty rounds ===');
  const reg = new Transactions(depsWith(null));
  let rounds = 0;
  for (let round = 0; round < 20; round++) {
    const sub = 'urn:uuid:map-race-' + round;
    const made = await reg.create({
      document: 'account', caller: caller(sub, 'default'),
      body: { operation: PROBE, type: 'api' }, req: {}
    });
    const r = await race(reg, sub, 'default', made.body.transactionId);
    if (r.winners === 1 && r.losers.every(function (box) {
      return box.code === 'STS-TXN-0010';
    })) {
      rounds++;
    }
  }
  t.equal(rounds, 20, '0. every round on the map has one winner and ' +
          'fifteen replays');
  log.debug("Leaving onTheMap().");
}

async function tableFor(pool, engine) {
  log.debug("Entering tableFor().");
  const objects = engine === 'mariadb'
    ? require('../persistence/schema_mariadb').SCHEMA_OBJECTS
    : require('../persistence/persistence_postgres').SCHEMA_OBJECTS;
  const ours = objects.filter(function (o) {
    return /\bsts_transactions\b/.test(o.statement);
  });
  for (let i = 0; i < ours.length; i++) {
    await pool.query(ours[i].statement, []);
  }
  log.debug("Leaving tableFor().");
  return ours.length;
}

async function against(t, url, engine) {
  log.debug("Entering against(). " + engine);
  t.log.info('=== ' + engine + ' at ' + url.replace(/:[^:@/]*@/, ':***@') +
             ' ===');
  const layer = require('../persistence/knex_store');
  const dialect = require('../persistence/sql_dialect').create(engine);
  const pool = layer.openPool({ connectionString: url, engine: engine },
                              { max: RACERS });
  const store = portable.forDriver({ dialect: dialect, pool: pool });
  const realm = 'txn-sql-' + crypto.randomBytes(4).toString('hex');
  try {
    const built = await tableFor(pool, engine);
    t.check(built >= 6, engine + ': the table and its indexes are there',
            String(built));

    // A. the bare statement.
    let clean = 0;
    for (let round = 0; round < 25; round++) {
      const idHash = hashOf('a-' + realm + '-' + round);
      const bind = {
        idHash: idHash, statusHash: hashOf('s-' + realm + '-' + round),
        type: 'api', realm: realm, clientId: 'c', subject: 'urn:uuid:a',
        sessionId: 'sid-a', operation: PROBE, resource: '', ttlMs: 600000,
        origin: ''
      };
      await store.insertTransaction(bind);
      const b = barrier();
      const ids = [];
      const runs = [];
      for (let i = 0; i < RACERS; i++) {
        const redemptionId = crypto.randomBytes(16).toString('base64url');
        ids.push(redemptionId);
        runs.push(b.gate.then(function () {
          return store.redeemTransaction(Object.assign({}, bind,
            { redemptionId: redemptionId }));
        }));
      }
      b.open();
      const answers = await Promise.all(runs);
      const winners = answers.map(function (a, i) {
        return a && a.redeemed ? ids[i] : null;
      }).filter(Boolean);
      const row = await store.readByIdHash(idHash);
      if (winners.length === 1 && row && row.redemption === 'REDEEMED' &&
          row.outcome === 'PENDING' && row.redemptionId === winners[0]) {
        clean++;
      }
    }
    t.equal(clean, 25, 'A. ' + engine + ': in every one of 25 rounds ' +
            'exactly one of ' + RACERS + ' concurrent redeems won, and the ' +
            'row names it');

    // B. the registry with the store as its writer.
    const reg = new Transactions(depsWith(store));
    let good = 0;
    for (let round = 0; round < 10; round++) {
      const sub = 'urn:uuid:b-' + round;
      const made = await reg.create({
        document: 'account', caller: caller(sub, realm),
        body: { operation: PROBE, type: 'api' }, req: {}
      });
      if (!made.ok) {
        t.check(false, 'B. ' + engine + ': create', JSON.stringify(made));
        break;
      }
      const r = await race(reg, sub, realm, made.body.transactionId);
      if (r.winners === 1 && r.losers.every(function (box) {
        return box.status === HttpStatus.CONFLICT && box
          .code === 'STS-TXN-0010';
      })) {
        good++;
      } else {
        t.log.info('B round ' + round + ': ' + JSON.stringify(r));
      }
    }
    t.equal(good, 10, 'B. ' + engine + ': through the registry, one ' +
            'handler ran in each of 10 rounds and every loser was 409 ' +
            'STS-TXN-0010');

    // C. a closed connection.
    const abortSub = 'urn:uuid:c-abort';
    const made = await reg.create({
      document: 'account', caller: caller(abortSub, realm),
      body: { operation: PROBE, type: 'api' }, req: {}
    });
    const res = response();
    const box = {};
    t.equal(await reg.enforce(enforceInput(abortSub, realm,
      made.body.transactionId, res, box)), true,
    'C1. ' + engine + ': the redeem wins');
    res.close();
    await flush();
    const after = await store.readByIdHash(hashOf(made.body.transactionId));
    t.check(after && after.redemption === 'REDEEMED' &&
            after.outcome === 'UNKNOWN',
            'C2. ' + engine + ': a connection closed before the response ' +
            'finished leaves the row REDEEMED and UNKNOWN',
            JSON.stringify(after));
    res.finish();
    await flush();
    const later = await store.readByIdHash(hashOf(made.body.transactionId));
    t.equal(later && later.outcome, 'UNKNOWN',
            'C3. ' + engine + ': a later finish changes nothing');

    // D. the bounded, per-realm live count. B and C left settled or
    // pending rows; count a fresh realm so the numbers are exact.
    const other = realm + '-d';
    for (let i = 0; i < 5; i++) {
      await store.insertTransaction({
        idHash: hashOf('d-' + other + '-' + i),
        statusHash: hashOf('ds-' + other + '-' + i), type: 'api',
        realm: other, clientId: 'c', subject: 'urn:uuid:d',
        sessionId: 'sid-d', operation: PROBE, resource: '',
        ttlMs: 600000, origin: ''
      });
    }
    t.equal(await store.countLiveTransactions(other, 3), 3,
            'D1. ' + engine + ': five issued rows count as three when the ' +
            'cap asked is three');
    t.equal(await store.countLiveTransactions(other, 100), 5,
            'D2. ' + engine + ': and as five under a larger cap');
    t.equal(await store.countLiveTransactions(other + '-none', 100), 0,
            'D3. ' + engine + ': another realm counts none of them');
    const settled = await store.countLiveTransactions(realm, 1000);
    t.equal(settled, 25,
            'D4. ' + engine + ': in the race realm only A\'s 25 rows, ' +
            'pending with no response to settle them, are live; B\'s ' +
            'COMPLETED rows and C\'s UNKNOWN row are not');

    // E. the retire statement.
    const old = hashOf('a-' + realm + '-0');
    await pool.query(engine === 'mariadb'
      ? 'UPDATE sts_transactions SET redeemed_at = redeemed_at - 600000 ' +
        'WHERE id_hash = ?'
      : 'UPDATE sts_transactions SET redeemed_at = redeemed_at - 600000 ' +
        'WHERE id_hash = $1', [old]);
    const retired = await store.retirePendingTransactions(300000);
    const aged = await store.readByIdHash(old);
    const young = await store.readByIdHash(hashOf('a-' + realm + '-1'));
    t.check(retired >= 1 && aged.outcome === 'UNKNOWN' &&
            aged.redemption === 'REDEEMED' && young.outcome === 'PENDING',
            'E. ' + engine + ': a pending row older than the bound is ' +
            'retired to UNKNOWN and a young one is left pending',
            JSON.stringify({ retired: retired, aged: aged.outcome,
                             young: young.outcome }));
  } finally {
    const del = engine === 'mariadb'
      ? 'DELETE FROM sts_transactions WHERE realm IN (?, ?)'
      : 'DELETE FROM sts_transactions WHERE realm IN ($1, $2)';
    await pool.query(del, [realm, realm + '-d']).catch(function (err) {
      log.debug("Caught in against(): " + ((err && err.message) || err));
    });
    await pool.end().catch(function (err) {
      log.debug("Caught in against(): " + ((err && err.message) || err));
    });
  }
  log.debug("Leaving against().");
}

async function run(t) {
  log.debug("Entering run().");
  await onTheMap(t);
  const pgUrl = process.env.STS_TEST_POSTGRES_URL || '';
  if (pgUrl) {
    await against(t, pgUrl, 'postgres');
  } else {
    t.log.info('=== A-E. PostgreSQL skipped: STS_TEST_POSTGRES_URL names ' +
               'no database (the in-process suite has none) ===');
  }
  const mariaUrl = process.env.STS_TEST_MARIADB_URL || '';
  if (mariaUrl) {
    await against(t, mariaUrl, 'mariadb');
  } else {
    t.log.info('=== A-E. MariaDB skipped: STS_TEST_MARIADB_URL names no ' +
               'database ===');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'transaction_registry_sql',
  describe: 'exactly one of many concurrent redeems of one transaction ' +
    'identifier wins, on the map and on the SQL statements against a real ' +
    'PostgreSQL or MariaDB when one is named (#2482)',
  run: run
};
