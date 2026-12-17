// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: commit_outcome.js
//
// ===========================================================================
// A COMMIT WHOSE ANSWER WAS LOST IS RESOLVED BY READING (ASVS 5.0.0 2.3.3,
// #1590 P5). `persistence_postgres.js`, THE COMMIT WHOSE ANSWER WAS LOST.
//
//   A  every change row of one transaction carries its number, `txn`, and
//      each transaction has its own, rising
//   B  the connection lost at COMMIT, and the transaction IS in the store:
//      settled as committed (the save resolves), counted, asked with its
//      own origin, number and server process
//   B2 the COMMIT finishes and its server process leaves between the two
//      reads: committed (the process is read first, the log after it, in
//      a statement of its own)
//   C  lost at COMMIT, not in the store, its server process gone: rolled
//      back, the original error goes on, NOT in doubt
//   D  not in the store while its server process is still there: asked
//      again, then IN DOUBT (the error marked `inDoubt`)
//   E  the store cannot be read: in doubt
//   F  a COMMIT refused with a SQLSTATE that means rolled back (23505) is
//      not asked about at all
//   G  CONCURRENCY: twenty transactions whose COMMIT answers are all lost
//      at once, half of which committed: each is resolved by its own
//      number, and no answer leaks to another
//   H  the schema: `txn` on both engines' tables, added to an existing
//      store by each driver's open, and recorded by both upgrade scripts
//
// Over `tests/cluster_lww_stores.js`'s database double, in a CHILD
// PROCESS: it installs the `pg` double, which is process-wide.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'commit_outcome',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_COMMIT_OUTCOME_CHILD';
const PID = 4242;

// A failure of the socket: no SQLSTATE, as node-pg rejects a lost
// connection.
function lostConnection() {
  log.debug("Entering lostConnection().");
  log.debug("Leaving lostConnection().");
  return new Error('Connection terminated unexpectedly');
}

async function childMain() {
  log.debug("Entering childMain().");
  const seen = [];
  const check = function (ok, what, detail) {
    seen.push({ ok: !!ok, what: what,
                detail: detail === undefined ? '' : String(detail) });
  };
  let threw = '';
  try {
    const lww = require('./cluster_lww_stores');
    const db = lww.fakeDatabase();
    const inner = db.query;
    // What the next COMMIT does: null (commits), or
    // { lose: true, keep: bool } — the answer lost, the rows kept (it
    // committed) or taken out of the log (it rolled back) — or
    // { error: err } refused outright.
    db.commits = [];
    // A COMMIT planned `late`: its rows are not in the log when it fails,
    // and land the moment the server process is next looked for, as a
    // COMMIT that finishes and leaves between two reads.
    db.late = [];
    // How the read-back is answered: 'log' (from the log; the server
    // process gone), 'alive' (from the log; the process still there), or
    // 'throw'.
    db.readMode = 'log';
    db.asked = [];
    // Each connection's transaction numbers, from its change rows: a
    // transaction "rolled back" takes only its own rows out of the log.
    const numbers = new WeakMap();
    db.on = function (who, sql, params) {
      const text = String(sql).replace(/\s+/g, ' ').trim();
      if (text === 'BEGIN') {
        numbers.set(who, new Set());
      }
      if (/^INSERT INTO sts_changes/.test(text) && numbers.has(who)) {
        numbers.get(who).add(params[params.length - 1]);
      }
      if (text === 'COMMIT' && db.commits.length) {
        const plan = db.commits.shift();
        if (plan && plan.error) {
          return Promise.reject(plan.error);
        }
        if (plan && plan.lose) {
          if (plan.late) {
            const mine = numbers.get(who) || new Set();
            db.late = db.late.concat(db.log.filter(function (row) {
              return mine.has(row.txn);
            }));
          }
          if (!plan.keep) {
            const mine = numbers.get(who) || new Set();
            db.log = db.log.filter(function (row) {
              return !mine.has(row.txn);
            });
          }
          return Promise.reject(lostConnection());
        }
      }
      // The server process: a late COMMIT finishes, and the process
      // leaves, as it is read.
      const lookAtProcess = function () {
        if (db.late.length) {
          db.log = db.log.concat(db.late);
          db.late = [];
          return false;
        }
        return db.readMode === 'alive';
      };
      if (/^SELECT EXISTS \(SELECT 1 FROM pg_stat_activity/.test(text)) {
        db.asked.push(['alive'].concat(params));
        if (db.readMode === 'throw') {
          return Promise.reject(lostConnection());
        }
        return Promise.resolve({ rows: [{ alive: lookAtProcess() }],
                                 rowCount: 1 });
      }
      if (/^SELECT EXISTS \(SELECT 1 FROM sts_changes WHERE origin/
          .test(text)) {
        db.asked.push(['found'].concat(params));
        if (db.readMode === 'throw') {
          return Promise.reject(lostConnection());
        }
        // The log is read in the snapshot the statement starts with ...
        const found = db.log.some(function (row) {
          return row.origin === params[0] && row.txn === params[1];
        });
        // ... and a statement that also asks for the process reads it
        // later (the one-statement form this test holds the driver from).
        const answer = { found: found };
        if (/pg_stat_activity/.test(text)) {
          answer.alive = lookAtProcess();
        }
        return Promise.resolve({ rows: [answer], rowCount: 1 });
      }
      return inner.call(db, sql, params);
    };
    db.query = function (sql, params) {
      return db.on(null, sql, params);
    };
    const pg = lww.fakePg(db);
    pg.Client.prototype.processID = PID;
    pg.Client.prototype.query = function (sql, params) {
      return db.on(this, sql, params);
    };
    require('./tools/store_double').install(pg);
    const driver = require('../persistence/persistence_postgres').create({
      url: 'postgres://sts_app@localhost:5432/sts',
      log: require('bunyan').createLogger({ name: 'q', level: 'fatal' }) });
    const save = function (n) {
      const set = {};
      set['audit.maxEvents'] = String(n);
      return driver.saveOverrides(set, { set: set, cleared: [] });
    };
    const since = function (mark) {
      return db.log.slice(mark);
    };

    // A.
    let mark = db.log.length;
    await driver.saveRealms([{ id: 'co', name: 'co', description: 'x',
      createdAt: new Date().toISOString(), overrides: { a: '1' } }], null);
    await save(1);
    const aRows = since(mark);
    const txns = aRows.map(function (row) {
      return row.txn;
    });
    check(aRows.length >= 2 && txns.every(function (one) {
      return typeof one === 'number' && one > 0;
    }) && txns[txns.length - 1] > txns[0],
          'A. every change row carries its transaction\'s number, and the ' +
          'next transaction\'s is higher', JSON.stringify(aRows));

    // B.
    mark = db.log.length;
    let before = driver.commitOutcomes();
    db.asked = [];
    db.commits.push({ lose: true, keep: true });
    let b = null;
    try {
      await save(2);
      b = 'resolved';
    } catch (e) {
      log.debug("Caught in childMain() B: " + ((e && e.message) || e));
      b = e;
    }
    const bRow = since(mark)[0] || {};
    check(b === 'resolved' &&
          driver.commitOutcomes().committed === before.committed + 1,
          'B. lost at COMMIT and in the store: settled as committed',
          b === 'resolved' ? JSON.stringify(driver.commitOutcomes())
            : (b && b.message));
    check(db.asked.length === 2 && db.asked[0][0] === 'alive' &&
          db.asked[0][1] === PID && db.asked[1][0] === 'found' &&
          db.asked[1][1] === bRow.origin && db.asked[1][2] === bRow.txn,
          'B. asked once, its server process first and then its own origin ' +
          'and number, in two statements',
          JSON.stringify({ asked: db.asked, row: bRow }));

    // B2. The COMMIT finishes and its process leaves between the reads.
    before = driver.commitOutcomes();
    db.commits.push({ lose: true, keep: false, late: true });
    let b2 = null;
    try {
      await save(7);
      b2 = 'resolved';
    } catch (e) {
      log.debug("Caught in childMain() B2: " + ((e && e.message) || e));
      b2 = e;
    }
    check(b2 === 'resolved' &&
          driver.commitOutcomes().committed === before.committed + 1 &&
          driver.commitOutcomes().rolledBack === before.rolledBack,
          'B2. a COMMIT that finished, its process gone, between the two ' +
          'reads: committed, never rolled back',
          b2 === 'resolved' ? JSON.stringify(driver.commitOutcomes())
            : (b2 && b2.message));

    // C.
    before = driver.commitOutcomes();
    db.commits.push({ lose: true, keep: false });
    let c = null;
    try {
      await save(3);
    } catch (e) {
      log.debug("Caught in childMain() C: " + ((e && e.message) || e));
      c = e;
    }
    check(c && /terminated unexpectedly/.test(c.message) && !c.inDoubt &&
          driver.commitOutcomes().rolledBack === before.rolledBack + 1,
          'C. not in the store and its process gone: rolled back, the ' +
          'original error, not in doubt',
          c ? c.message + ' inDoubt=' + c.inDoubt : 'resolved');

    // D.
    before = driver.commitOutcomes();
    db.asked = [];
    db.readMode = 'alive';
    db.commits.push({ lose: true, keep: false });
    let d = null;
    try {
      await save(4);
    } catch (e) {
      log.debug("Caught in childMain() D: " + ((e && e.message) || e));
      d = e;
    }
    db.readMode = 'log';
    // In doubt is a transient failure: the flush keeps the unit's rows and
    // writes them again; only a permanent data error drops (rolls back) a
    // unit's writes.
    check(d && !require('../persistence/sql_dialect').isPermanentDataError(d),
          'D. an in-doubt COMMIT is not a permanent data error, so no ' +
          'unit is rolled back over it; its rows are written again',
          d ? d.message : 'resolved');
    check(d && d.inDoubt === true && db.asked.filter(function (one) {
      return one[0] === 'alive';
    }).length === 5 &&
          driver.commitOutcomes().inDoubt === before.inDoubt + 1,
          'D. not in the store while its process is still there: asked ' +
          'five times, then in doubt',
          (d ? 'inDoubt=' + d.inDoubt : 'resolved') + ' asked=' +
          db.asked.length);

    // E.
    before = driver.commitOutcomes();
    db.readMode = 'throw';
    db.commits.push({ lose: true, keep: true });
    let e1 = null;
    try {
      await save(5);
    } catch (e) {
      log.debug("Caught in childMain() E: " + ((e && e.message) || e));
      e1 = e;
    }
    db.readMode = 'log';
    check(e1 && e1.inDoubt === true &&
          driver.commitOutcomes().inDoubt === before.inDoubt + 1,
          'E. the store cannot be read: in doubt',
          e1 ? 'inDoubt=' + e1.inDoubt : 'resolved');

    // F.
    before = driver.commitOutcomes();
    const refused = Object.assign(new Error('duplicate key value'),
                                  { code: '23505', severity: 'ERROR' });
    db.commits.push({ error: refused });
    let f = null;
    try {
      await save(6);
    } catch (e) {
      log.debug("Caught in childMain() F: " + ((e && e.message) || e));
      f = e;
    }
    check(f === refused && driver.commitOutcomes().asked === before.asked,
          'F. a COMMIT refused with a rollback SQLSTATE is not asked about',
          JSON.stringify(driver.commitOutcomes()));

    // G.
    before = driver.commitOutcomes();
    for (let i = 0; i < 20; i += 1) {
      db.commits.push({ lose: true, keep: i % 2 === 0 });
    }
    const outcomes = await Promise.all(Array.from({ length: 20 },
      function (unused, i) {
        return save(100 + i).then(function () {
          return 'committed';
        }, function (e) {
          return e && e.inDoubt ? 'in-doubt' : 'rolled-back';
        });
      }));
    const after = driver.commitOutcomes();
    check(after.committed - before.committed === 10 &&
          after.rolledBack - before.rolledBack === 10 &&
          after.inDoubt === before.inDoubt &&
          outcomes.filter(function (one) {
            return one === 'committed';
          }).length === 10,
          'G. twenty lost answers at once, half committed: each resolved by ' +
          'its own number', JSON.stringify({ outcomes: outcomes,
                                              before: before, after: after }));

    // H.
    const root = path.join(__dirname, '..');
    const read = function (rel) {
      return fs.readFileSync(path.join(root, rel), 'utf8');
    };
    const pgColumns = require('../persistence/persistence_postgres')
      .SCHEMA_COLUMNS;
    const mariaColumns = require('../persistence/schema_mariadb')
      .SCHEMA_COLUMNS;
    const hasTxn = function (list) {
      return (list || []).some(function (one) {
        return one.table === 'sts_changes' && one.column === 'txn';
      });
    };
    check(hasTxn(pgColumns) && hasTxn(mariaColumns),
          'H. both engines\' drivers add sts_changes.txn to a store that ' +
          'lacks it');
    check(/ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn bigint;/
      .test(read('postgres/upgrade-1.1.0.sql')) &&
          /VALUES \(35\)/.test(read('postgres/upgrade-1.1.0.sql')) &&
          /ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn BIGINT;/
            .test(read('mariadb/upgrade-1.1.0.sql')) &&
          /VALUES \(35\)/.test(read('mariadb/upgrade-1.1.0.sql')),
          'H. and both upgrade scripts add it and record version 35');
    const altered = [];
    await require('../persistence/open_mariadb').addColumns({
      query: function (sql) {
        if (/information_schema\.COLUMNS/.test(sql)) {
          return Promise.resolve({ rows: [
            { tbl: 'sts_changes', name: 'seq' }] });
        }
        altered.push(sql);
        return Promise.resolve({ rows: [] });
      }
    }, require('bunyan').createLogger({ name: 'q', level: 'fatal' }), []);
    check(altered.length === 1 &&
          /ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn BIGINT/
            .test(altered[0]),
          'H. a MariaDB store without it is given it at open',
          JSON.stringify(altered));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  fs.writeFileSync(process.env.PROBE_OUT,
                   JSON.stringify({ seen: seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-co-'));
  const outFile = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { PROBE_OUT: outFile,
                                               LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 180000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child reported nothing', 'status ' + child.status + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving run().");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length >= 11, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG]) {
  childMain();
}

module.exports = {
  name: 'commit_outcome',
  describe: 'a COMMIT whose answer was lost is resolved by reading its ' +
            'change row back (#1590 P5): committed, rolled back, or in ' +
            'doubt and written again',
  run: run
};
