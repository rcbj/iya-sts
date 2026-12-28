// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: change_log_late_commit.js
//
// ===========================================================================
// EVERY CHANGE OF A TRANSACTION THAT COMMITS LATE IS APPLIED, AGAINST A REAL
// DATABASE (#3459).
//
// A change-log number is drawn when its row is written and becomes visible
// when its transaction commits. The follower (`persistence_replication.js`)
// and the driver are the service's own here; the other process is a plain
// connection that holds its transaction open while a third commits past it.
// On PostgreSQL when STS_TEST_POSTGRES_URL names one the test may create a
// schema in, and on MariaDB when STS_TEST_MARIADB_URL names a server it may
// create a database and an account on. Skipped without one; what needs no
// database is `change_log_jump.js`'s.
//
//   1. three thousand changes held behind a later commit are all applied by
//      the first pull after their commit, each once;
//   2. a run held open for longer than any age is not given up, and is
//      applied when it commits; one that rolls back is given up, and only
//      then, and the position moves past it;
//   3. a process that starts while a transaction is open applies what that
//      transaction commits, though its numbers are below the head;
//   4. a number whose row is not written yet is not taken for a rolled-back
//      one: the writer has drawn it and stands still before the row, on
//      PostgreSQL in a transaction without an id, on MariaDB waiting for a
//      lock; nor, on PostgreSQL, is a prepared transaction's, nor, on MariaDB,
//      one that another account's statement is to write. On MariaDB an idle
//      server, its event scheduler on or off, answers that nothing runs
//      unseen, another account's statement is counted though not listed, and
//      with PROCESS it is listed;
//   5. a start on a log whose beginning the trim removed finds no run there,
//      with readers and without, and still finds what an open transaction
//      holds just above it, and below a position a reader row of an earlier
//      release reports.
//
// A writer that is to stand still is waited for by what the server says of
// it (a lock wait), never by a fixed time. On MariaDB the service's side runs
// under an account with rights on the tables and no PROCESS, which is all its
// own has.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const knexStore = require('../persistence/knex_store');
const { dialled } = require('./tools/database_url');
const postgres = require('../persistence/persistence_postgres');
const replication = require('../persistence/persistence_replication');
const gapWriters = require('../persistence/change_gap_writers');

const log = require('bunyan').createLogger({ name: 'change_log_late_commit',
  level: process.env.LOG_LEVEL || 'info' });

const QUIET = { debug: function () {}, info: function () {},
                warn: function () {}, error: function () {} };
const ROWS = 3000;
// How often, and how many times, a test looks for a writer to have reached
// the place it is to stand still at.
const POLL_MS = 20;
const POLLS = 500;

// Asks `probe` until it answers something true, and fails saying what it
// saw last when it never does: a writer that is to stand still is waited
// for by what the server says of it, never by a fixed time.
async function waitFor(what, probe) {
  log.debug("Entering waitFor(). " + what);
  let last = null;
  for (let i = 0; i < POLLS; i++) {
    last = await probe();
    if (last && last.ok) {
      log.debug("Leaving waitFor(). After " + i + " looks.");
      return last;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, POLL_MS);
    });
  }
  log.debug("Leaving waitFor(). It never happened.");
  throw new Error(what + ' did not happen in ' + (POLL_MS * POLLS / 1000) +
                  ' s; the server said last: ' + JSON.stringify(last));
}

// Whether the MariaDB connection `id` is an INSERT waiting for a row lock,
// asked of `client`, which must be able to see it.
async function insertWaiting(client, id) {
  log.debug("Entering insertWaiting(). " + id);
  const rows = (await client.query("SELECT 'thread' AS k, STATE AS v FROM " +
    'information_schema.PROCESSLIST WHERE ID = ' + Number(id) + " AND " +
    "INFO LIKE 'INSERT%' UNION ALL SELECT 'waits', VARIABLE_VALUE FROM " +
    'information_schema.GLOBAL_STATUS WHERE VARIABLE_NAME = ' +
    "'INNODB_ROW_LOCK_CURRENT_WAITS'")).rows;
  const of = function (kind) {
    log.debug("Entering of(). " + kind);
    const one = rows.filter(function (row) {
      return row.k === kind;
    })[0];
    log.debug("Leaving of().");
    return one ? String(one.v) : null;
  };
  const out = { state: of('thread'), waits: Number(of('waits')) };
  out.ok = out.state === 'Update' && out.waits >= 1;
  log.debug("Leaving insertWaiting(). " + out.ok);
  return out;
}

// What a connection of the service's own account says of who could write
// now.
async function writersSeen(url) {
  log.debug("Entering writersSeen().");
  const client = knexStore.openConnection(dialled(url));
  await client.connect();
  try {
    log.debug("Leaving writersSeen().");
    return await gapWriters.writersNow(client, false);
  } finally {
    await client.end();
  }
}

// The change log's own two tables, as this line's schema file has them.
function tablesOf(engine) {
  log.debug("Entering tablesOf().");
  const text = fs.readFileSync(path.join(__dirname, '..', engine,
                                         'schema.sql'), 'utf8');
  const out = [];
  ['sts_changes', 'sts_change_readers'].forEach(function (name) {
    const found = new RegExp('^CREATE TABLE IF NOT EXISTS ' + name +
                             ' \\([\\s\\S]*?^\\)[^;]*;', 'm').exec(text);
    out.push(found[0]);
  });
  (text.match(/^ALTER TABLE sts_changes ADD COLUMN[^;]*;/mg) || [])
    .forEach(function (one) {
      out.push(one);
    });
  log.debug("Leaving tablesOf().");
  return out;
}

// `count` changes in one statement on one connection.
function insert(engine, client, origin, from, count) {
  log.debug("Entering insert().");
  const values = [];
  const rows = [];
  for (let i = 0; i < count; i++) {
    const n = values.push(origin, 'late-' + (from + i));
    rows.push(engine === 'postgres'
      ? '($' + (n - 1) + ", 'directory', '', $" + n + ')'
      : "(?, 'directory', '', ?)");
  }
  log.debug("Leaving insert().");
  return client.query('INSERT INTO sts_changes (origin, kind, realm, ' +
                      (engine === 'postgres' ? 'key' : '`key`') +
                      ') VALUES ' + rows.join(', '), values);
}

// A follower over a driver of its own, and what it applied.
async function follow(url, engine) {
  log.debug("Entering follow().");
  // VERIFIED against the CA file the engine's variable names, as every
  // connection of this test is: a server that requires TLS refuses one in
  // the clear.
  const caFile = process.env[engine === 'mariadb' ? 'STS_TEST_MARIADB_CA'
    : 'STS_TEST_POSTGRES_CA'] || '';
  const driver = postgres.create({ url: url, engine: engine, log: QUIET,
    verifyTls: true,
    tlsCa: caFile ? fs.readFileSync(caFile, 'utf8') : '' });
  const follower = replication.createReplication('late');
  const seen = new Map();
  const started = await follower.start(driver, {
    directory: function (change) {
      seen.set(change.key, (seen.get(change.key) || 0) + 1);
    }
  });
  log.debug("Leaving follow().");
  return { driver: driver, follower: follower, seen: seen, started: started,
           close: async function () {
             await follower.stop();
             follower.reset();
             await driver.close();
           } };
}

// MariaDB only: the writer is ANOTHER account, whose statements the service's
// own account cannot see. How many run is all it can ask.
async function anotherAccount(t, pool, driver, adminUrl, accountUrl,
                              grant) {
  log.debug("Entering anotherAccount().");
  const writers = knexStore.openPool(dialled(adminUrl),
                                     { max: 2 });
  const slow = await writers.connect();
  const watcher = await writers.connect();
  const other = await pool.connect();
  let writing = null;
  try {
    const idle = await writersSeen(accountUrl);
    t.check(!idle.unseen && idle.ids.length === 0,
            '4e. a server where nothing runs answers that nothing runs ' +
            'unseen', JSON.stringify(idle));
    const scheduled = await pool.query('SET GLOBAL event_scheduler = ON')
      .then(function () {
        return true;
      }, function (e) {
        log.debug("Caught in anotherAccount(): " + ((e && e.message) || e));
        return false;
      });
    if (scheduled) {
      const withEvents = await writersSeen(accountUrl);
      await pool.query('SET GLOBAL event_scheduler = OFF');
      t.check(!withEvents.unseen, "4f. and so it does with the server's " +
              'event scheduler on, which this account does not see',
              JSON.stringify(withEvents));
    } else {
      t.log.info('4f. skipped: this account may not start the event ' +
                 'scheduler');
    }
    await insert('mariadb', pool, 'third', 1, 1);
    const top = Number((await pool.query('SELECT MAX(seq) AS top FROM ' +
                                         'sts_changes')).rows[0].top);
    const id = (await slow.query('SELECT CONNECTION_ID() AS id')).rows[0].id;
    await other.query('SET SESSION TRANSACTION ISOLATION LEVEL ' +
                      'REPEATABLE READ');
    await other.query('BEGIN');
    await other.query('SELECT seq FROM sts_changes WHERE seq >= ' + top +
                      ' FOR UPDATE');
    writing = insert('mariadb', slow, 'admin', 0, 1);
    await waitFor("another account's INSERT waiting for its row lock",
                  function () {
                    return insertWaiting(watcher, id);
                  });
    const running = await writersSeen(accountUrl);
    t.check(running.unseen, "4g. A STATEMENT OF ANOTHER ACCOUNT IS COUNTED " +
            'though not listed', JSON.stringify(running));
    const kept = await askedTwice(driver, top + 1);
    const named = await driver.changeGapHolders({ mark: [] });
    t.check(!kept.gone && kept.writers === 0 && /another account/.test(named),
            "4h. NOR IS ONE THAT ANOTHER ACCOUNT'S STATEMENT IS TO WRITE, " +
            'which this one cannot see, and it is said', JSON.stringify(
              [kept, named]));
    const granted = grant ? await pool.query('GRANT PROCESS ON *.* TO ' +
                                             grant).then(function () {
      return true;
    }, function (e) {
      log.debug("Caught in anotherAccount(): " + ((e && e.message) || e));
      return false;
    }) : false;
    if (granted) {
      const seeing = await writersSeen(accountUrl);
      await pool.query('REVOKE PROCESS ON *.* FROM ' + grant);
      t.check(!seeing.unseen && seeing.ids.some(function (one) {
        return one.indexOf(id + ':') === 0;
      }), '4i. with PROCESS the account sees that statement and names it, ' +
              'and nothing is unseen', JSON.stringify(seeing));
    } else {
      t.log.info('4i. skipped: this account may not grant PROCESS');
    }
    await other.query('ROLLBACK');
    await writing;
    writing = null;
  } finally {
    if (writing) {
      await other.query('ROLLBACK');
      await writing;
    }
    slow.release(new Error('used up'));
    watcher.release(new Error('used up'));
    other.release(new Error('used up'));
    await writers.end();
  }
  log.debug("Leaving anotherAccount().");
}

// What the driver says of the next number, asked twice: the first question
// only notes who could write it.
async function askedTwice(driver, seq) {
  log.debug("Entering askedTwice().");
  const first = (await driver.changeGapsGone([{ lo: seq, hi: seq,
                                                mark: null }]))[0];
  const second = first.gone ? first
    : (await driver.changeGapsGone([{ lo: seq, hi: seq,
                                      mark: first.mark }]))[0];
  log.debug("Leaving askedTwice().");
  return { gone: second.gone, writers: second.mark.length,
           holders: second.gone ? '' : await driver.changeGapHolders(second) };
}

async function beforeItsRow(t, engine, pool, driver, url, adminUrl,
                            grantee) {
  log.debug("Entering beforeItsRow().");
  const nextOf = async function () {
    log.debug("Entering nextOf().");
    await insert(engine, pool, 'third', 1, 1);
    const top = await pool.query('SELECT MAX(seq) AS top FROM sts_changes');
    log.debug("Leaving nextOf().");
    return Number(top.rows[0].top) + 1;
  };
  // The writer is another process of this service: the same account.
  const writers = knexStore.openPool(dialled(url), { max: 1 });
  const slow = await writers.connect();
  const other = await pool.connect();
  let writing = null;
  try {
    let before = '';
    if (engine === 'postgres') {
      // The trigger runs after the row's number is drawn and before the row
      // is written, and stands there while the other connection has the lock.
      await pool.query('CREATE FUNCTION stand_still() RETURNS trigger ' +
        "LANGUAGE plpgsql AS 'BEGIN IF NEW.origin = ''slow'' THEN PERFORM " +
        "pg_advisory_xact_lock_shared(3459); END IF; RETURN NEW; END'");
      await pool.query('CREATE TRIGGER stand_still BEFORE INSERT ON ' +
        'sts_changes FOR EACH ROW EXECUTE FUNCTION stand_still()');
      await other.query('SELECT pg_advisory_lock(3459)');
      before = (await slow.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
      // Two in a row: the sequence writes to the WAL, and so gives the
      // transaction an id, only once in thirty-two numbers.
      await nextOf();
    }
    const seq = await nextOf();
    if (engine !== 'postgres') {
      before = (await slow.query('SELECT CONNECTION_ID() AS id')).rows[0].id;
      await other.query('SET SESSION TRANSACTION ISOLATION LEVEL ' +
                        'REPEATABLE READ');
      await other.query('BEGIN');
      await other.query('SELECT seq FROM sts_changes WHERE seq >= ' +
                        (seq - 1) + ' FOR UPDATE');
    }
    writing = insert(engine, slow, 'slow', 0, 1);
    // Until the server says the writer stands where it is to: on PostgreSQL
    // in the trigger, waiting for the advisory lock; on MariaDB in the
    // INSERT, waiting for the row lock.
    await waitFor('the writer standing still after its number', engine ===
      'postgres' ? async function () {
        log.debug("Entering the writer's look.");
        const row = (await pool.query('SELECT wait_event_type AS type, ' +
          'wait_event AS event FROM pg_stat_activity WHERE pid = $1',
                                      [before])).rows[0] || {};
        log.debug("Leaving the writer's look.");
        return { ok: row.type === 'Lock' && row.event === 'advisory',
                 type: row.type || null, event: row.event || null };
      } : function () {
        return insertWaiting(pool, before);
      });
    if (engine === 'postgres') {
      const row = (await other.query('SELECT backend_xid::text AS xid, ' +
        '(SELECT last_value FROM sts_changes_seq_seq) AS last FROM ' +
        'pg_stat_activity WHERE pid = $1', [before])).rows[0];
      t.check(Number(row.last) === seq && row.xid === null,
              '4a. a writer has drawn the number and its transaction has no ' +
              'id yet', JSON.stringify(row));
    }
    const standing = await askedTwice(driver, seq);
    t.check(!standing.gone && standing.writers > 0 &&
            (engine === 'postgres'
              ? standing.holders.indexOf('process ' + before + ' of ') >= 0
              : /this account that is still running/.test(standing.holders)),
            '4b. A NUMBER WHOSE ROW IS STILL TO BE WRITTEN IS NOT GIVEN UP, ' +
            'and what holds it is named',
            JSON.stringify(standing));
    await other.query(engine === 'postgres'
      ? 'SELECT pg_advisory_unlock(3459)' : 'ROLLBACK');
    await writing;
    writing = null;
    const written = (await pool.query('SELECT origin FROM sts_changes WHERE ' +
                                      'seq = ' + seq)).rows[0];
    t.equal(written && written.origin, 'slow', '4c. and it was that number');
    if (engine === 'postgres') {
      const open = Number((await pool.query('SHOW max_prepared_transactions'))
        .rows[0].max_prepared_transactions);
      if (open > 0) {
        const name = 'late_' + process.pid;
        const at = await nextOf();
        await slow.query('BEGIN');
        await insert(engine, slow, 'other', 0, 1);
        const early = (await driver.changeGapsGone([
          { lo: at, hi: at, mark: null }]))[0];
        await slow.query("PREPARE TRANSACTION '" + name + "'");
        const kept = (await driver.changeGapsGone([
          { lo: at, hi: at, mark: early.mark }]))[0];
        const named = await driver.changeGapHolders(kept);
        await slow.query("ROLLBACK PREPARED '" + name + "'");
        const ended = await askedTwice(driver, at);
        t.check(!kept.gone && ended.gone && named.indexOf(name) > 0,
                "4d. a prepared transaction's is kept until somebody ends " +
                'it, also when noted before, and it is named',
                JSON.stringify([kept, named, ended]));
      } else {
        t.log.info('4d. skipped: this server prepares no transactions');
      }
    }
  } finally {
    if (writing) {
      await other.query(engine === 'postgres'
        ? 'SELECT pg_advisory_unlock(3459)' : 'ROLLBACK');
      await writing;
    }
    slow.release(new Error('used up'));
    await writers.end();
    other.release(new Error('used up'));
  }
  if (engine !== 'postgres') {
    await anotherAccount(t, pool, driver, adminUrl, url, grantee);
  }
  log.debug("Leaving beforeItsRow().");
}

// 5. What a start finds below the head of a log the trim has removed the
// beginning of: not a run there, and still a run an open transaction holds
// just above it. The trim removes what is below every reader's position, so
// the readers are put there first.
async function trimmedStart(t, engine, pool, driver, begin, end) {
  log.debug("Entering trimmedStart(). " + engine);
  await insert(engine, pool, 'third', 900003, 3);
  const top = Number((await pool.query('SELECT MAX(seq) AS top FROM ' +
                                       'sts_changes')).rows[0].top);
  const readers = (await pool.query('SELECT origin, node_id, applied, ' +
    'started_at, reported_at FROM sts_change_readers')).rows;
  const putBack = async function (applied) {
    log.debug("Entering putBack().");
    await pool.query('DELETE FROM sts_change_readers');
    for (const one of readers) {
      await pool.query('INSERT INTO sts_change_readers (origin, node_id, ' +
        'applied, started_at, reported_at) VALUES (' + (engine === 'postgres'
          ? '$1, $2, $3, $4, $5' : '?, ?, ?, ?, ?') + ')',
                       [one.origin, one.node_id,
                        applied === null ? one.applied : applied,
                        // A position its reader vouches for, as this
                        // release writes one.
                        applied === null ? one.started_at : -applied - 1,
                        one.reported_at]);
    }
    log.debug("Leaving putBack().");
  };
  try {
    await putBack(top);
    await pool.query('DELETE FROM sts_changes WHERE seq < ' + top);
    t.equal(JSON.stringify(await driver.changeGapsBelow(top)), '[]',
            '5a. WHAT THE TRIM REMOVED IS NOT A RUN at a start');
    await pool.query('DELETE FROM sts_change_readers');
    t.equal(JSON.stringify(await driver.changeGapsBelow(top)), '[]',
            '5b. nor when no reader is left to say how far it is');
    await putBack(top);
    const held = await begin();
    await insert(engine, held, 'other', 40000, 5);
    await insert(engine, pool, 'third', 900006, 1);
    const head = Number((await pool.query('SELECT MAX(seq) AS top FROM ' +
                                          'sts_changes')).rows[0].top);
    const below = await driver.changeGapsBelow(head);
    await end(held, 'ROLLBACK');
    t.check(below.length === 1 && below[0].lo === top + 1 &&
            below[0].hi === head - 1,
            '5c. AND WHAT AN OPEN TRANSACTION HOLDS JUST ABOVE IT STILL IS',
            JSON.stringify([top, below, head]));
    // A reader row as an earlier release writes it: the time it started,
    // and a position this test puts past a number still open.
    const late = await begin();
    await insert(engine, late, 'other', 50000, 5);
    await insert(engine, pool, 'third', 900007, 1);
    const last = Number((await pool.query('SELECT MAX(seq) AS top FROM ' +
                                          'sts_changes')).rows[0].top);
    await pool.query('DELETE FROM sts_change_readers');
    await pool.query('INSERT INTO sts_change_readers (origin, node_id, ' +
      'applied, started_at, reported_at) VALUES (' + (engine === 'postgres'
        ? '$1, $2, $3, $4, $5' : '?, ?, ?, ?, ?') + ')',
                     ['earlier-release', '', last, Date.now(), Date.now()]);
    const earlier = await driver.changeGapsBelow(last);
    await end(late, 'ROLLBACK');
    t.check(earlier.some(function (run) {
      return run.lo <= last - 5 && run.hi >= last - 1;
    }), '5d. A POSITION AN EARLIER RELEASE REPORTED IS NOT TAKEN AS THE ' +
            'FLOOR, and what is open below it is still found',
            JSON.stringify([last, earlier]));
    // The rows of an entry, by count and by the sum of their numbers.
    const inside = (await pool.query('SELECT seq FROM sts_changes WHERE seq ' +
      'BETWEEN ' + top + ' AND ' + last + ' ORDER BY seq')).rows
      .map(function (row) {
        return Number(row.seq);
      });
    const sum = String(inside.reduce(function (total, seq) {
      return total + BigInt(seq);
    }, BigInt(0)));
    const asked = await driver.changeGapsMoved([
      { lo: top, hi: last, present: inside.length, presentSum: sum },
      { lo: top, hi: last, present: inside.length,
        presentSum: String(BigInt(sum) + BigInt(1)) },
      { lo: top, hi: last, present: inside.length + 1, presentSum: sum }]);
    t.check(inside.length > 0 && JSON.stringify(asked) ===
            JSON.stringify([false, true, true]),
            '5e. AN ENTRY IS UNCHANGED ONLY WITH THE SAME COUNT AND THE SAME ' +
            'SUM of its numbers', JSON.stringify([inside, asked]));
  } finally {
    await putBack(null);
  }
  log.debug("Leaving trimmedStart().");
}

async function claims(t, engine, url, accountUrl, grantee) {
  log.debug("Entering claims(). " + engine);
  const pool = knexStore.openPool(dialled(url), { max: 6 });
  const realNow = Date.now;
  const open = [];
  const follows = [];
  const begin = async function () {
    log.debug("Entering begin().");
    const client = await pool.connect();
    await client.query('BEGIN');
    open.push(client);
    log.debug("Leaving begin().");
    return client;
  };
  const end = async function (client, how) {
    log.debug("Entering end().");
    await client.query(how);
    client.release();
    open.splice(open.indexOf(client), 1);
    log.debug("Leaving end().");
  };
  const later = function (ms) {
    log.debug("Entering later(). " + ms);
    const at = realNow.call(Date) + ms;
    Date.now = function () {
      return at;
    };
    log.debug("Leaving later().");
  };
  try {
    for (const ddl of tablesOf(engine)) {
      await pool.query(ddl);
    }
    await insert(engine, pool, 'other', -1, 1);
    const one = await follow(accountUrl || url, engine);
    follows.push(one);
    t.equal(one.started.coordinating, true, '0. the follower reads this log');

    t.log.info('=== ' + engine + ' 1. three thousand behind a later one ===');
    const held = await begin();
    for (let i = 0; i < ROWS; i += 1000) {
      await insert(engine, held, 'other', i, 1000);
    }
    await insert(engine, pool, 'third', 900000, 1);
    await one.follower.pull();
    t.equal(one.seen.size, 1, '1a. while it is open only the later change ' +
            'is applied');
    await end(held, 'COMMIT');
    await one.follower.pull();
    t.equal(one.seen.size, ROWS + 1, '1b. ONE PULL AFTER ITS COMMIT EVERY ' +
            'CHANGE IS APPLIED');
    t.equal(Math.max.apply(null, Array.from(one.seen.values())), 1,
            '1c. and none twice');
    t.equal(one.follower.status().holeRanges + one.follower.status().holes, 0,
            '1d. and nothing is missing any more');

    t.log.info('=== ' + engine + ' 2. held for long, and rolled back ===');
    const slow = await begin();
    await insert(engine, slow, 'other', 10000, 1500);
    const lost = await begin();
    await insert(engine, lost, 'other', 20000, 1500);
    await insert(engine, pool, 'third', 900001, 1);
    await one.follower.pull();
    const below = one.follower.status().appliedSeq;
    for (const minutes of [3, 20, 60]) {
      later(minutes * 60000);
      await one.follower.pull();
    }
    const waiting = one.follower.status();
    t.check(waiting.holesAbandoned === 0 && waiting.appliedSeq === below,
            '2a. AN HOUR LATER NEITHER IS GIVEN UP while its transaction is ' +
            'open, and the position the trim goes by stays below them',
            JSON.stringify([waiting.holesAbandoned, waiting.appliedSeq,
                            below]));
    await end(lost, 'ROLLBACK');
    later(61 * 60000);
    await one.follower.pull();
    const before = one.seen.size;
    await end(slow, 'COMMIT');
    await one.follower.pull();
    t.equal(one.seen.size - before, 1500, '2b. the one that commits after ' +
            'all is applied, every change of it');
    for (const minutes of [62, 63]) {
      later(minutes * 60000);
      await one.follower.pull();
    }
    const after = one.follower.status();
    t.check(after.holesAbandoned === 1500 && after.appliedSeq === below + 3001,
            '2c. THE ONE THAT ROLLED BACK IS GIVEN UP, those numbers and no ' +
            'others, and the position moves past them',
            JSON.stringify([after.holesAbandoned, after.appliedSeq - below]));
    Date.now = realNow;

    t.log.info('=== ' + engine + ' 3. a start beside an open one ===');
    const early = await begin();
    await insert(engine, early, 'other', 30000, 1200);
    await insert(engine, pool, 'third', 900002, 1);
    // The position the first follower reports goes out after a pull and is
    // not waited for, so it is waited for here, until the log says it.
    const reached = one.follower.status().appliedSeq;
    await waitFor('the first follower\'s position in the log',
                  async function () {
      log.debug("Entering the readers' look.");
      await one.follower.reportPosition(true);
      const low = Number((await pool.query('SELECT MIN(applied) AS low ' +
        'FROM sts_change_readers')).rows[0].low);
      log.debug("Leaving the readers' look.");
      return { ok: low >= reached, low: low, reached: reached };
    });
    const two = await follow(accountUrl || url, engine);
    follows.push(two);
    // The run rolled back in 2 is below the position the first follower
    // reported, and so is not missing for anybody.
    t.check(two.follower.status().holeRanges === 1,
            '3a. a process that starts now knows what is missing below the ' +
            'head, from the lowest position a reader reported',
            JSON.stringify([two.follower.status().appliedSeq,
                            two.follower.status().holeRanges]));
    await end(early, 'COMMIT');
    await two.follower.pull();
    t.equal(two.seen.size, 1200, '3b. AND APPLIES IT ONCE IT IS COMMITTED');

    t.log.info('=== ' + engine + ' 4. a number before its row ===');
    await beforeItsRow(t, engine, pool, one.driver, accountUrl || url,
                       url, grantee);

    t.log.info('=== ' + engine + ' 5. a start on a trimmed log ===');
    await trimmedStart(t, engine, pool, one.driver, begin, end);
  } finally {
    Date.now = realNow;
    for (const client of open.slice()) {
      await end(client, 'ROLLBACK');
    }
    for (const one of follows) {
      await one.close();
    }
    await pool.end();
  }
  log.debug("Leaving claims().");
}

async function onPostgres(t) {
  log.debug("Entering onPostgres().");
  const url = process.env.STS_TEST_POSTGRES_URL || '';
  if (!url) {
    t.log.info('=== skipped: STS_TEST_POSTGRES_URL names no database ===');
    log.debug("Leaving onPostgres(). Skipped.");
    return;
  }
  const schema = 'change_log_late_' + process.pid;
  const admin = knexStore.openConnection(dialled(url));
  await admin.connect();
  await admin.query('CREATE SCHEMA ' + schema);
  try {
    await claims(t, 'postgres', url + (url.indexOf('?') >= 0 ? '&' : '?') +
      'options=' + encodeURIComponent('-c search_path=' + schema));
  } finally {
    await admin.query('DROP SCHEMA ' + schema + ' CASCADE');
    await admin.end();
  }
  log.debug("Leaving onPostgres().");
}

async function onMariadb(t) {
  log.debug("Entering onMariadb().");
  const url = process.env.STS_TEST_MARIADB_URL || '';
  if (!url) {
    t.log.info('=== skipped: STS_TEST_MARIADB_URL names no database ===');
    log.debug("Leaving onMariadb(). Skipped.");
    return;
  }
  const scratch = 'change_log_late_' + process.pid;
  // Rights on the tables of its database and nothing on the server, which is
  // what `mariadb/schema.sql` gives the service's account.
  const secret = require('../common/crypto').randomUuid();
  const admin = knexStore.openConnection(dialled(url));
  await admin.connect();
  await admin.query('CREATE DATABASE ' + scratch);
  await admin.query("CREATE USER '" + scratch + "'@'%' IDENTIFIED BY '" +
                    secret + "'");
  await admin.query('GRANT SELECT, INSERT, UPDATE, DELETE ON ' + scratch +
                    ".* TO '" + scratch + "'@'%'");
  try {
    const scoped = url.replace(/\/[^/?]*(\?|$)/, '/' + scratch + '$1');
    await claims(t, 'mariadb', scoped,
                 scoped.replace(/\/\/[^@/]*@/, '//' + scratch + ':' + secret +
                                '@'), "'" + scratch + "'@'%'");
  } finally {
    await admin.query('DROP DATABASE ' + scratch);
    await admin.query("DROP USER '" + scratch + "'@'%'");
    await admin.end();
  }
  log.debug("Leaving onMariadb().");
}

async function run(t) {
  log.debug("Entering run().");
  const was = process.env.STS_PERSISTENCE_COORDINATE;
  process.env.STS_PERSISTENCE_COORDINATE = 'true';
  try {
    t.equal(tablesOf('postgres').length >= 2 &&
            tablesOf('mariadb').length >= 2, true,
            'both schema files name the change log and its readers');
    await onPostgres(t);
    await onMariadb(t);
  } finally {
    if (was === undefined) {
      delete process.env.STS_PERSISTENCE_COORDINATE;
    } else {
      process.env.STS_PERSISTENCE_COORDINATE = was;
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'change_log_late_commit',
  describe: 'every change of a transaction that commits late is applied, on ' +
            'a real PostgreSQL and MariaDB (#3459)',
  run: run
};
