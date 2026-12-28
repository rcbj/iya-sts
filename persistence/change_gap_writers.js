// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: change_gap_writers.js
//
// ---------------------------------------------------------------------------
// WHO COULD STILL WRITE A ROW OF THE CHANGE LOG (#3459).
//
// A number of `sts_changes.seq` is drawn BEFORE its row exists, so "the log
// has no such row" does not say that there will be none. The driver's
// `changeGapsGone()` therefore asks this first, and for the row afterwards. No
// answer here rests on a time: a writer may stand still for as long as it
// likes.
//
// PostgreSQL: who holds the lock an INSERT takes on the table before it draws
// a number, and keeps to the end of its transaction (`pg_locks`, which any
// account may read). It is let go after the commit is visible, so the look at
// the log that follows sees every row they committed. NOT the oldest open
// transaction id: `nextval()` gives the transaction an id only when it writes
// to the WAL, once in 32 numbers, so a writer between its number and its row
// may have none. A PREPARED transaction keeps its lock too, and once the
// server was restarted under another name, `-1/` and its id. Somebody who
// holds the lock and writes nothing counts as well: nobody can tell.
//
// MariaDB: the statements running now. WHAT FOLLOWS IS READ FROM MariaDB
// 11.8, the version this service supports and its `mariadb` mode runs (the
// functions named are in that branch of MariaDB/server); another version's
// counting has to be read again before it is relied on. The server reserves
// the numbers of a
// statement and then writes its rows, so a statement that has ended has
// written them, and the look at the log reads uncommitted rows. A statement
// is named by its connection and its query id, which the server gives every
// command but a ping and a statistics request.
//   * An account sees its own statements in PROCESSLIST. Those of ANOTHER
//     account (the owner running an upgrade script, somebody at a prompt, an
//     application sharing the server) it sees only with the PROCESS
//     privilege, which the service's own account does not have by default.
//     Holding it, every statement is listed and none is unseen; it also shows
//     the account every other account's statement text, values included.
//   * How MANY run any account may ask: Threads_running is the number of the
//     server's threads whose command is not Sleep (`calc_sum_callback()` in
//     `sql/sql_show.cc`), the same set PROCESSLIST lists from. A thread is
//     taken as counted only when it is in both lists of one look, under the
//     same query id and command, and that command is not one PROCESSLIST
//     shows for something else ("Busy", "Killed") or one that keeps the old
//     query id ("Ping", "Statistics"), and the thread was running a statement
//     in both (its text is shown) or is one of the server's own that never
//     sleeps. The server sets a new command before its query id
//     (`dispatch_command()`) and takes the text away before the thread
//     sleeps, so such a thread was running when the count was taken: what is
//     taken as listed is never more than what was counted.
//   * The server's own threads are counted and listed only with PROCESS: the
//     event scheduler when it is on, and a sender per connected replica
//     (`Slaves_connected`, the smaller of two looks). What is not listed of
//     them is taken off the count. Any other of its threads that runs on
//     (a replication applier, when the store's server is itself a replica)
//     is unseen without PROCESS, and the numbers wait until the account holds
//     it. A count that comes out below zero means one of those was taken off
//     and was not there: nobody can say then.
//   * On a busy server a statement often starts between the looks, so it is
//     asked a few times before the answer is "cannot say".
//   * The server's own threads write no number of this server's sequence: a
//     replication applier writes rows its source numbered, and a store whose
//     change log is written on two servers is not supported.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({
  name: 'sts-change-gap-writers',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// How often the count is asked for before it is left for the next time, and
// how many holders are named to an operator.
const LOOKS = 10;
const NAMED = 5;

// Every thread this account may see, each look of it.
const LISTED = "SELECT CONCAT(ID, ':', QUERY_ID) AS v, COMMAND AS c, " +
  "IF(INFO IS NULL, '0', '1') AS i, USER AS u FROM " +
  'information_schema.PROCESSLIST';
const COUNTED = 'SELECT VARIABLE_VALUE AS v FROM ' +
  'information_schema.GLOBAL_STATUS WHERE VARIABLE_NAME = ';
const ONE_LOOK = "SELECT 'before' AS k, v, c, i, u FROM (" + LISTED +
  ') a UNION ALL ' +
  "SELECT 'fed', v, NULL, NULL, NULL FROM (" + COUNTED +
  "'SLAVES_CONNECTED') b UNION ALL " +
  "SELECT 'running', v, NULL, NULL, NULL FROM (" + COUNTED +
  "'THREADS_RUNNING') c UNION ALL " +
  "SELECT 'fed', v, NULL, NULL, NULL FROM (" + COUNTED +
  "'SLAVES_CONNECTED') d UNION ALL " +
  "SELECT 'events', IF(@@event_scheduler = 'ON', '1', '0'), NULL, NULL, " +
  'NULL UNION ALL ' +
  "SELECT 'after', v, c, i, u FROM (" + LISTED + ') e';
// Shown for a thread, and not what it is doing: not taken as counted.
const NOT_COUNTED = ['Sleep', 'Busy', 'Killed', 'Ping', 'Statistics'];
// The server's own threads, which never sleep and show no statement.
const STEADY = ['Daemon', 'Binlog Dump', 'Slave_IO', 'Slave_SQL',
                'Slave_worker'];
// The statements that may write a row: every thread this account sees but
// itself, sleeping ones and the server's own (see above).
const WRITERS = "SELECT CONCAT(ID, ':', QUERY_ID) AS v FROM " +
  "information_schema.PROCESSLIST WHERE COMMAND NOT IN ('Sleep', 'Daemon', " +
  "'Binlog Dump', 'Slave_IO', 'Slave_SQL', 'Slave_worker') AND ID <> " +
  'CONNECTION_ID()';

const LOCKS = "locktype = 'relation' AND database = (SELECT oid FROM " +
  'pg_database WHERE datname = current_database()) AND relation = ' +
  "'sts_changes'::regclass AND mode = 'RowExclusiveLock' AND granted";

/**
 * What one look at a MariaDB server says.
 *
 * @param rows - the rows of ONE_LOOK, `{ k, v, c, i, u }`
 * @returns how many statements may be running that this account cannot see
 */
function readLook(rows) {
  log.debug("Entering readLook().");
  const of = function (kind) {
    log.debug("Entering of(). " + kind);
    const out = rows.filter(function (row) {
      return row.k === kind;
    });
    log.debug("Leaving of(). " + out.length);
    return out;
  };
  const after = new Map();
  of('after').forEach(function (row) {
    after.set(String(row.v), row);
  });
  let listed = 0;
  let events = 0;
  let senders = 0;
  of('before').forEach(function (row) {
    const later = after.get(String(row.v));
    const command = String(row.c);
    if (!later || String(later.c) !== command ||
        NOT_COUNTED.indexOf(command) >= 0 ||
        (STEADY.indexOf(command) < 0 &&
         (String(row.i) !== '1' || String(later.i) !== '1'))) {
      return;
    }
    listed += 1;
    if (command === 'Daemon' && String(row.u) === 'event_scheduler') {
      events += 1;
    } else if (command === 'Binlog Dump') {
      senders += 1;
    }
  });
  const fed = of('fed').map(function (row) {
    return Number(row.v);
  });
  const count = of('running');
  // A count that is not there is not a count of none.
  const running = count.length === 1 ? Number(count[0].v) : Infinity;
  const scheduler = Number((of('events')[0] || {}).v || 0);
  const unseen = running - listed - Math.max(0, scheduler - events) -
    Math.max(0, (fed.length === 2 ? Math.min(fed[0], fed[1]) : 0) - senders);
  log.debug("Leaving readLook(). " + unseen);
  // Below zero, a thread was taken off that was not counted, and another
  // may be hidden behind it.
  return Number.isFinite(unseen) && unseen >= 0 ? unseen : 1;
}

/**
 * Who could write a row of the change log now.
 *
 * @param client - a connection of the writer
 * @param postgres - whether the store is PostgreSQL
 * @returns a promise of `{ ids, always, unseen }`: the names of the writers,
 *   those that count for a number noted earlier too, and whether there may be
 *   some this account cannot see
 */
async function writersNow(client, postgres) {
  log.debug("Entering writersNow().");
  if (postgres) {
    const ids = (await client.query('SELECT DISTINCT virtualtransaction AS ' +
      'id FROM pg_locks WHERE ' + LOCKS)).rows.map(function (row) {
      return String(row.id);
    });
    log.debug("Leaving writersNow(). " + ids.length);
    return { ids: ids, unseen: false, always: ids.filter(function (id) {
      return id.startsWith('-1/');
    }) };
  }
  let unseen = 1;
  for (let i = 0; i < LOOKS && unseen; i++) {
    unseen = readLook((await client.query(ONE_LOOK)).rows);
  }
  // What ended before this list has written its rows, and the look at the log
  // comes after it.
  const ids = (await client.query(WRITERS)).rows.map(function (row) {
    return String(row.v);
  });
  log.debug("Leaving writersNow(). " + unseen + " unseen.");
  return { ids: ids, always: [], unseen: unseen > 0 };
}

/**
 * Names, for an operator, what may hold a number back.
 *
 * @param client - a connection of the writer
 * @param postgres - whether the store is PostgreSQL
 * @param gap - `{ mark }` as `changeGapsGone()` gave it back
 * @returns a promise of a sentence part, never empty
 */
async function holdersOf(client, postgres, gap) {
  log.debug("Entering holdersOf().");
  const mark = Array.isArray(gap && gap.mark) ? gap.mark : [];
  if (postgres) {
    // Another account's state and start are hidden from this one; its
    // process, name and application are not.
    const rows = (await client.query('SELECT DISTINCT l.virtualtransaction ' +
      'AS id, a.pid, a.usename, a.application_name, a.state, ' +
      'a.xact_start::text AS since FROM pg_locks l LEFT JOIN ' +
      'pg_stat_activity a ON a.pid = l.pid WHERE ' + LOCKS)).rows
      .filter(function (row) {
        return mark.indexOf(String(row.id)) >= 0;
      });
    const names = rows.filter(function (row) {
      return row.pid;
    }).map(function (row) {
      return 'server process ' + row.pid + ' of ' + row.usename +
        (row.application_name ? ' (' + row.application_name + ')' : '') +
        (row.state ? ', ' + row.state : '') +
        (row.since ? ', in a transaction since ' + row.since : '');
    });
    if (names.length < rows.length) {
      const held = (await client.query('SELECT gid, owner, prepared::text AS ' +
        'since FROM pg_prepared_xacts WHERE database = current_database() ' +
        'ORDER BY prepared')).rows;
      held.forEach(function (row) {
        names.push('prepared transaction "' + row.gid + '" of ' + row.owner +
                   ', since ' + row.since);
      });
    }
    log.debug("Leaving holdersOf(). " + names.length);
    return names.slice(0, NAMED).join('; ') ||
      'a transaction that has ended meanwhile';
  }
  try {
    const open = (await client.query('SELECT t.trx_mysql_thread_id AS id, ' +
      'CAST(t.trx_started AS CHAR) AS since, p.USER AS usename FROM ' +
      'information_schema.INNODB_TRX t LEFT JOIN ' +
      'information_schema.PROCESSLIST p ON p.ID = t.trx_mysql_thread_id ' +
      'WHERE t.trx_mysql_thread_id <> CONNECTION_ID() ORDER BY ' +
      't.trx_started LIMIT ' + NAMED)).rows;
    if (open.length) {
      log.debug("Leaving holdersOf(). " + open.length);
      return 'one of the open transactions, the oldest first: ' +
        open.map(function (row) {
          return 'connection ' + row.id + ' of ' + (row.usename || '?') +
            ' since ' + row.since;
        }).join('; ');
    }
  } catch (e) {
    // The service's account has no PROCESS privilege: said below instead.
    log.debug("Caught in holdersOf(): " + ((e && e.message) || e));
  }
  const now = await writersNow(client, false);
  if (now.unseen) {
    log.debug("Leaving holdersOf(). Unseen.");
    return 'a statement of another account, or a thread of the server, ' +
      'which this one may not see: look in information_schema.PROCESSLIST ' +
      'and INNODB_TRX as an administrator, or grant this account PROCESS, ' +
      'which lets it see every statement';
  }
  log.debug("Leaving holdersOf().");
  return mark.length
    ? 'a statement of this account that is still running, query ' +
      mark.slice(0, NAMED).join(', ')
    : 'a transaction that has written it and is open: look in ' +
      'information_schema.INNODB_TRX as an administrator';
}

module.exports = {
  writersNow: writersNow,
  holdersOf: holdersOf,
  readLook: readLook
};
