// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/mariadb_double.js
//
// ===========================================================================
// A MARIADB THAT HOLDS ROWS, LOCKS THEM AND ROLLS THEM BACK (#1590 P4b).
//
// The other MariaDB doubles record statements and answer "one row". What a
// flush in one transaction has to be held to is what is IN THE STORE after a
// failure, so this one keeps the tables a flush writes — the realms, the
// settings, the directory's entries, key rows and counts, the claims and the
// change log — and gives them InnoDB's transaction behaviour at READ
// COMMITTED, as far as a double can:
//
//   * a written or FOR UPDATE row is LOCKED to the end of its transaction,
//     and another transaction's statement on it waits;
//   * a wait that closes a cycle is a DEADLOCK (1213), and the server has
//     rolled that WHOLE transaction back: what its connection sends next,
//     before a BEGIN, commits on its own, exactly as it would there — which
//     is how a body that swallows a deadlock would be caught;
//   * a lock wait past `lockWaitMs` is 1205, which undoes the STATEMENT and
//     leaves the transaction open (`innodb_rollback_on_timeout` off);
//   * a reader sees committed rows and its own transaction's.
//
// WHAT IT CANNOT SHOW: gap locks, and the shared lock a failed duplicate
// check leaves. Those were measured on a real server (persistence/CLAUDE.md).
//
// A statement is answered by its name (`/* sts:<name> */`), never by the
// text's spelling. One it does not know answers no rows, and is listed in
// `unknown`. `trace` is every statement, `{ who, name }`, `who` the
// connection's number and null for the pool.
//
// `failAt(n, errno)` fails the n-th statement sent on a held connection from
// now (BEGIN is not counted, COMMIT is) with that errno; `commits` is a
// queue of what the next COMMITs do: null, `{ lose: true, keep: bool }` (the
// answer lost, the transaction committed or not) or `{ error: err }`.
// `spared` is a connection number never chosen as a deadlock's victim.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'mariadb_double',
  level: process.env.LOG_LEVEL || 'info' });

const SEP = '\n';
const ENTRY = ['realm', 'dn_key', 'dn', 'attrs', 'origin', 'created_at',
               'modified_at', 'name_keys', 'mail_keys', 'uuid_keys',
               'class_keys', 'value_keys', 'attr_names', 'dek_keys'];
const ERRORS = {
  1105: ['ER_UNKNOWN_ERROR', 'HY000', 'Unknown error'],
  1062: ['ER_DUP_ENTRY', '23000', 'Duplicate entry'],
  1205: ['ER_LOCK_WAIT_TIMEOUT', 'HY000', 'Lock wait timeout exceeded; ' +
         'try restarting transaction'],
  1213: ['ER_LOCK_DEADLOCK', '40001', 'Deadlock found when trying to get ' +
         'lock; try restarting transaction'],
  1406: ['ER_DATA_TOO_LONG', '22001', 'Data too long for column \'dn\' at ' +
         'row 1'],
  1927: ['ER_CONNECTION_KILLED', '70100', 'Connection was killed']
};

/**
 * An error as `mysql2` rejects with it.
 *
 * @param errno - the server's number
 * @returns the error
 */
function mysqlError(errno) {
  log.debug("Entering mysqlError().");
  const known = ERRORS[errno];
  log.debug("Leaving mysqlError().");
  return Object.assign(new Error(known[2]),
    { errno: errno, code: known[0], sqlState: known[1], fatal: false });
}

/**
 * A socket that went away, as `mysql2` rejects with it.
 *
 * @returns the error
 */
function lostConnection() {
  log.debug("Entering lostConnection().");
  log.debug("Leaving lostConnection().");
  return Object.assign(new Error('Connection lost: The server closed the ' +
    'connection.'), { code: 'PROTOCOL_CONNECTION_LOST', fatal: true });
}

// `values` cut into rows of `width`.
function rowsOf(values, width) {
  log.debug("Entering rowsOf().");
  const out = [];
  for (let at = 0; at + width <= values.length; at += width) {
    out.push(values.slice(at, at + width));
  }
  log.debug("Leaving rowsOf().");
  return out;
}

/**
 * Builds the database.
 *
 * @param [options] - `lockWaitMs`, how long a wait lasts before 1205
 * @returns the database: `tables`, `changes`, `trace`, `unknown`,
 *   `commits`, `failAt()`, `snapshot()`, and `fakes()` for `store_double`
 */
function create(options) {
  log.debug("Entering create().");
  const lockWaitMs = (options && options.lockWaitMs) || 5000;
  const names = ['realms', 'appconfig', 'entries', 'keyrows', 'counts',
                 'claims'];
  const db = /** @type {any} */ ({
    tables: {}, changes: [], trace: [], unknown: new Set(), commits: [],
    deadlocks: 0, victims: [], spared: 0, timeouts: 0, waits: 0,
    failing: null, onError: null });
  names.forEach(function (name) {
    db.tables[name] = new Map();
  });
  let seq = 0;
  let connections = 0;
  // `table\nkey` to the transaction that holds it.
  const locks = new Map();
  // A transaction to the one it waits for, and the waiters to wake.
  const waitingFor = new Map();
  let waiters = [];

  const release = function (tx) {
    log.debug("Entering release().");
    Array.from(locks.keys()).forEach(function (id) {
      if (locks.get(id) === tx) {
        locks.delete(id);
      }
    });
    const woken = waiters;
    waiters = [];
    woken.forEach(function (wake) {
      wake();
    });
    log.debug("Leaving release().");
  };
  const undoTo = function (tx, mark) {
    log.debug("Entering undoTo().");
    while (tx.undo.length > mark) {
      const one = tx.undo.pop();
      if (one.had) {
        db.tables[one.table].set(one.key, one.row);
      } else {
        db.tables[one.table].delete(one.key);
      }
    }
    log.debug("Leaving undoTo().");
  };
  const rollback = function (tx) {
    log.debug("Entering rollback().");
    undoTo(tx, 0);
    tx.changes = [];
    release(tx);
    log.debug("Leaving rollback().");
  };
  const commit = function (tx) {
    log.debug("Entering commit().");
    tx.undo = [];
    tx.changes.forEach(function (row) {
      db.changes.push(row);
    });
    db.changes.sort(function (a, b) {
      return a.seq - b.seq;
    });
    tx.changes = [];
    release(tx);
    log.debug("Leaving commit().");
  };
  // Takes one row's lock, waiting for it: 1213 for a wait that closes a
  // cycle, 1205 for one that lasts too long. A loop, not a chain.
  const lock = async function (tx, table, key) {
    log.debug("Entering lock().");
    const id = table + SEP + key;
    const until = Date.now() + lockWaitMs;
    for (;;) {
      if (tx.killed) {
        waitingFor.delete(tx);
        log.debug("Leaving lock(). Chosen as the victim.");
        throw mysqlError(1213);
      }
      const holder = locks.get(id);
      if (!holder || holder === tx) {
        locks.set(id, tx);
        waitingFor.delete(tx);
        log.debug("Leaving lock().");
        return;
      }
      for (let at = holder; at; at = waitingFor.get(at)) {
        if (at === tx && tx.who === db.spared) {
          // The server may choose either side: the one waited for, here.
          if (!holder.killed) {
            holder.killed = true;
            // Out of the graph now: an edge left in it would make the
            // next walk of the cycle endless.
            waitingFor.delete(holder);
            db.deadlocks += 1;
            db.victims.push(holder.who);
            const woken = waiters;
            waiters = [];
            woken.forEach(function (wake) {
              wake();
            });
          }
          break;
        }
        if (at === tx) {
          waitingFor.delete(tx);
          db.deadlocks += 1;
          db.victims.push(tx.who);
          log.debug("Leaving lock(). A deadlock.");
          throw mysqlError(1213);
        }
      }
      if (Date.now() >= until) {
        waitingFor.delete(tx);
        db.timeouts += 1;
        log.debug("Leaving lock(). Timed out.");
        throw mysqlError(1205);
      }
      waitingFor.set(tx, holder);
      db.waits += 1;
      await new Promise(function (resolve) {
        const timer = setTimeout(resolve, Math.max(1, until - Date.now()));
        waiters.push(function () {
          clearTimeout(timer);
          resolve(null);
        });
      });
    }
  };
  // A row as `tx` may read it: its own, or the one last committed.
  const read = function (tx, table, key) {
    log.debug("Entering read().");
    const holder = locks.get(table + SEP + key);
    if (holder && holder !== tx) {
      const first = holder.undo.find(function (one) {
        return one.table === table && one.key === key;
      });
      if (first) {
        log.debug("Leaving read(). The committed row.");
        return first.had ? first.row : undefined;
      }
    }
    log.debug("Leaving read().");
    return db.tables[table].get(key);
  };
  const keysRead = function (tx, table) {
    log.debug("Entering keysRead().");
    const all = new Set(db.tables[table].keys());
    locks.forEach(function (holder, id) {
      if (id.indexOf(table + SEP) === 0) {
        all.add(id.slice(table.length + 1));
      }
    });
    log.debug("Leaving keysRead().");
    return Array.from(all).filter(function (key) {
      return read(tx, table, key) !== undefined;
    }).sort();
  };
  // Writes or (row undefined) deletes a row this transaction has locked.
  const put = function (tx, table, key, row) {
    log.debug("Entering put().");
    const map = db.tables[table];
    tx.undo.push({ table: table, key: key, had: map.has(key),
                   row: map.get(key) });
    if (row === undefined) {
      map.delete(key);
    } else {
      map.set(key, row);
    }
    log.debug("Leaving put().");
  };
  const answer = function (rows, n) {
    log.debug("Entering answer().");
    const count = n === undefined ? (rows || []).length : n;
    log.debug("Leaving answer().");
    return { rows: rows || [], rowCount: count, affectedRows: count };
  };
  // Deletes the rows at `keys`, answering how many there were.
  const removeAll = async function (tx, table, keys) {
    log.debug("Entering removeAll().");
    let n = 0;
    for (const key of keys) {
      if (read(tx, table, key) === undefined &&
          !locks.has(table + SEP + key)) {
        continue;
      }
      await lock(tx, table, key);
      if (db.tables[table].has(key)) {
        put(tx, table, key, undefined);
        n += 1;
      }
    }
    log.debug("Leaving removeAll().");
    return answer([], n);
  };
  const joined = function (parts) {
    log.debug("Entering joined().");
    log.debug("Leaving joined().");
    return parts.map(String).join(SEP);
  };
  const insertEntries = async function (tx, v, replace) {
    log.debug("Entering insertEntries().");
    let n = 0;
    for (const one of rowsOf(v, ENTRY.length)) {
      const key = joined(one.slice(0, 2));
      await lock(tx, 'entries', key);
      if (db.tables.entries.has(key) && !replace) {
        throw mysqlError(1062);
      }
      const row = {};
      ENTRY.forEach(function (column, i) {
        row[column] = one[i];
      });
      put(tx, 'entries', key, row);
      n += 1;
    }
    log.debug("Leaving insertEntries().");
    return answer([], n);
  };
  const width = function (text) {
    log.debug("Entering width().");
    log.debug("Leaving width().");
    return /sts_ldap_dek_counts/.test(text) ? 1 : 3;
  };
  const countKey = function (parts, shard) {
    log.debug("Entering countKey().");
    log.debug("Leaving countKey().");
    return joined(['c' + parts.length].concat(parts, [shard]));
  };

  // WHAT EACH NAMED STATEMENT DOES.
  const statements = {
    'store.loadRealms': function (tx) {
      return answer(keysRead(tx, 'realms').map(function (key) {
        return read(tx, 'realms', key);
      }));
    },
    'store.loadOverrides': function (tx) {
      return answer(keysRead(tx, 'appconfig').map(function (key) {
        return { key: key, value: read(tx, 'appconfig', key) };
      }));
    },
    'store.saveRealms.remove': function (tx, text, v) {
      return removeAll(tx, 'realms', [String(v[0])]);
    },
    'store.saveRealms.lock': async function (tx, text, v) {
      const id = String(v[0]);
      if (read(tx, 'realms', id) === undefined &&
          !locks.has('realms' + SEP + id)) {
        return answer([]);
      }
      await lock(tx, 'realms', id);
      const row = db.tables.realms.get(id);
      return answer(row ? [row] : []);
    },
    'store.saveRealms.update': async function (tx, text, v) {
      const id = String(v[v.length - 1]);
      await lock(tx, 'realms', id);
      const row = Object.assign({}, db.tables.realms.get(id));
      (/ set (.*) where /i.exec(text)[1].match(/`([a-z_]+)` = \?/g) || [])
        .forEach(function (one, i) {
          row[one.split('`')[1]] = v[i];
        });
      put(tx, 'realms', id, row);
      return answer([], 1);
    },
    'store.saveRealms.insert': async function (tx, text, v) {
      const row = {};
      /\(([^)]*)\) values/i.exec(text)[1].split(',')
        .forEach(function (one, i) {
          row[one.replace(/[` ]/g, '')] = v[i];
        });
      const id = String(row.id);
      await lock(tx, 'realms', id);
      if (db.tables.realms.has(id)) {
        return answer([], 0);
      }
      put(tx, 'realms', id, row);
      return answer([], 1);
    },
    'store.saveOverrides.clear': function (tx, text, v) {
      return removeAll(tx, 'appconfig', v.map(String));
    },
    'store.saveOverrides.set': async function (tx, text, v) {
      const key = String(v[0]);
      await lock(tx, 'appconfig', key);
      put(tx, 'appconfig', key, v[1]);
      return answer([], 1);
    },
    'store.recordChanges': function (tx, text, v) {
      const columns = /\(([^)]*)\) values/i.exec(text)[1].split(',')
        .map(function (one) {
          return one.replace(/[` ]/g, '');
        });
      rowsOf(v, columns.length).forEach(function (one) {
        const row = { seq: seq += 1 };
        columns.forEach(function (column, i) {
          row[column] = one[i];
        });
        tx.changes.push(row);
      });
      return answer([], v.length / columns.length);
    },
    // The change log read back, as an applier reads it (#3327).
    latestChangeSeq: function () {
      return answer([{ seq: seq }]);
    },
    changeCeiling: function () {
      return answer([{ seq: seq }]);
    },
    changesSince: function (tx, text, v) {
      return answer(db.changes.filter(function (row) {
        return row.seq > Number(v[0]);
      }).slice(0, Number(v[1])));
    },
    changesThroughGroups: function (tx, text, v) {
      return answer(db.changes.filter(function (row) {
        return row.seq > Number(v[0]);
      }));
    },
    'directory.readEntry': function (tx, text, v) {
      const row = read(tx, 'entries', joined(v.slice(0, 2)));
      return answer(row ? [row] : []);
    },
    'directory.lock': async function (tx, text, v) {
      const found = [];
      for (const pair of rowsOf(v, 2)) {
        const key = joined(pair);
        if (read(tx, 'entries', key) === undefined &&
            !locks.has('entries' + SEP + key)) {
          continue;
        }
        await lock(tx, 'entries', key);
        if (db.tables.entries.has(key)) {
          found.push(db.tables.entries.get(key));
        }
      }
      return answer(found);
    },
    'directory.insert': function (tx, text, v) {
      return insertEntries(tx, v, false);
    },
    'directory.insert.one': function (tx, text, v) {
      return insertEntries(tx, v, false);
    },
    'directory.replace': function (tx, text, v) {
      return insertEntries(tx, v, true);
    },
    'directory.delete': function (tx, text, v) {
      return removeAll(tx, 'entries', rowsOf(v, 2).map(joined));
    },
    // An entry's key rows are one row here, its list of `kind k`.
    'directory.keys.delete': function (tx, text, v) {
      return removeAll(tx, 'keyrows', rowsOf(v, 2).map(joined));
    },
    'directory.keys.insert': async function (tx, text, v) {
      for (const one of rowsOf(v, 4)) {
        const key = joined([one[0], one[3]]);
        await lock(tx, 'keyrows', key);
        const held = db.tables.keyrows.get(key) || [];
        put(tx, 'keyrows', key, held.concat([one[1] + ' ' + one[2]]).sort());
      }
      return answer([], v.length / 4);
    },
    'directory.fold.exists': function (tx, text, v) {
      const n = width(text);
      const shard = v[0];
      return answer(rowsOf(v.slice(1), n).filter(function (parts) {
        return read(tx, 'counts', countKey(parts, shard)) !== undefined;
      }).map(function (parts) {
        return n === 1 ? { dek_id: parts[0] }
          : { realm: parts[0], base_key: parts[1], attribute: parts[2] };
      }));
    },
    'directory.fold.ensure': async function (tx, text, v) {
      const n = width(text);
      for (const one of rowsOf(v, n + 1)) {
        const key = countKey(one.slice(0, n), one[n]);
        if (read(tx, 'counts', key) === undefined) {
          await lock(tx, 'counts', key);
          if (!db.tables.counts.has(key)) {
            put(tx, 'counts', key, 0);
          }
        }
      }
      return answer([], 0);
    },
    'directory.fold': async function (tx, text, v) {
      const n = width(text);
      const m = (v.length - 1) / (2 * n + 1);
      const shard = v[m * (n + 1)];
      let touched = 0;
      for (const one of rowsOf(v.slice(0, m * (n + 1)), n + 1)) {
        const key = countKey(one.slice(0, n), shard);
        await lock(tx, 'counts', key);
        if (db.tables.counts.has(key)) {
          put(tx, 'counts', key, db.tables.counts.get(key) +
                                 Number(one[n]));
          touched += 1;
        }
      }
      return answer([], touched);
    },
    'portable.releaseClaims': function (tx, text, v) {
      return removeAll(tx, 'claims', rowsOf(v, 4).map(joined));
    }
  };

  const nameOf = function (text) {
    log.debug("Entering nameOf().");
    const named = /\/\* sts:([A-Za-z.]+) \*\/\s*$/.exec(text);
    log.debug("Leaving nameOf().");
    return named ? named[1] : text.slice(0, 60);
  };
  // `who` null is the pool: a transaction of the one statement.
  const run = async function (who, sql, params) {
    log.debug("Entering run().");
    const text = String(sql && sql.text !== undefined ? sql.text : sql)
      .replace(/\s+/g, ' ').trim();
    const v = params || (sql && sql.values) || [];
    const name = nameOf(text);
    db.trace.push({ who: who ? who.threadId : null, name: name });
    // A round trip: without one, a flush is all microtasks and nothing else
    // runs between its statements.
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
    if (text === 'BEGIN') {
      who.tx = { who: who.threadId, undo: [], changes: [] };
      log.debug("Leaving run(). Begun.");
      return answer([]);
    }
    if (text === 'ROLLBACK') {
      if (who.tx) {
        rollback(who.tx);
        who.tx = null;
      }
      log.debug("Leaving run(). Rolled back.");
      return answer([]);
    }
    let failure = null;
    if (who && db.failing) {
      db.failing.left -= 1;
      if (db.failing.left === 0) {
        failure = mysqlError(db.failing.errno);
        db.failing = null;
      }
    }
    if (text === 'COMMIT') {
      const plan = db.commits.length ? db.commits.shift() : null;
      const tx = who.tx;
      who.tx = null;
      if (failure || (plan && (plan.error || !plan.keep))) {
        if (tx) {
          rollback(tx);
        }
        log.debug("Leaving run(). The COMMIT failed.");
        throw failure || plan.error || lostConnection();
      }
      if (tx) {
        commit(tx);
      }
      log.debug("Leaving run(). Committed.");
      if (plan) {
        throw lostConnection();
      }
      return answer([]);
    }
    const lone = !who || !who.tx;
    const tx = lone ? { who: null, undo: [], changes: [] } : who.tx;
    const mark = tx.undo.length;
    const marked = tx.changes.length;
    try {
      if (failure) {
        throw failure;
      }
      const act = statements[name];
      if (!act) {
        db.unknown.add(name);
      }
      const out = act ? await act(tx, text, v) : answer([]);
      if (lone) {
        commit(tx);
      }
      log.debug("Leaving run().");
      return out;
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
      if (lone || e.errno === 1213) {
        // A deadlock's victim is rolled back whole by the SERVER: the
        // connection has no transaction until it begins another.
        rollback(tx);
        if (who) {
          who.tx = null;
        }
      } else {
        undoTo(tx, mark);
        tx.changes.length = marked;
      }
      if (typeof db.onError === 'function') {
        db.onError(e, name);
      }
      log.debug("Leaving run(). Failed.");
      throw e;
    }
  };

  db.failAt = function (n, errno) {
    log.debug("Entering failAt().");
    db.failing = { left: n, errno: errno };
    log.debug("Leaving failAt().");
  };
  // Everything stored, as text that two states can be compared by. A
  // count's shard is chosen at random, so the shards are summed, and a sum
  // of zero is a row that counts nothing.
  db.snapshot = function () {
    log.debug("Entering snapshot().");
    const out = {};
    names.forEach(function (table) {
      out[table] = Array.from(db.tables[table].entries()).sort();
    });
    const sums = {};
    db.tables.counts.forEach(function (n, key) {
      const id = key.slice(0, key.lastIndexOf(SEP));
      sums[id] = (sums[id] || 0) + n;
    });
    out.counts = Object.keys(sums).sort().filter(function (id) {
      return sums[id] !== 0;
    }).map(function (id) {
      return [id, sums[id]];
    });
    out.changes = db.changes.length;
    log.debug("Leaving snapshot().");
    return JSON.stringify(out);
  };
  // The statements of each transaction since `mark`, and how it ended. A
  // transaction the server rolled back shows the ROLLBACK the driver sent.
  db.transactionsSince = function (mark) {
    log.debug("Entering transactionsSince().");
    const open = new Map();
    const out = [];
    db.trace.slice(mark).forEach(function (one) {
      if (one.who === null) {
        return;
      }
      if (one.name === 'BEGIN') {
        open.set(one.who, { names: [], end: '' });
        return;
      }
      const tx = open.get(one.who);
      if (!tx) {
        return;
      }
      if (one.name === 'COMMIT' || one.name === 'ROLLBACK') {
        tx.end = one.name;
        out.push(tx);
        open.delete(one.who);
        return;
      }
      tx.names.push(one.name);
    });
    log.debug("Leaving transactionsSince().");
    return out;
  };
  db.fakes = function () {
    log.debug("Entering fakes().");
    function FakeClient() {
      connections += 1;
      /** @type {any} */ (this).threadId = connections;
    }
    FakeClient.prototype.query = function (sql, params) {
      return run(this, sql, params);
    };
    FakeClient.prototype.release = function () {};
    FakeClient.prototype.on = function () {};
    FakeClient.prototype.removeListener = function () {};
    FakeClient.prototype.connect = function () {
      return Promise.resolve();
    };
    FakeClient.prototype.end = function () {
      return Promise.resolve();
    };
    function FakePool() {}
    FakePool.prototype.on = function () {};
    FakePool.prototype.connect = function () {
      return Promise.resolve(new FakeClient());
    };
    FakePool.prototype.query = function (sql, params) {
      return db.onPool ? db.onPool(sql, params, run)
        : run(null, sql, params);
    };
    FakePool.prototype.end = function () {
      return Promise.resolve();
    };
    log.debug("Leaving fakes().");
    return { Pool: FakePool, Client: FakeClient };
  };
  log.debug("Leaving create().");
  return db;
}

module.exports = { create: create, mysqlError: mysqlError,
                   lostConnection: lostConnection };
