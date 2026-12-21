// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: audit_realm_gone.js
//
// ===========================================================================
// A REALM'S AUDIT ROWS GO ONLY AFTER A REMOVAL THE APPLICATION ROLE CANNOT
// BACKDATE (#2585; ASVS 5.0.0 16.4.2).
//
// `sts_audit_purge_realm()` used to believe `sts_realms`, which the
// service's own database role writes: that role could mark a live realm
// retiring, or delete its row, and have the purge erase the realm's audit
// rows older than thirty days at once. It now asks `sts_audit_realm_gone`,
// which only the schema owner's trigger on `sts_realms` writes, on the
// server's clock, and deletes nothing until that says the realm went more
// than thirty days ago. These sections run the schema scripts' own
// statements against a real server, as the owner and as a least-privileged
// application role, each only when its variable names a server the test may
// create a schema (or database) and a role on — both dropped after:
//
//   P. PostgreSQL, STS_TEST_POSTGRES_URL. A live, a retiring and a deleted
//      realm are refused by the role's own purge; the role cannot write the
//      removal table, shadow it or `sts_realms` with a temporary table of
//      its own (a SECURITY DEFINER function searches `pg_temp` first unless
//      it is named last), or turn the trigger off; a removal older than the
//      floor purges the old rows and keeps the young one; a realm defined
//      again clears its claim.
//   M. MariaDB, STS_TEST_MARIADB_URL. The same, and a session `timestamp`
//      set thirty years ahead — which any account may SET, and which
//      UNIX_TIMESTAMP() with no argument reads — moves neither the floor
//      nor the removal time.
//
// The shape of the statements, which needs no server, is held by
// `tests/postgres_schema.js` and `tests/mariadb_schema.js`.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'audit_realm_gone',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const FLOOR_MS = 2592000000;

// The statements of a script, comment lines removed, each up to a `;` that
// is outside a dollar-quoted body.
function statementsOf(text) {
  log.debug("Entering statementsOf().");
  const body = text.split('\n').filter(function (line) {
    return !/^\s*--/.test(line) && !/^\s*\\/.test(line);
  }).join('\n');
  const out = [];
  let current = '';
  let quoted = false;
  for (let i = 0; i < body.length; i++) {
    if (body.slice(i, i + 2) === '$$') {
      quoted = !quoted;
      current += '$$';
      i += 1;
      continue;
    }
    if (body[i] === ';' && !quoted) {
      out.push(current.trim());
      current = '';
      continue;
    }
    current += body[i];
  }
  out.push(current.trim());
  log.debug("Leaving statementsOf().");
  return out.filter(function (one) {
    return one.length > 0;
  });
}

// The owner's audit objects from postgres/schema.sql: the path with
// `pg_temp` last, the floor, the removal table, its trigger function and
// trigger, the two functions, and the revokes from PUBLIC — in the script's
// order, the schema name substituted.
function postgresAuditStatements(schema) {
  log.debug("Entering postgresAuditStatements().");
  const sql = fs.readFileSync(path.join(ROOT, 'postgres', 'schema.sql'),
                              'utf8');
  const all = statementsOf(sql);
  const first = all.findIndex(function (one) {
    return /^SET search_path TO :"sts_schema", public, pg_temp$/.test(one);
  });
  const last = all.findIndex(function (one) {
    return /^REVOKE ALL ON FUNCTION sts_audit_purge_realm\(text\)/.test(one);
  });
  log.debug("Leaving postgresAuditStatements().");
  if (first < 0 || last < first) {
    return [];
  }
  return all.slice(first, last + 1).map(function (one) {
    return one.replace(/:"sts_schema"/g, schema);
  });
}

// What the role's purge answers: the count it deleted.
async function purge(app, realm) {
  log.debug("Entering purge().");
  const r = await app.query('SELECT sts_audit_purge_realm($1) AS n',
                            [realm]);
  log.debug("Leaving purge().");
  return Number((r.rows[0] || {}).n);
}

// The message of a statement the role is refused, or '' when it ran.
async function refusal(conn, sql) {
  log.debug("Entering refusal().");
  try {
    await conn.query(sql);
  } catch (e) {
    log.debug("Caught in refusal(): " + ((e && e.message) || e));
    log.debug("Leaving refusal(). Refused.");
    return String((e && e.message) || e);
  }
  log.debug("Leaving refusal(). Ran.");
  return '';
}

async function againstPostgres(t) {
  log.debug("Entering againstPostgres().");
  const url = process.env.STS_TEST_POSTGRES_URL || '';
  if (!url) {
    t.log.info('=== P. skipped: STS_TEST_POSTGRES_URL names no database ===');
    log.debug("Leaving againstPostgres(). Skipped.");
    return;
  }
  t.log.info('=== P. the realm purge against a real PostgreSQL ===');
  const knexStore = require('../persistence/knex_store');
  const schema = 'gone_' + process.pid;
  const role = 'gone_app_' + process.pid;
  const statements = postgresAuditStatements(schema);
  t.check(statements.length >= 8,
          'P0. postgres/schema.sql carries the owner\'s audit statements',
          String(statements.length));
  const admin = knexStore.openConnection({ connectionString: url });
  await admin.connect();
  let app = null;
  try {
    await admin.query('CREATE SCHEMA ' + schema);
    await admin.query('CREATE ROLE ' + role + ' LOGIN PASSWORD ' +
                      '\'gone-probe\'');
    await admin.query('SET search_path TO ' + schema + ', public');
    await admin.query('CREATE TABLE sts_realms (id text PRIMARY KEY, ' +
                      'retiring_at bigint)');
    await admin.query('CREATE TABLE sts_audit (realm text NOT NULL, ' +
                      'origin text NOT NULL DEFAULT \'\', seq bigint NOT ' +
                      'NULL, at bigint NOT NULL, body text NOT NULL, ' +
                      'PRIMARY KEY (realm, origin, seq))');
    for (const one of statements) {
      await admin.query(one);
    }
    await admin.query('GRANT USAGE ON SCHEMA ' + schema + ' TO ' + role);
    await admin.query('GRANT SELECT, INSERT, UPDATE, DELETE ON sts_realms ' +
                      'TO ' + role);
    await admin.query('GRANT SELECT, INSERT ON sts_audit TO ' + role);
    await admin.query('GRANT SELECT ON sts_audit_realm_gone TO ' + role);
    await admin.query('GRANT EXECUTE ON FUNCTION ' +
                      'sts_audit_purge_realm(text) TO ' + role);
    const parsed = new URL(url);
    parsed.username = role;
    parsed.password = 'gone-probe';
    const scoped = parsed.toString() +
      (parsed.search ? '&' : '?') + 'options=' +
      encodeURIComponent('-c search_path=' + schema + ',public');
    app = knexStore.openConnection({ connectionString: scoped });
    await app.connect();
    const now = Date.now();
    await app.query('INSERT INTO sts_realms (id) VALUES (\'acme\')');
    await app.query('INSERT INTO sts_audit (realm, origin, seq, at, body) ' +
                    'VALUES (\'acme\', \'n\', 1, 1000, \'old\'), ' +
                    '(\'acme\', \'n\', 2, 2000, \'old\'), ' +
                    '(\'acme\', \'n\', 3, $1, \'young\')', [now]);
    t.equal(await purge(app, 'acme'), 0, 'P1. a live realm is not purged');
    await app.query('UPDATE sts_realms SET retiring_at = 1 WHERE id = ' +
                    '\'acme\'');
    const marked = await app.query('SELECT gone_at FROM ' +
      'sts_audit_realm_gone WHERE realm = \'acme\'');
    const goneAt = Number((marked.rows[0] || {}).gone_at);
    t.check(goneAt >= now - 60000 && goneAt <= Date.now() + 60000,
            'P2. retiring stamps the database\'s clock, not the role\'s ' +
            'retiring_at', String(goneAt));
    t.equal(await purge(app, 'acme'), 0,
            'P3. and a realm retired just now is not purged');
    await app.query('DELETE FROM sts_realms WHERE id = \'acme\'');
    t.equal(await purge(app, 'acme'), 0,
            'P4. nor one deleted just now');
    const kept = await app.query('SELECT gone_at FROM ' +
      'sts_audit_realm_gone WHERE realm = \'acme\'');
    t.equal(Number((kept.rows[0] || {}).gone_at), goneAt,
            'P5. the deletion keeps the earlier time');
    const writes = [
      'INSERT INTO sts_audit_realm_gone (realm, gone_at) VALUES ' +
        '(\'x\', 0)',
      'UPDATE sts_audit_realm_gone SET gone_at = 0',
      'DELETE FROM sts_audit_realm_gone',
      'ALTER TABLE sts_realms DISABLE TRIGGER sts_realms_audit_gone',
      'DROP TRIGGER sts_realms_audit_gone ON sts_realms',
      'SET session_replication_role = replica',
      'TRUNCATE sts_audit_realm_gone'
    ];
    const ran = [];
    for (const one of writes) {
      if (!(await refusal(app, one))) {
        ran.push(one);
      }
    }
    t.equal(ran.join(' | '), '',
            'P6. the role can neither write the removal time nor turn the ' +
            'trigger off');
    await app.query('CREATE TEMP TABLE sts_realms (id text, retiring_at ' +
                    'bigint)');
    await app.query('CREATE TEMP TABLE sts_audit_realm_gone (realm text, ' +
                    'gone_at bigint)');
    await app.query('INSERT INTO pg_temp.sts_audit_realm_gone VALUES ' +
                    '(\'acme\', 0)');
    t.equal(await purge(app, 'acme'), 0,
            'P7. a temporary table of the role\'s own is not what the ' +
            'purge reads (pg_temp is last on its path)');
    await app.query('DROP TABLE pg_temp.sts_realms, ' +
                    'pg_temp.sts_audit_realm_gone');
    await admin.query('UPDATE sts_audit_realm_gone SET gone_at = gone_at - ' +
                      (FLOOR_MS + 1) + ' WHERE realm = \'acme\'');
    t.equal(await purge(app, 'acme'), 2,
            'P8. a realm gone longer than the floor loses its old rows');
    const left = await app.query('SELECT body FROM sts_audit WHERE realm = ' +
                                 '\'acme\'');
    t.equal(left.rows.map(function (row) {
      return row.body;
    }).join(','), 'young', 'P9. and keeps the young one');
    await app.query('INSERT INTO sts_realms (id) VALUES (\'acme\')');
    const cleared = await app.query('SELECT gone_at FROM ' +
      'sts_audit_realm_gone WHERE realm = \'acme\'');
    t.check(cleared.rows.length === 1 &&
            cleared.rows[0].gone_at === null,
            'P10. a realm defined again clears its claim',
            JSON.stringify(cleared.rows));
  } finally {
    if (app) {
      await app.end();
    }
    await admin.query('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
    await admin.query('DROP ROLE IF EXISTS ' + role);
    await admin.end();
  }
  log.debug("Leaving againstPostgres().");
}

// The owner's MariaDB statements: the removal table (generated, so read from
// the script), the four triggers and the two procedures.
function mariadbAuditStatements() {
  log.debug("Entering mariadbAuditStatements().");
  const sql = fs.readFileSync(path.join(ROOT, 'mariadb', 'schema.sql'),
                              'utf8');
  const table = /^CREATE TABLE IF NOT EXISTS sts_audit_realm_gone \([\s\S]*?;$/m
    .exec(sql);
  const routines = sql.match(/^CREATE OR REPLACE (TRIGGER sts_realms_audit_gone_\w+|PROCEDURE sts_audit_\w+)\b.*;$/mg) || [];
  log.debug("Leaving mariadbAuditStatements().");
  return (table ? [table[0]] : []).concat(routines).map(function (one) {
    return one.replace(/;$/, '');
  });
}

async function againstMariadb(t) {
  log.debug("Entering againstMariadb().");
  const url = process.env.STS_TEST_MARIADB_URL || '';
  if (!url) {
    t.log.info('=== M. skipped: STS_TEST_MARIADB_URL names no database ===');
    log.debug("Leaving againstMariadb(). Skipped.");
    return;
  }
  t.log.info('=== M. the realm purge against a real MariaDB ===');
  const knexStore = require('../persistence/knex_store');
  const sqlDialect = require('../persistence/sql_dialect');
  const auditPortable = require('../persistence/audit_portable');
  const scratch = 'gone_' + process.pid;
  const user = 'gone_app_' + process.pid;
  const statements = mariadbAuditStatements();
  t.check(statements.length === 7,
          'M0. mariadb/schema.sql carries the table, four triggers and two ' +
          'procedures', String(statements.length));
  const admin = knexStore.openConnection({ connectionString: url });
  await admin.connect();
  let owner = null;
  let app = null;
  try {
    await admin.query('CREATE DATABASE ' + scratch);
    owner = knexStore.openConnection({ connectionString:
      url.replace(/\/[^/?]*(\?|$)/, '/' + scratch + '$1') });
    await owner.connect();
    await owner.query('CREATE TABLE sts_realms (id VARCHAR(64) PRIMARY KEY, ' +
                      'retiring_at BIGINT)');
    await owner.query('CREATE TABLE sts_audit (realm VARCHAR(64) NOT NULL, ' +
                      'origin VARCHAR(255) NOT NULL DEFAULT \'\', seq BIGINT ' +
                      'NOT NULL, at BIGINT NOT NULL, body LONGTEXT NOT NULL, ' +
                      'PRIMARY KEY (realm, origin, seq))');
    for (const one of statements) {
      await owner.query(one);
    }
    const account = '\'' + user + '\'@\'%\'';
    await admin.query('CREATE USER ' + account + ' IDENTIFIED BY ' +
                      '\'gone-probe\'');
    await admin.query('GRANT SELECT, INSERT, UPDATE, DELETE ON ' + scratch +
                      '.sts_realms TO ' + account);
    await admin.query('GRANT SELECT, INSERT ON ' + scratch + '.sts_audit TO ' +
                      account);
    await admin.query('GRANT SELECT ON ' + scratch + '.sts_audit_realm_gone ' +
                      'TO ' + account);
    for (const name of ['sts_audit_retain', 'sts_audit_purge_realm']) {
      await admin.query('GRANT EXECUTE ON PROCEDURE ' + scratch + '.' + name +
                        ' TO ' + account);
    }
    const parsed = new URL(url.replace(/^mariadb:/, 'http:'));
    app = knexStore.openConnection({ connectionString: 'mariadb://' + user +
      ':gone-probe@' + parsed.host + '/' + scratch });
    await app.connect();
    const left = async function () {
      const r = await app.query('SELECT body FROM sts_audit WHERE realm = ' +
                                '\'acme\' ORDER BY seq');
      return r.rows.map(function (row) {
        return row.body;
      }).join(',');
    };
    const goneAt = async function () {
      const r = await app.query('SELECT gone_at FROM sts_audit_realm_gone ' +
                                'WHERE realm = \'acme\'');
      return r.rows.length ? r.rows[0].gone_at : undefined;
    };
    const now = Date.now();
    await app.query('INSERT INTO sts_realms (id) VALUES (\'acme\')');
    await app.query('INSERT INTO sts_audit (realm, origin, seq, at, body) ' +
                    'VALUES (\'acme\', \'n\', 1, 1000, \'old\'), ' +
                    '(\'acme\', \'n\', 2, 2000, \'old\'), ' +
                    '(\'acme\', \'n\', 3, ?, \'young\')', [now]);
    await app.query('CALL sts_audit_purge_realm(\'acme\')');
    t.equal(await left(), 'old,old,young', 'M1. a live realm is not purged');
    await app.query('SET timestamp = UNIX_TIMESTAMP() - 946080000');
    await app.query('UPDATE sts_realms SET retiring_at = 1 WHERE id = ' +
                    '\'acme\'');
    await app.query('SET timestamp = DEFAULT');
    const stamped = Number(await goneAt());
    t.check(stamped >= now - 60000 && stamped <= Date.now() + 60000,
            'M2. retiring stamps the server\'s clock, whatever the ' +
            'session\'s timestamp says', String(stamped));
    await app.query('DELETE FROM sts_realms WHERE id = \'acme\'');
    t.equal(Number(await goneAt()), stamped,
            'M3. the deletion keeps the earlier time');
    await app.query('SET timestamp = UNIX_TIMESTAMP() + 946080000');
    await app.query('CALL sts_audit_purge_realm(\'acme\')');
    await app.query('CALL sts_audit_retain(\'acme\', 0)');
    await app.query('SET timestamp = DEFAULT');
    t.equal(await left(), 'old,old,young',
            'M4. a realm gone just now is not purged, and a session ' +
            'timestamp thirty years ahead moves neither procedure\'s floor');
    const writes = [
      'INSERT INTO sts_audit_realm_gone (realm, gone_at) VALUES (\'x\', 0)',
      'UPDATE sts_audit_realm_gone SET gone_at = 0',
      'DELETE FROM sts_audit_realm_gone',
      'DROP TRIGGER sts_realms_audit_gone_delete',
      'CREATE TEMPORARY TABLE sts_realms (id VARCHAR(64), retiring_at ' +
        'BIGINT)'
    ];
    const ran = [];
    for (const one of writes) {
      if (!(await refusal(app, one))) {
        ran.push(one);
      }
    }
    t.equal(ran.join(' | '), '',
            'M5. the account can neither write the removal time, drop a ' +
            'trigger, nor shadow a table');
    const probe = auditPortable.forDriver({
      dialect: sqlDialect.forEngine('mariadb'), pool: app });
    const privileges = await probe.auditPrivileges();
    t.check(privileges.present && privileges.functions &&
            !privileges.writable && privileges.floor === true,
            'M6. the store reads as carrying this release\'s procedures',
            JSON.stringify(privileges));
    await owner.query('UPDATE sts_audit_realm_gone SET gone_at = gone_at - ' +
                      (FLOOR_MS + 1) + ' WHERE realm = \'acme\'');
    await app.query('CALL sts_audit_purge_realm(\'acme\')');
    t.equal(await left(), 'young',
            'M7. a realm gone longer than the floor loses its old rows and ' +
            'keeps the young one');
    await app.query('INSERT INTO sts_realms (id) VALUES (\'acme\')');
    t.equal(await goneAt(), null,
            'M8. a realm defined again clears its claim');
    await owner.query(statements.filter(function (one) {
      return / PROCEDURE sts_audit_purge_realm\b/.test(one);
    })[0].replace(/ sts-audit-realm-gone'/, '\''));
    const older = await probe.auditPrivileges();
    t.check(older.functions && older.floor === false,
            'M9. a purge without the removal marker reads as an earlier ' +
            'copy', JSON.stringify(older));
  } finally {
    if (app) {
      await app.end();
    }
    if (owner) {
      await owner.end();
    }
    await admin.query('DROP DATABASE IF EXISTS ' + scratch);
    await admin.query('DROP USER IF EXISTS \'' + user + '\'@\'%\'');
    await admin.end();
  }
  log.debug("Leaving againstMariadb().");
}

async function run(t) {
  log.debug("Entering run().");
  await againstPostgres(t);
  await againstMariadb(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'audit_realm_gone',
  describe: 'a realm\'s audit rows are purged only after a removal the ' +
            'database recorded on its own clock, thirty days on (#2585)',
  run: run
};
