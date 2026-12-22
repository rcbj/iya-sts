// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mariadb_schema.js
//
// ===========================================================================
// THE MARIADB SCHEMA'S TWO COPIES AGREE, AND AGREE WITH POSTGRESQL'S (#677).
//
// `mariadb/schema.sql` is what an owner runs; `persistence/schema_mariadb.js`
// is the driver's copy, which a store opened by the service creates a missing
// object from. `tests/postgres_schema.js` holds PostgreSQL's two copies
// together; this holds MariaDB's:
//
//   A. every CREATE in the script is an object in the module with the same
//      statement, whitespace aside, and in the same order — and the module
//      has no object the script lacks;
//   B. the script records the module's SCHEMA_VERSION, which is the postgres
//      driver's: one number for the store on either engine;
//   C. MariaDB has every table PostgreSQL has, plus its key table;
//   D. every table is InnoDB, utf8mb4 and NO PAD binary, so text compares as
//      it does in PostgreSQL (`mariadb/CLAUDE.md`);
//   E. what PostgreSQL alone has does not leak in: no jsonb, no GIN, no
//      trigger, no function, no `::` cast.
//   H. (#1616, #2403, #2585) the audit log's grants and procedures, the
//      removal table and the four triggers that write it, on the server's
//      clock, the same in schema.sql and upgrade-1.1.0.sql;
//   I. (#2403's follow-up) against a real MariaDB when STS_TEST_MARIADB_URL
//      names one: the audit procedures' floor is read by the application
//      account from their COMMENT, which it can read and cannot write.
//      `tests/audit_realm_gone.js` runs the realm purge itself there.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'mariadb_schema',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// The script's CREATE statements, comments removed, each up to its `;`.
function scriptStatements(sql) {
  log.debug("Entering scriptStatements().");
  const code = sql.split('\n').filter(function (line) {
    return !/^\s*--/.test(line);
  }).join('\n');
  const out = [];
  const re = /CREATE (?:TABLE|INDEX|UNIQUE INDEX) IF NOT EXISTS ([a-z_0-9]+)[\s\S]*?;/g;
  let m;
  while ((m = re.exec(code)) !== null) {
    out.push({ name: m[1], statement: m[0].replace(/;$/, '') });
  }
  log.debug("Leaving scriptStatements().");
  return out;
}

function squash(text) {
  log.debug("Entering squash().");
  log.debug("Leaving squash().");
  return String(text).replace(/\s+/g, ' ').replace(/\( /g, '(')
    .replace(/ \)/g, ')').trim();
}

// THE REMOTE PEPS' CREDENTIAL STEP (#1827's follow-up, phase 4): 1.1.0's
// default for xacml.pepAuthentication is `token`, and the upgrade keeps
// `either` for a realm that registered a PEP under 1.0.0 (whose PEPs all
// authenticated by certificate). Held here: the setting's default in
// config.js, the step's three writes, each only where nothing is stored, and
// each reading ou=peps through parent_key. The step was also run against a
// throwaway postgres:16 and mariadb:11.8 store (twice, the second writing
// nothing) when it was written; this checks the text stays that step.
function pepAuthenticationRow() {
  log.debug("Entering pepAuthenticationRow().");
  const text = fs.readFileSync(path.join(ROOT, 'common', 'config.js'), 'utf8');
  const at = text.indexOf("key: 'xacml.pepAuthentication'");
  const row = at >= 0 ? text.slice(at, at + 600) : '';
  const dflt = /dflt:\s*'([a-z]+)'/.exec(row);
  log.debug("Leaving pepAuthenticationRow().");
  return { found: at >= 0, dflt: dflt ? dflt[1] : '',
           either: /'either'/.test(row) };
}

// Release 1.0.0's MariaDB delta is sts_sessions_started and the version
// row. The upgrade script adds that index online and must not invent
// sts_sessions_subject_band, which this engine does not have.
function checkTheReleaseUpgrade(t, sql, schema) {
  log.debug("Entering checkTheReleaseUpgrade().");
  const upgrade = fs.readFileSync(
    path.join(ROOT, 'mariadb', 'upgrade-1.0.0.sql'), 'utf8');
  // Comments may name the PostgreSQL-only statement. The check is the SQL.
  const code = upgrade.split('\n').filter(function (line) {
    return !/^\s*--/.test(line);
  }).join('\n');
  const started = scriptStatements(sql).filter(function (one) {
    return one.name === 'sts_sessions_started';
  })[0];
  const cols = started &&
    /\((realm, started_at DESC, `key`)\)/.exec(started.statement);
  t.check(!!cols && upgrade.indexOf(cols[1]) >= 0,
          'F1. upgrade-1.0.0.sql uses schema.sql\'s started-index columns',
          started && started.statement);
  t.check(/ALGORITHM=INPLACE/.test(upgrade) && /LOCK=NONE/.test(upgrade),
          'F2. the build is online (INPLACE, LOCK=NONE)');
  t.check(!/INDEX\s+sts_sessions_subject_band/i.test(code),
          'F3. no sts_sessions_subject_band: MariaDB has none');
  t.check(!/CREATE INDEX CONCURRENTLY/i.test(code),
          'F4. no CREATE INDEX CONCURRENTLY: MariaDB has none');
  // Release 1.1.0's version, 32: upgrade-1.1.0.sql records 34 (#2662), and
  // this file takes a store to 1.1.0 and no further.
  t.check(upgrade.indexOf(
    'INSERT IGNORE INTO sts_schema (version) VALUES (32)') >= 0,
          'F5. the script records version 32, release 1.1.0\'s');
  // The driver builds this index in place, after open(), and never refuses a
  // start over it (#882): it is the one the model marks `online`.
  const online = (schema.SCHEMA_OBJECTS || []).filter(function (one) {
    return one.online === true;
  }).map(function (one) { return one.name; });
  t.equal(JSON.stringify(online), JSON.stringify(['sts_sessions_started']),
          'F6. the driver\'s online index is the one this script adds');
  // #1827's follow-up, phase 4: the PEP credential step, as postgres's.
  const pep = pepAuthenticationRow();
  t.check(pep.found && pep.dflt === 'token' && pep.either,
          'F7. xacml.pepAuthentication defaults to token and offers either',
          JSON.stringify(pep));
  const pepSteps = code.split('EXECUTE IMMEDIATE').filter(function (one) {
    return one.indexOf('xacml.pepAuthentication') >= 0 &&
           /'(INSERT|UPDATE) /.test(one);
  });
  t.equal(pepSteps.length, 3,
          'F8. upgrade-1.0.0.sql writes xacml.pepAuthentication in three ' +
          'gated steps');
  t.check(pepSteps.length === 3 && pepSteps.every(function (one) {
    return /@sts_upgrade_pep_tables = 4/.test(one);
  }) && /INSERT IGNORE INTO sts_appconfig/.test(pepSteps[0]) &&
          /realm = ''default'' AND parent_key LIKE ''ou=peps,%''/
            .test(pepSteps[0]) &&
          /NOT JSON_CONTAINS_PATH/.test(pepSteps[1]) &&
          /e\.parent_key LIKE ''ou=peps,%''/.test(pepSteps[1]) &&
          /NOT JSON_CONTAINS_PATH/.test(pepSteps[2]) &&
          /''token''/.test(pepSteps[2]) &&
          /''\$\.raw''\)\) = ''either''/.test(pepSteps[2]) &&
          (code.match(/SET @sts_upgrade_pep_written := ROW_COUNT\(\);/g) ||
           []).length === 3 &&
          (code.match(/@sts_upgrade_pep_written > 0/g) || []).length === 3,
          'F9. each step writes only where nothing is stored, reads ou=peps ' +
          'through parent_key, pins token only under a default realm ' +
          'storing either, and records a change-log row only when it wrote', pepSteps.join('\n---\n'));
  log.debug("Leaving checkTheReleaseUpgrade().");
}

// Release 1.1.x to 1.2.0 (#1589): postgres/upgrade-1.1.0.sql's one data
// step, gated on the version and on the three tables it reads and writes.
function checkTheScopeUpgrade(t) {
  log.debug("Entering checkTheScopeUpgrade().");
  const upgrade = fs.readFileSync(
    path.join(ROOT, 'mariadb', 'upgrade-1.1.0.sql'), 'utf8');
  const code = upgrade.split('\n').filter(function (line) {
    return !/^\s*--/.test(line);
  }).join('\n');
  // The scope step's two writes, then the peer RSA floor's (#2479), each
  // read up to its own `;` so a following step's SET does not count.
  const steps = code.split('EXECUTE IMMEDIATE').filter(function (one) {
    const statement = one.split(';')[0];
    return /'INSERT /.test(statement) &&
      /@sts_upgrade_(scope|floor)_/.test(statement);
  });
  // A statement's own text, up to its `;`: the SET that names the outbound
  // step's variables follows the scope step's last statement in one chunk.
  const outbound = code.split('EXECUTE IMMEDIATE').filter(function (one) {
    return /@sts_upgrade_outbound_/.test(one.split(';')[0]);
  });
  const schema = require('../persistence/schema_mariadb');
  // 34 (#1328) rebuilt only PostgreSQL's asked-names index, so here it is
  // the version row alone; without it an upgraded store said 33 (#2662).
  const versions = (code.match(
    /INSERT IGNORE INTO sts_schema \(version\) VALUES \((\d+)\)/g) || [])
    .map(function (one) { return Number(/\((\d+)\)/.exec(one)[1]); });
  // 35 (#1590 P5) added `sts_changes.txn`: the one ALTER the file makes.
  const altered = code.replace(
    /ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn BIGINT;/, '');
  t.check(!/\b(ALTER|DROP)\s/i.test(altered) && altered !== code &&
          versions.join(',') === '33,34,' + schema.SCHEMA_VERSION &&
          /1\.2\.0 is 35\./.test(upgrade) && schema.SCHEMA_VERSION === 35,
          'G1. upgrade-1.1.0.sql drops nothing, alters only to add ' +
          'sts_changes.txn, and records schema versions 33, 34 and the ' +
          'driver\'s, 35', versions.join(','));
  t.check(steps.length === 4 &&
          /@sts_upgrade_version > 0 AND @sts_upgrade_scope_tables = 3/
            .test(steps[0]) &&
          /INSERT IGNORE INTO sts_appconfig/.test(steps[0]) &&
          /''oauth2\.undeclaredClientScopes'', JSON_OBJECT\(''raw'', ''legacy''\)/
            .test(steps[0]) &&
          /parent_key LIKE ''ou=applications,%''/.test(steps[0]) &&
          /@sts_upgrade_scope_written > 0/.test(steps[1]) &&
          /''upgrade-1\.1\.0'', ''appconfig''/.test(steps[1]),
          'G2. legacy is written only with an application and no stored ' +
          'row, and a change-log row only when it wrote',
          steps.join('\n---\n'));
  t.check(/@sts_upgrade_version > 0 AND @sts_upgrade_floor_tables = 2/
            .test(steps[2] || '') &&
          /INSERT IGNORE INTO sts_appconfig/.test(steps[2] || '') &&
          /''keys\.peerRsaMinBits'', JSON_OBJECT\(''raw'', ''2048''\)/
            .test(steps[2] || '') &&
          /@sts_upgrade_floor_written > 0/.test(steps[3] || '') &&
          /''upgrade-1\.1\.0'', ''appconfig''/.test(steps[3] || ''),
          'G2b. keys.peerRsaMinBits is kept at 2048 only where no row is ' +
          'stored, with a change-log row when it wrote (#2479)',
          steps.slice(2).join('\n---\n'));
  // #2491: an upgraded store keeps warn, where product's default is on.
  const txn = code.split('EXECUTE IMMEDIATE').filter(function (one) {
    return /'INSERT /.test(one) && /@sts_upgrade_txn_/.test(one.split(';')[0]);
  });
  t.check(txn.length === 2 &&
          /@sts_upgrade_version > 0 AND @sts_upgrade_txn_tables = 2/
            .test(txn[0]) &&
          /INSERT IGNORE INTO sts_appconfig/.test(txn[0]) &&
          /''transactions\.enforce'', JSON_OBJECT\(''raw'', ''warn''\)/
            .test(txn[0]) &&
          /@sts_upgrade_txn_written > 0/.test(txn[1]) &&
          /''upgrade-1\.1\.0'', ''appconfig''/.test(txn[1]),
          'G2c. transactions.enforce is kept at warn only where no row is ' +
          'stored, with a change-log row when it wrote (#2491)',
          txn.join('\n---\n'));
  // #2529: the ten 1.1.x signing algorithms, kept where no row is stored.
  const algs = code.split('EXECUTE IMMEDIATE').filter(function (one) {
    return /'INSERT /.test(one.split(';')[0]) &&
      /@sts_upgrade_alg_/.test(one.split(';')[0]);
  });
  t.check(algs.length === 2 &&
          /@sts_upgrade_version > 0 AND @sts_upgrade_alg_tables = 2/
            .test(algs[0]) &&
          /INSERT IGNORE INTO sts_appconfig/.test(algs[0]) &&
          /''oauth2\.accessTokenSigningAlg'', JSON_OBJECT\(''raw'', ''default''\)/
            .test(algs[0]) &&
          /''krb5\.pkinitKdcKeyAlgorithm'', JSON_OBJECT\(''raw'', ''ec-p256''\)/
            .test(algs[0]) &&
          (algs[0].match(/JSON_OBJECT\(''raw''/g) || []).length === 10 &&
          !/pki\.keyAlgorithm/.test(algs[0]) &&
          /@sts_upgrade_alg_written > 0/.test(algs[1]) &&
          /''upgrade-1\.1\.0'', ''appconfig''/.test(algs[1]),
          'G2d. the ten 1.1.x signing algorithms are kept only where no ' +
          'row is stored, with a change-log row when it wrote, and ' +
          'pki.keyAlgorithm is not (#2529)', algs.join('\n---\n'));
  t.check(/WHERE version >= 32/.test(code) && /SIGNAL SQLSTATE/.test(code),
          'G3. a store older than release 1.1.0 is refused');
  // #2481: 1.1.x's empty outbound list meant any public host, and 1.2.0's
  // empty list dials none, so an upgraded store is given the MARKER
  // security.outboundEmptyMeansAny where no row is stored — never a `*`
  // list, which as a runtime override would replace a narrower list set in
  // the environment or an appconfig file — and nothing in a realm.
  const body = code.split('\n').filter(function (line) {
    return !/^\s*--/.test(line);
  }).join('\n');
  t.check(outbound.length === 3 &&
          /@sts_upgrade_version > 0 AND @sts_upgrade_outbound_tables = 2/
            .test(outbound[0]) &&
          /INSERT IGNORE INTO sts_appconfig \(`key`, value\) SELECT ''security\.outboundEmptyMeansAny'', JSON_OBJECT\(''raw'', ''true''\) FROM DUAL/
            .test(outbound[0]) &&
          /@sts_upgrade_outbound_written > 0/.test(outbound[1]) &&
          /''upgrade-1\.1\.0'', ''appconfig''/.test(outbound[1]) &&
          !/security\.outboundAllowedHosts/.test(body) &&
          !/UPDATE sts_realms/.test(body),
          'G4. the marker security.outboundEmptyMeansAny is written only ' +
          'where no row is stored, with a change-log row only when it ' +
          'wrote, and no statement writes the outbound list itself',
          outbound.join('\n---\n'));
  log.debug("Leaving checkTheScopeUpgrade().");
}

// THE TRANSACTION REGISTRY ON AN UPGRADED STORE (#2482): the upgrade used
// to grant on `sts_transactions` without creating it, and stopped at the
// grant. Every statement schema.sql runs for the table is in the upgrade,
// the same text, before the grant.
function checkTheTransactionUpgrade(t, sql) {
  log.debug("Entering checkTheTransactionUpgrade().");
  const upgrade = fs.readFileSync(
    path.join(ROOT, 'mariadb', 'upgrade-1.1.0.sql'), 'utf8');
  const ours = function (text) {
    const body = text.split('\n').filter(function (line) {
      return !/^\s*--/.test(line);
    }).join('\n');
    return body.split(';').map(function (one) {
      return one.replace(/\s+/g, ' ').trim();
    }).filter(function (one) {
      return /^CREATE (TABLE|INDEX)/.test(one) &&
        /\bsts_transactions\b/.test(one);
    });
  };
  const fromSchema = ours(sql);
  const fromUpgrade = ours(upgrade);
  t.check(fromSchema.length === 6,
          'I1. schema.sql builds sts_transactions and five indexes',
          fromSchema.join('\n'));
  t.equal(JSON.stringify(fromUpgrade), JSON.stringify(fromSchema),
          'I2. upgrade-1.1.0.sql builds sts_transactions with schema.sql\'s ' +
          'statements, in the same order');
  t.check(upgrade.indexOf('CREATE TABLE IF NOT EXISTS sts_transactions') <
            upgrade.indexOf('.`sts_transactions` TO'),
          'I3. and creates the table before it grants on it');
  log.debug("Leaving checkTheTransactionUpgrade().");
}

// THE APPEND-ONLY AUDIT LOG ON MARIADB (#1616): a grant per table where
// there was one on `<db>.*`, `sts_audit`'s SELECT and INSERT alone, the
// same list in the schema script and the upgrade, every table of the model
// in it, and the two procedures the same in both.
function checkTheAuditLog(t, sql) {
  log.debug("Entering checkTheAuditLog().");
  const upgrade = fs.readFileSync(
    path.join(ROOT, 'mariadb', 'upgrade-1.1.0.sql'), 'utf8');
  const perTable = function (text) {
    return (text.match(/^EXECUTE IMMEDIATE CONCAT\('GRANT [A-Z, ]+ ON ', @sts_app_database, '\.`\w+` TO ', @sts_app_account\);$/mg) || [])
      .filter(function (one, i, all) {
        // The give-and-take-away of the audit table's four verbs is not a
        // table's own grant: it is the LAST grant of a table that counts.
        return all.lastIndexOf(one) === i;
      });
  };
  const lastGrant = function (lines, table) {
    const mine = lines.filter(function (one) {
      return one.indexOf('.`' + table + '` TO') > 0;
    });
    return mine[mine.length - 1] || '';
  };
  const schemaGrants = perTable(sql);
  const upgradeGrants = perTable(upgrade);
  const schema = require('../persistence/schema_mariadb');
  const tables = schema.SCHEMA_OBJECTS.filter(function (o) {
    return /^CREATE TABLE /.test(o.statement);
  }).map(function (o) { return o.name; });
  t.check(tables.every(function (name) {
    return !!lastGrant(schemaGrants, name);
  }), 'H1. schema.sql grants every table of the model on its own',
          tables.filter(function (name) {
            return !lastGrant(schemaGrants, name);
          }).join(' '));
  t.check(/GRANT SELECT, INSERT ON /.test(lastGrant(schemaGrants, 'sts_audit')) &&
          /GRANT SELECT, INSERT ON /.test(lastGrant(upgradeGrants, 'sts_audit')),
          'H2. and the audit log SELECT and INSERT alone, in both scripts');
  t.check(tables.every(function (name) {
    return lastGrant(schemaGrants, name) === lastGrant(upgradeGrants, name);
  }), 'H3. upgrade-1.1.0.sql grants each table as schema.sql does');
  const dbWide = function (text) {
    const lines = text.match(/^EXECUTE IMMEDIATE CONCAT\('(GRANT|REVOKE)[^\n]*'\.\* (TO|FROM) '[^\n]*$/mg) || [];
    return lines[lines.length - 1] || '';
  };
  t.check(/^EXECUTE IMMEDIATE CONCAT\('REVOKE ALL PRIVILEGES/.test(dbWide(sql)) &&
          /^EXECUTE IMMEDIATE CONCAT\('REVOKE ALL PRIVILEGES/.test(dbWide(upgrade)),
          'H4. the last word on <db>.* is a REVOKE, in both scripts',
          dbWide(sql) + ' | ' + dbWide(upgrade));
  const proc = function (text, name) {
    const m = new RegExp('^CREATE OR REPLACE PROCEDURE ' + name + '\\b.*$', 'm')
      .exec(text);
    return m ? m[0] : '';
  };
  t.check(['sts_audit_retain', 'sts_audit_purge_realm'].every(function (n) {
    return !!proc(sql, n) && proc(sql, n) === proc(upgrade, n) &&
           /SQL SECURITY DEFINER/.test(proc(sql, n));
  }) && /GREATEST\(COALESCE\(p_keep, 0\), 1000\)/.test(
    proc(sql, 'sts_audit_retain')),
          'H5. the two procedures run as their definer, are the same in both ' +
          'scripts, and retention keeps at least 1000 rows');
  // THE AGE FLOOR (#2403): neither procedure deletes a row younger than
  // thirty days, whatever it is asked.
  t.check(['sts_audit_retain', 'sts_audit_purge_realm'].every(function (n) {
    return /AND (a\.)?at < UNIX_TIMESTAMP\(SYSDATE\(\)\) \* 1000 - 2592000000;$/
      .test(proc(sql, n));
  }), 'H6. both delete only rows older than thirty days (#2403), on the ' +
      'server\'s clock rather than the session\'s timestamp (#2585)',
          proc(sql, 'sts_audit_purge_realm'));
  // AND SAY SO WHERE THE APPLICATION ACCOUNT CAN READ IT: a body is shown
  // only to its definer, the comment to every account that may call it.
  t.check(['sts_audit_retain', 'sts_audit_purge_realm'].every(function (n) {
    return / SQL SECURITY DEFINER COMMENT 'sts-audit-floor-ms=2592000000 sts-audit-clock=sysdate( sts-audit-realm-gone)?' /
      .test(proc(sql, n)) && proc(sql, n) === proc(upgrade, n);
  }) && / COMMENT '[^']* sts-audit-realm-gone' /.test(
    proc(sql, 'sts_audit_purge_realm')),
          'H7. both carry the markers the application account reads, in ' +
          'both scripts (#2403, #2585)', proc(sql, 'sts_audit_retain'));
  checkTheRealmRemoval(t, sql, upgrade, proc);
  log.debug("Leaving checkTheAuditLog().");
}

// WHEN A REALM WENT (#2585): the purge waits for `sts_audit_realm_gone`,
// which four owner's triggers on `sts_realms` write with SYSDATE() — never
// UNIX_TIMESTAMP() with no argument, which reads the session's `timestamp`
// that any account may SET. The table is the model's, granted SELECT alone,
// and the driver never creates it.
function checkTheRealmRemoval(t, sql, upgrade, proc) {
  log.debug("Entering checkTheRealmRemoval().");
  const schema = require('../persistence/schema_mariadb');
  const declared = schema.SCHEMA_OBJECTS.filter(function (one) {
    return one.name === 'sts_audit_realm_gone';
  })[0];
  const tableOf = function (text) {
    const m = /^CREATE TABLE IF NOT EXISTS sts_audit_realm_gone \([\s\S]*?;$/m
      .exec(text);
    return m ? squash(m[0].replace(/;$/, '')) : '';
  };
  t.check(!!declared && declared.ownerOnly === true &&
          tableOf(sql) === squash(declared.statement) &&
          tableOf(upgrade) === tableOf(sql),
          'H8. the removal table is the model\'s, in both scripts, and the ' +
          'driver never creates it', tableOf(upgrade));
  const triggers = function (text) {
    return text.match(/^CREATE OR REPLACE TRIGGER sts_realms_audit_gone_\w+ .*;$/mg) || [];
  };
  const mine = triggers(sql);
  t.check(mine.length === 4 &&
          mine.join('\n') === triggers(upgrade).join('\n') &&
          ['INSERT', 'UPDATE', 'DELETE'].every(function (verb) {
            return mine.some(function (one) {
              return one.indexOf(' AFTER ' + verb + ' ON sts_realms FOR EACH ' +
                                 'ROW INSERT INTO sts_audit_realm_gone ') > 0;
            });
          }) && mine.every(function (one) {
            return one.indexOf('UNIX_TIMESTAMP(SYSDATE()) * 1000') > 0 &&
                   one.indexOf('UNIX_TIMESTAMP()') < 0;
          }),
          'H9. four triggers on sts_realms write it on the server\'s clock, ' +
          'the same in both scripts', mine.join('\n'));
  t.check(/ AND EXISTS \(SELECT 1 FROM sts_audit_realm_gone g WHERE g\.realm = p_realm AND g\.gone_at < UNIX_TIMESTAMP\(SYSDATE\(\)\) \* 1000 - 2592000000\) /
            .test(proc(sql, 'sts_audit_purge_realm')),
          'H10. the purge waits for a removal more than thirty days old',
          proc(sql, 'sts_audit_purge_realm'));
  log.debug("Leaving checkTheRealmRemoval().");
}

async function run(t) {
  log.debug("Entering run().");
  const schema = require('../persistence/schema_mariadb');
  const postgres = require('../persistence/persistence_postgres');
  const sql = fs.readFileSync(path.join(ROOT, 'mariadb', 'schema.sql'),
                              'utf8');
  const script = scriptStatements(sql);

  t.log.info('=== A. the script and the module are one schema ===');
  const moduleNames = schema.SCHEMA_OBJECTS.map(function (o) {
    return o.name;
  });
  const scriptNames = script.map(function (o) {
    return o.name;
  });
  t.check(scriptNames.join() === moduleNames.join(),
          'A1. the same objects in the same order',
          'script ' + scriptNames.length + ', module ' + moduleNames.length);
  const differ = [];
  script.forEach(function (one, i) {
    const theirs = schema.SCHEMA_OBJECTS[i];
    if (!theirs || squash(theirs.statement) !== squash(one.statement)) {
      differ.push(one.name);
    }
  });
  t.check(differ.length === 0,
          'A2. EVERY STATEMENT IS THE SAME TEXT in both, whitespace aside',
          differ.join(', '));

  t.log.info('=== B. one schema version ===');
  t.check(schema.SCHEMA_VERSION === postgres.SCHEMA_VERSION,
          'B1. the MariaDB schema is the postgres driver\'s version',
          schema.SCHEMA_VERSION + ' / ' + postgres.SCHEMA_VERSION);
  t.check(new RegExp('INSERT IGNORE INTO sts_schema \\(version\\) VALUES \\(' +
                     schema.SCHEMA_VERSION + '\\)').test(sql),
          'B2. and the script records it');

  t.log.info('=== C. the same tables ===');
  const pgTables = postgres.SCHEMA_OBJECTS.filter(function (o) {
    return /^CREATE TABLE/i.test(o.statement);
  }).map(function (o) {
    return o.name;
  }).concat(['sts_schema']);
  const missing = pgTables.filter(function (name) {
    return schema.TABLES.indexOf(name) < 0;
  });
  t.check(missing.length === 0,
          'C1. every table PostgreSQL has, MariaDB has', missing.join(', '));
  t.check(schema.TABLES.indexOf('sts_ldap_entry_keys') >= 0,
          'C2. and the key table that stands in for the GIN indexes');

  t.log.info('=== D. InnoDB, utf8mb4, NO PAD binary ===');
  const tables = schema.SCHEMA_OBJECTS.filter(function (o) {
    return /^CREATE TABLE/i.test(o.statement);
  });
  const wrong = tables.filter(function (o) {
    return !/ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin\s*$/
      .test(o.statement);
  }).map(function (o) {
    return o.name;
  });
  t.check(wrong.length === 0,
          'D1. every table is InnoDB with the NO PAD binary collation',
          wrong.join(', '));

  t.log.info('=== E. nothing of PostgreSQL\'s ===');
  const leaks = [];
  schema.SCHEMA_OBJECTS.forEach(function (o) {
    if (/\bjsonb\b|\bUSING gin\b|CREATE TRIGGER|CREATE (OR REPLACE )?FUNCTION|::[a-z]|\bbigserial\b|\btimestamptz\b|\bbytea\b/i
          .test(o.statement)) {
      leaks.push(o.name);
    }
  });
  t.check(leaks.length === 0,
          'E1. no jsonb, GIN, trigger, function, cast or PostgreSQL type',
          leaks.join(', '));

  t.log.info('=== F. the release 1.0.0 upgrade ===');
  checkTheReleaseUpgrade(t, sql, schema);
  t.log.info('=== G. the release 1.1.0 upgrade (#1589) ===');
  checkTheScopeUpgrade(t);
  t.log.info('=== H. the append-only audit log (#1616) ===');
  checkTheTransactionUpgrade(t, sql);
  checkTheAuditLog(t, sql);
  await floorAsTheApplication(t, sql);
  log.debug("Leaving run().");
}

// ---------------------------------------------------------------------------
// I. THE FLOOR AS THE APPLICATION ACCOUNT SEES IT (#2403's follow-up), when
// STS_TEST_MARIADB_URL names a server the test may create a database and a
// user on (both dropped after). The account holds EXECUTE on the two
// procedures and nothing on their bodies, which MariaDB shows to their
// definer only, so `auditPrivileges()` reads the COMMENT the script writes:
// the script's procedures read as floored, the same procedures without the
// comment (a store that ran an older copy) as not, and the account cannot
// put the comment there itself.
// ---------------------------------------------------------------------------
async function floorAsTheApplication(t, sql) {
  log.debug("Entering floorAsTheApplication().");
  const url = process.env.STS_TEST_MARIADB_URL || '';
  if (!url) {
    t.log.info('=== I. skipped: STS_TEST_MARIADB_URL names no database ===');
    log.debug("Leaving floorAsTheApplication(). Skipped.");
    return;
  }
  t.log.info('=== I. the floor as the application account reads it ===');
  const knexStore = require('../persistence/knex_store');
  const sqlDialect = require('../persistence/sql_dialect');
  const auditPortable = require('../persistence/audit_portable');
  const scratch = 'floor_' + process.pid;
  const user = 'floor_app_' + process.pid;
  const proc = function (name) {
    const m = new RegExp('^CREATE OR REPLACE PROCEDURE ' + name + '\\b.*$',
                         'm').exec(sql);
    return m ? m[0].replace(/;$/, '') : '';
  };
  const procedures = ['sts_audit_retain', 'sts_audit_purge_realm'];
  const admin = knexStore.openConnection({ connectionString: url });
  await admin.connect();
  let owner = null;
  let app = null;
  try {
    await admin.query('CREATE DATABASE ' + scratch);
    owner = knexStore.openPool({ connectionString:
      url.replace(/\/[^/?]*(\?|$)/, '/' + scratch + '$1') }, { max: 2 });
    await owner.query('CREATE TABLE sts_realms (id VARCHAR(64) PRIMARY KEY, ' +
                      'retiring_at BIGINT)');
    await owner.query('CREATE TABLE sts_audit (realm VARCHAR(64) NOT NULL, ' +
                      'origin VARCHAR(255) NOT NULL DEFAULT \'\', seq BIGINT ' +
                      'NOT NULL, at BIGINT NOT NULL, body LONGTEXT NOT NULL, ' +
                      'PRIMARY KEY (realm, origin, seq))');
    // The removal table the purge reads (#2585), which the probe asks for.
    await owner.query('CREATE TABLE sts_audit_realm_gone (realm ' +
                      'VARCHAR(64) PRIMARY KEY, gone_at BIGINT)');
    for (const name of procedures) {
      await owner.query(proc(name));
    }
    await admin.query('CREATE USER \'' + user + '\'@\'%\' IDENTIFIED BY ' +
                      '\'probe-app\'');
    await admin.query('GRANT SELECT, INSERT ON ' + scratch + '.sts_audit TO ' +
                      '\'' + user + '\'@\'%\'');
    await admin.query('GRANT SELECT ON ' + scratch + '.sts_audit_realm_gone ' +
                      'TO \'' + user + '\'@\'%\'');
    for (const name of procedures) {
      await admin.query('GRANT EXECUTE ON PROCEDURE ' + scratch + '.' + name +
                        ' TO \'' + user + '\'@\'%\'');
    }
    const parsed = new URL(url.replace(/^mariadb:/, 'http:'));
    app = knexStore.openPool({ connectionString: 'mariadb://' + user +
      ':probe-app@' + parsed.host + '/' + scratch }, { max: 2 });
    const probe = auditPortable.forDriver({
      dialect: sqlDialect.forEngine('mariadb'), pool: app });
    const hidden = await app.query('SELECT COUNT(*) AS n FROM ' +
      'information_schema.routines WHERE routine_schema = DATABASE() AND ' +
      'routine_definition IS NULL');
    t.check(Number((hidden.rows[0] || {}).n) === 2,
            'I1. the application account cannot read either body',
            JSON.stringify(hidden.rows));
    const marked = await probe.auditPrivileges();
    t.check(marked.present && marked.functions && !marked.writable &&
            marked.floor === true,
            'I2. the script\'s procedures read as floored to it',
            JSON.stringify(marked));
    for (const name of procedures) {
      await owner.query(proc(name).replace(/ COMMENT '[^']*'/, ''));
    }
    const unmarked = await probe.auditPrivileges();
    t.check(unmarked.functions && unmarked.floor === false,
            'I3. the same procedures without the comment read as not ' +
            'floored', JSON.stringify(unmarked));
    let refused = '';
    try {
      await app.query('ALTER PROCEDURE sts_audit_retain COMMENT ' +
                      '\'sts-audit-floor-ms=2592000000\'');
    } catch (e) {
      log.debug("Caught in floorAsTheApplication(): " +
                ((e && e.message) || e));
      refused = String((e && e.message) || e);
    }
    t.check(/denied/i.test(refused),
            'I4. and the account cannot write the marker itself', refused);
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
  log.debug("Leaving floorAsTheApplication().");
}

module.exports = {
  name: 'mariadb_schema',
  describe: 'the MariaDB schema\'s script and module agree with each other ' +
            'and with PostgreSQL\'s tables (#677)',
  run: run
};
