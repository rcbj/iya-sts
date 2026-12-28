// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: database_url.js
//
// The connection string of ANOTHER DATABASE on the server a test was given
// (STS_TEST_POSTGRES_URL, STS_TEST_MARIADB_URL): a scratch one it made. A URL
// may name no database at all (`postgres://user@host:5432`), and a pattern
// for "the last part" then replaced the host.
//
// AND HOW A TEST DIALS ONE (2026-12-28): over TLS, the chain and the host
// name verified, through the service's own `dialOptions()`. The stack's
// MariaDB refuses the clear (`--require-secure-transport=ON`), and `mysql2`
// asks for TLS only when it is given an `ssl` option, which a bare
// `{ connectionString }` is not; so a test's own connection to MariaDB
// failed where the driver's, dialled with `sslmode=require`, succeeded. The
// CA is the file the engine's variable names (STS_TEST_POSTGRES_CA,
// STS_TEST_MARIADB_CA) or, with none, node's default store and
// NODE_EXTRA_CA_CERTS, as `minted_portable.js`'s driver is.

const fs = require('fs');

const log = require('bunyan').createLogger({ name: 'database_url',
  level: process.env.LOG_LEVEL || 'info' });

/**
 * `url` with `database` in place of the one it names, if it names one.
 *
 * @param url - a connection string
 * @param database - the database's name
 * @returns the connection string
 */
function onDatabase(url, database) {
  log.debug("Entering onDatabase(). " + database);
  const parsed = new URL(url);
  parsed.pathname = '/' + database;
  log.debug("Leaving onDatabase().");
  return parsed.toString();
}

/**
 * The settings a test opens a connection to `url` with: what
 * `persistence_postgres.dialOptions()` answers, verifying, for the engine
 * the URL names.
 *
 * @param url - a `postgres://` or `mariadb://` connection string
 * @returns `{ connectionString, ssl }`, for `knex_store`'s
 *   `openConnection()` and `openPool()`
 */
function dialled(url) {
  log.debug("Entering dialled().");
  const engine = /^(mariadb|mysql):/i.test(String(url)) ? 'mariadb'
    : 'postgres';
  const caFile = process.env[engine === 'mariadb' ? 'STS_TEST_MARIADB_CA'
    : 'STS_TEST_POSTGRES_CA'] || '';
  const dial = require('../../persistence/persistence_postgres')
    .dialOptions(url, true, caFile ? fs.readFileSync(caFile, 'utf8') : '',
                 engine);
  if (dial.refused) {
    log.debug("Leaving dialled(). Refused.");
    throw new Error('the test database URL was refused: ' + dial.refused);
  }
  log.debug("Leaving dialled().");
  return { connectionString: dial.connectionString, ssl: dial.ssl };
}

module.exports = { onDatabase: onDatabase, dialled: dialled };
