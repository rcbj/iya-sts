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

module.exports = { onDatabase: onDatabase };
