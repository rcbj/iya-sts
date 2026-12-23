// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_mount.js
//
// ===========================================================================
// STANDING APPROVAL IS ON THE MANAGEMENT TABLE (#3028).
//
// The four operations are rows of `mgmt-api/admin_api`'s ROUTES, each
// POST, each with the TypeSpec operationId. Taking the spread out of
// `AdminApi.buildRoutes` leaves them off that table, and the path
// checks below fail. They are not read off
// `agent_standing_api.ROUTES`, which exists whether or not the
// management table spreads it.
//
// Agent holds are not this slice. `/admin-api/agent-holds/place`,
// `/restore` and `/check` are absent from the same table.
//
// `sts_metadata.ts` exports `ENDPOINTS` (the file's own header: the
// three tables are data, and a test reads them as arrays). Requiring
// the module does not call `listen()`, so the description checks are
// made here.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'agent-standing-mount',
  level: process.env.LOG_LEVEL || 'info'
});

const STANDING = [
  { path: '/admin-api/agent-standing/enable',
    operationId: 'setAgentStandingEnabled' },
  { path: '/admin-api/agent-standing/grant',
    operationId: 'grantAgentStanding' },
  { path: '/admin-api/agent-standing/run',
    operationId: 'runAgentStanding' },
  { path: '/admin-api/agent-standing/revoke',
    operationId: 'revokeAgentStanding' }
];

const HOLDS = [
  '/admin-api/agent-holds/place',
  '/admin-api/agent-holds/restore',
  '/admin-api/agent-holds/check'
];

function pathOf(entry) {
  log.debug('Entering pathOf().');
  let value = '';
  if (entry && entry.path) {
    value = String(entry.path);
  } else if (entry && entry.route) {
    value = String(entry.route);
  }
  log.debug('Leaving pathOf().');
  return value;
}

function rowFor(routes, path) {
  log.debug('Entering rowFor().');
  let found = null;
  routes.forEach(function (entry) {
    if (pathOf(entry) === path) {
      found = entry;
    }
  });
  log.debug('Leaving rowFor().');
  return found;
}

function endpointDescribed(endpoints, path) {
  log.debug('Entering endpointDescribed().');
  let yes = false;
  endpoints.forEach(function (row) {
    if (row && row.path === path) {
      yes = true;
    }
  });
  log.debug('Leaving endpointDescribed().');
  return yes;
}

function run(t) {
  log.debug('Entering run().');
  const adminApi = require('../mgmt-api/admin_api');
  const table = adminApi.ROUTES;
  const routes = Array.isArray(table) ? table : [];
  t.check(Array.isArray(table), 'the management route table was built',
    String(table && table.length));
  STANDING.forEach(function (want) {
    const row = rowFor(routes, want.path);
    t.check(!!row, want.path + ' is on the management table',
      row ? 'present' : 'absent');
    t.equal(row && row.method, 'POST', want.path + ' is POST');
    t.equal(row && row.operationId, want.operationId,
      want.path + ' is ' + want.operationId);
  });
  HOLDS.forEach(function (path) {
    const row = rowFor(routes, path);
    t.check(row === null, path + ' is not mounted',
      row ? pathOf(row) : 'absent');
  });
  const metadata = require('../sts_metadata');
  const endpoints = metadata && metadata.ENDPOINTS;
  const list = Array.isArray(endpoints) ? endpoints : [];
  t.check(Array.isArray(endpoints), 'sts_metadata exports ENDPOINTS',
    String(endpoints && endpoints.length));
  STANDING.forEach(function (want) {
    const described = endpointDescribed(list, want.path);
    t.check(described, 'sts_metadata describes ' + want.path,
      described ? 'described' : 'absent');
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent standing mount',
  describe: 'Standing approval is on the management route table ' +
    '(#3028) and sts_metadata describes it; agent holds are not',
  run: run
};
