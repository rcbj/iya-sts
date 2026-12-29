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
// with the TypeSpec operationId, and nothing there grants one. Taking the spread out of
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
  { method: 'GET', path: '/admin-api/agent-standing',
    operationId: 'getAgentStanding' },
  { path: '/admin-api/agent-standing/restore',
    operationId: 'restoreAgentStanding' },
  { path: '/admin-api/agent-standing/schedule',
    operationId: 'scheduleAgentStanding' },
  { path: '/admin-api/agent-standing/revoke',
    operationId: 'revokeAgentStanding' }
];

// `POST` unless it says otherwise.
const HOSTS = [
  { method: 'GET', path: '/admin-api/agent-sessions/continuations',
    operationId: 'getAgentContinuations' },
  { path: '/admin-api/agent-sessions/continuations/end',
    operationId: 'endAgentContinuation' },
  { path: '/admin-api/agent-sessions/continuations/revoke',
    operationId: 'revokeAgentContinuationStep' },
  { method: 'GET', path: '/admin-api/agent-hosts',
    operationId: 'getAgentHosts' },
  { path: '/admin-api/agent-hosts/create',
    operationId: 'createAgentHost' },
  { path: '/admin-api/agent-hosts/update',
    operationId: 'updateAgentHost' },
  { path: '/admin-api/agent-hosts/delete',
    operationId: 'deleteAgentHost' },
  { path: '/admin-api/agent-hosts/end-session',
    operationId: 'endAgentHostSession' },
  { method: 'GET', path: '/admin-api/agent-holds',
    operationId: 'getAgentHolds' },
  { path: '/admin-api/agent-holds/place',
    operationId: 'placeAgentHold' },
  { path: '/admin-api/agent-holds/restore',
    operationId: 'restoreAgentHold' },
  { path: '/admin-api/agent-holds/check',
    operationId: 'checkAgentHold' },
  { path: '/admin-api/agent-evidence/offer',
    operationId: 'offerAgentEvidence' }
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
  STANDING.concat(HOSTS).forEach(function (want) {
    const row = rowFor(routes, want.path);
    t.check(!!row, want.path + ' is on the management table',
      row ? 'present' : 'absent');
    t.equal(row && row.method, want.method || 'POST',
      want.path + ' is ' + (want.method || 'POST'));
    t.equal(row && row.operationId, want.operationId,
      want.path + ' is ' + want.operationId);
  });
  ['enable', 'grant', 'run'].forEach(function (gone) {
    t.check(!rowFor(routes, '/admin-api/agent-standing/' + gone),
      'nobody can ' + gone + ' a standing approval there');
  });
  const metadata = require('../sts_metadata');
  const endpoints = metadata && metadata.ENDPOINTS;
  const list = Array.isArray(endpoints) ? endpoints : [];
  t.check(Array.isArray(endpoints), 'sts_metadata exports ENDPOINTS',
    String(endpoints && endpoints.length));
  STANDING.concat(HOSTS).forEach(function (want) {
    const described = endpointDescribed(list, want.path);
    t.check(described, 'sts_metadata describes ' + want.path,
      described ? 'described' : 'absent');
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent standing mount',
  describe: 'Standing approval, agent hosts, holds and workload evidence ' +
    'are on the management route table (#3028) and sts_metadata ' +
    'describes them',
  run: run
};
