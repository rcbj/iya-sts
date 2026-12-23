// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_routes.js
//
// ===========================================================================
// STANDING APPROVAL'S MANAGEMENT DOOR (#3028, section 13).
//
// The handlers on `mgmt-api/agent_standing_api`'s ROUTES, with a fake
// request and response. Standing approval is off until a caller whose
// role is security-administrator enables it. A realm administrator,
// including one who only holds admin:write, cannot. A presented token
// without admin:write is 403 on grant. A run past the stored limit is
// refused, and leaving the limit off the run does not turn it off.
// chosenBy is the caller. A client id is not an agent id. The body's
// session is not a different approval.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const api = require('../mgmt-api/agent_standing_api');

const log = require('bunyan').createLogger({
  name: 'agent-standing-routes',
  level: process.env.LOG_LEVEL || 'info'
});

const OFF = 'STS-AGENT-0201';
const ROLE = 'STS-AGENT-0202';
const NAME = 'STS-AGENT-0203';
const ABSENT = 'STS-AGENT-0206';
const OUTSIDE = 'STS-AGENT-0207';
const RUNS = 'STS-AGENT-0208';
const REVOKED = 'STS-AGENT-0212';
const WRITE = 'STS-AGENT-0071';

const OFF_TEXT = 'Standing approval is off.';
const ROLE_TEXT = 'Only a security administrator can set standing ' +
  'approval.';
const NAME_AGENT = 'Name the agent.';
const EXISTS = 'That standing approval already exists.';
const OUTSIDE_TEXT = 'That run is outside the standing approval. ' +
  'A one-transaction approval is required.';
const RUNS_TEXT = 'That run is past the run limit. ' +
  'A one-transaction approval is required.';
const REVOKED_TEXT = 'The standing approval was revoked.';
const NEEDS_WRITE = 'This operation needs admin:write.';

const ENABLE = '/admin-api/agent-standing/enable';
const GRANT = '/admin-api/agent-standing/grant';
const RUN = '/admin-api/agent-standing/run';
const REVOKE = '/admin-api/agent-standing/revoke';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function response(caller) {
  log.debug('Entering response().');
  const res = {
    locals: { apiCaller: caller || { name: 'ada' } },
    statusCode: 0,
    body: '',
    headers: {},
    status: function (n) {
      res.statusCode = n;
      return res;
    },
    type: function () {
      return res;
    },
    set: function (key, value) {
      res.headers[String(key).toLowerCase()] = value;
      return res;
    },
    send: function (text) {
      res.body = text;
      return res;
    }
  };
  log.debug('Leaving response().');
  return res;
}

function route(path) {
  log.debug('Entering route().');
  const rows = api.ROUTES.filter(function (row) {
    return row && row.method === 'POST' && row.path === path;
  });
  const handler = rows[0] && rows[0].handler;
  log.debug('Leaving route().');
  return handler;
}

function post(handler, payload, res, headers) {
  log.debug('Entering post().');
  const sent = Object.assign({
    'content-type': 'application/json'
  }, headers || {});
  const raw = payload === undefined || payload === null ? {} : payload;
  const work = handler({
    headers: sent,
    body: JSON.stringify(raw)
  }, res);
  log.debug('Leaving post().');
  return work;
}

function refused(t, res, status, code, sentence, what) {
  log.debug('Entering refused().');
  const json = JSON.parse(res.body || '{}');
  const errors = json && json.errors;
  t.check(res.statusCode === status && codeOf(res) === code &&
    json.ok === false && errors && errors.length === 1 &&
    errors[0] === sentence && res.body.indexOf('STS-') < 0 &&
    res.headers['cache-control'] === 'no-store',
    what, res.body);
  log.debug('Leaving refused().');
}

function accepted(t, res, what) {
  log.debug('Entering accepted().');
  const json = JSON.parse(res.body || '{}');
  t.check(res.statusCode === 200 && json.ok === true &&
    res.body.indexOf('STS-') < 0 &&
    res.headers['cache-control'] === 'no-store',
    what, res.body);
  log.debug('Leaving accepted().');
  return json;
}

function later(days) {
  log.debug('Entering later().');
  const ms = days * 24 * 60 * 60 * 1000;
  const text = new Date(Date.now() + ms).toISOString();
  log.debug('Leaving later().');
  return text;
}

function activity(over) {
  log.debug('Entering activity().');
  const stamp = nodeCrypto.randomBytes(4).toString('hex');
  const body = {
    approvalId: 'ap-' + stamp,
    agentId: 'agent-' + stamp,
    relationshipId: 'rel-' + stamp,
    operation: 'payroll.pay',
    resource: 'contractor-weekly',
    maxRuns: 1,
    maxAmount: 10,
    payee: 'contractor',
    endsAt: later(30)
  };
  const out = Object.assign(body, over || {});
  log.debug('Leaving activity().');
  return out;
}

function paths() {
  log.debug('Entering paths().');
  const list = api.ROUTES.map(function (row) {
    return row.method + ' ' + row.path;
  });
  list.sort();
  log.debug('Leaving paths().');
  return list.join('\n');
}

async function turnOff() {
  log.debug('Entering turnOff().');
  try {
    const res = response({
      name: 'sec-admin',
      scopes: ['admin:security']
    });
    await post(route(ENABLE), { enabled: false }, res, {});
  } catch (e) {
    log.debug('Caught in turnOff(): ' + ((e && e.message) || e));
  }
  log.debug('Leaving turnOff().');
}

async function door(t) {
  log.debug('Entering door().');
  const enable = route(ENABLE);
  const grant = route(GRANT);
  const runAct = route(RUN);
  const revoke = route(REVOKE);
  const mounted = { posts: 0 };
  api.registerRoutes({
    post: function () {
      mounted.posts += 1;
    },
    get: function () {
      mounted.posts += 1;
    }
  });
  const want = [
    'POST /admin-api/agent-standing/enable',
    'POST /admin-api/agent-standing/grant',
    'POST /admin-api/agent-standing/revoke',
    'POST /admin-api/agent-standing/run'
  ].sort().join('\n');
  t.equal(paths(), want, 'the standing routes are the four posts');
  t.equal(mounted.posts, 0, 'registerRoutes mounts nothing');
  t.check(typeof enable === 'function' && typeof grant === 'function' &&
    typeof runAct === 'function' && typeof revoke === 'function',
    'each standing route has a handler', '');

  const first = activity({
    chosenBy: 'mallory',
    enabled: true,
    role: 'security-administrator',
    session: 's1',
    transaction: 't1'
  });
  const off = response({ name: 'ada' });
  await post(grant, first, off, {});
  refused(t, off, 400, OFF, OFF_TEXT,
    'standing approval is off until it is set, and a body flag ' +
    'does not turn it on');

  const realm = response({
    name: 'realm-admin',
    role: 'realm-administrator'
  });
  await post(enable, {
    enabled: true,
    role: 'security-administrator'
  }, realm, {});
  refused(t, realm, 400, ROLE, ROLE_TEXT,
    'a realm administrator cannot turn standing approval on');

  const writer = response({
    name: 'writer',
    scopes: ['admin:write']
  });
  await post(enable, { enabled: true }, writer, {});
  refused(t, writer, 400, ROLE, ROLE_TEXT,
    'admin:write is a realm administrator and cannot enable it');

  const consoleAdmin = response({
    name: 'console-admin',
    role: 'security-administrator',
    roles: ['SECURITY_ADMIN', 'security-administrator'],
    scopes: ['admin:write']
  });
  await post(enable, { enabled: true }, consoleAdmin, {});
  refused(t, consoleAdmin, 400, ROLE, ROLE_TEXT,
    'a role stated on the caller does not enable it without the scope');

  const nobody = response({ name: 'ada' });
  await post(enable, { enabled: true }, nobody, {});
  refused(t, nobody, 400, ROLE, ROLE_TEXT,
    'a caller with no verified scope cannot enable it');

  const still = response({ name: 'ada' });
  await post(grant, first, still, {});
  refused(t, still, 400, OFF, OFF_TEXT,
    'the refused roles left standing approval off');

  const security = response({
    name: 'sec-admin',
    scopes: ['admin:security']
  });
  await post(enable, { enabled: true }, security, {});
  const turned = accepted(t, security,
    'a security administrator turns it on without admin:write');
  t.equal(turned.enabled, true,
    'enable reports the flag the engine stored');

  const reader = response({
    name: 'reader',
    role: 'security-administrator',
    scopes: ['admin:read']
  });
  await post(grant, first, reader, {});
  refused(t, reader, 403, WRITE, NEEDS_WRITE,
    'a presented token without admin:write is 403 on grant');

  const garbage = response({ name: 'ada' });
  await post(grant, activity(), garbage, {
    authorization: 'Bearer not-a-token'
  });
  refused(t, garbage, 403, WRITE, NEEDS_WRITE,
    'a token that does not verify is refused on grant');

  const client = response({ name: 'ada' });
  await post(grant, {
    client_id: 'sts-api-client',
    approvalId: 'ap-client-' + first.approvalId,
    relationshipId: first.relationshipId,
    operation: first.operation,
    resource: first.resource,
    maxRuns: 1,
    maxAmount: 10,
    payee: 'contractor',
    endsAt: first.endsAt
  }, client, {});
  refused(t, client, 400, NAME, NAME_AGENT,
    'a client id is not an agent id');

  const opened = response({ name: 'ada' });
  await post(grant, first, opened, {});
  const granted = accepted(t, opened,
    'the open API grants once a security administrator has enabled');
  t.check(granted.chosenBy === 'ada' && granted.approvalId ===
    first.approvalId && granted.maxRuns === 1 &&
    JSON.stringify(granted).indexOf('mallory') < 0,
    'chosenBy is the caller, not the body', JSON.stringify(granted));

  const again = response({ name: 'ada' });
  const second = Object.assign({}, first, {
    approvalId: first.approvalId + '-b',
    session: 's2',
    transaction: 't2',
    chosenBy: 'someone-else'
  });
  await post(grant, second, again, {});
  refused(t, again, 400, ABSENT, EXISTS,
    'a different session and transaction are the same binding');

  const runBody = {
    approvalId: first.approvalId,
    agentId: first.agentId,
    relationshipId: first.relationshipId,
    operation: first.operation,
    resource: first.resource,
    amount: 10,
    payee: 'contractor',
    maxRuns: null,
    maxAmount: null,
    endOnHighRisk: false,
    endOnNewErrorClass: false,
    session: 'run-session',
    transaction: 'run-txn',
    chosenBy: 'mallory'
  };
  const once = response({ name: 'ada' });
  await post(runAct, runBody, once, {});
  const ran = accepted(t, once,
    'a matching run proceeds, and a body limit does not raise it');
  t.equal(ran.run, 1, 'the first matching run is run 1');

  const omitted = {
    approvalId: first.approvalId,
    agentId: first.agentId,
    relationshipId: first.relationshipId,
    operation: first.operation,
    resource: first.resource,
    payee: 'contractor',
    maxAmount: null,
    maxRuns: null,
    endOnHighRisk: false
  };
  const skipped = response({ name: 'ada' });
  await post(runAct, omitted, skipped, {});
  refused(t, skipped, 400, OUTSIDE, OUTSIDE_TEXT,
    'leaving the amount off the run does not remove the ceiling');

  const past = response({ name: 'ada' });
  await post(runAct, runBody, past, {});
  refused(t, past, 400, RUNS, RUNS_TEXT,
    'a run past the stored limit is refused');

  const ended = response({ name: 'ada' });
  await post(revoke, { approvalId: first.approvalId }, ended, {});
  accepted(t, ended, 'revoke accepts the caller');
  const after = response({ name: 'ada' });
  await post(runAct, runBody, after, {});
  refused(t, after, 400, REVOKED, REVOKED_TEXT,
    'revoke stops the next matching run');
  log.debug('Leaving door().');
}

async function run(t) {
  log.debug('Entering run().');
  try {
    await door(t);
  } finally {
    await turnOff();
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent standing routes',
  describe: 'Standing approval on /admin-api (#3028): off until a ' +
    'security administrator enables it, and a run keeps the stored ' +
    'limits',
  run: run
};
