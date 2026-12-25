// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_session.js
//
// ===========================================================================
// EXECUTION SESSIONS (#3028, section 8), OVER HTTP.
//
// Two sessions name one delegation. Terminating the first leaves the
// second live, and the ended row stays readable. A missing id is
// refused. A presented token without admin:write is refused with the
// agent register's sentence. `live` in the body does not end a session.
// A session opened in realm A is not listed or ended from realm B.
// The audit row for the session is found by `?session=<id>`.
//
// A session needs a live delegation that names its agent and its
// audience, and an active agent. Suspending the delegation, revoking it or
// suspending the agent ends the sessions, and resuming brings none back.
// One delegation holds a hundred live sessions, and ended ones do not
// count. One session's answer says whom it was for and what happened in
// it. GNAP and WS-Trust naming a session are their jobs'. The retention job
// writes down, once, the sessions whose delegation expired.
//
// `local: true`. The realms are removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const agentKit = require('./agent_job_kit.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE. A hand-run without one still
  // loads, and the log says why.
  appconfigProblem = e;
  appconfig = {};
}

const bunyan = require('bunyan');
const log = bunyan.createLogger({
  name: 'sts_agent_session',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info'
});
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + ((appconfigProblem && appconfigProblem.message) ||
    appconfigProblem));
}

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const base = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const STAMP = Date.now().toString(36) +
  crypto.randomBytes(3).toString('hex');
const REALM = ('ses' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const REALM_B = ('b' + REALM).slice(0, 30);
const ALICE = ('sesa' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 32);
const TOOLS = 'https://tools.example/';
const READ_NAME = 'ses.read';
// A permission of the tool's API, as a delegation names it.
const READ = TOOLS + READ_NAME;
const FUTURE = '2099-01-01T00:00:00Z';
const LIVE_CAP = 100;
const AUDIENCE_ONE = 'https://tools.example/one';
const AUDIENCE_TWO = 'https://tools.example/two';
const ENDING = TOOLS + 'ending';
const EXPIRING = TOOLS + 'expiring';
// The access policy refuses first and says what the write needs. The
// operation's own check stands behind it with a sentence of its own.
const NEEDS_WRITE = /needs admin:write/;
const NAME_AGENT = 'Name the agent.';
const NAME_SESSION = 'Name the session.';
const NO_SESSION = 'No such session.';
const NOT_LIVE = 'That session is not live.';
const SHAPE = 'agentId,agents,audience,delegationId,endReason,endedAt,' +
  'expiresAt,from,id,live,openedAt,workload,workloadExpiresAt';
const UNKNOWN_QUERY = 'The query parameter "live" is not one this ' +
  'operation takes. Its parameters in the OpenAPI document list the ' +
  'ones it does.';
const NOT_A_STRING = 'The query parameter "session" must be a value ' +
  'of type string.';
const NOT_LIVE_MEMBER = '"live" is not a member of this request. The ' +
  'operation\'s schema in the OpenAPI document lists what is.';
const NOT_SESSION_MEMBER = '"session" is not a member of this request. ' +
  'The operation\'s schema in the OpenAPI document lists what is.';
const LIST_PATH = '/admin-api/agent-sessions';
const OPEN_PATH = '/admin-api/agent-sessions/open';
const END_PATH = '/admin-api/agent-sessions/terminate';

let checks = 0;
let realmMade = false;
let realmBMade = false;
let prefix = '';
let writer = '';
let reader = '';
let DELEGATION = '';

function check(what, fn) {
  log.debug('Entering check().');
  fn();
  checks += 1;
  log.info('  ok ' + what);
  log.debug('Leaving check().');
}

function noCode(text) {
  log.debug('Entering noCode().');
  assert.ok(String(text || '').indexOf('STS-') < 0,
    String(text || '').slice(0, 400));
  log.debug('Leaving noCode().');
}

function site() {
  log.debug('Entering site().');
  log.debug('Leaving site().');
  return base + prefix;
}

function says(answer, sentence) {
  log.debug('Entering says().');
  const errors = (answer.body && answer.body.errors) || [];
  if (sentence instanceof RegExp) {
    assert.strictEqual(errors.length, 1, JSON.stringify(errors));
    assert.match(errors[0], sentence);
  } else {
    assert.deepStrictEqual(errors, [sentence], JSON.stringify(errors));
  }
  log.debug('Leaving says().');
}

function stored(answer) {
  log.debug('Entering stored().');
  assert.ok(String(answer.cache || '').indexOf('no-store') >= 0,
    String(answer.cache));
  noCode(answer.text);
  log.debug('Leaving stored().');
}

function keysOf(session) {
  log.debug('Entering keysOf().');
  const keys = Object.keys(session || {}).sort().join(',');
  log.debug('Leaving keysOf().');
  return keys;
}

function rowOf(sessions, id) {
  log.debug('Entering rowOf().');
  let found = null;
  (sessions || []).forEach(function (row) {
    if (row && row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving rowOf().');
  return found;
}

async function call(method, path, payload, headers) {
  log.debug('Entering call(). ' + method + ' ' + path);
  const options = { method: method, redirect: 'manual', headers: {} };
  if (writer) {
    options.headers.authorization = 'Bearer ' + writer;
  }
  const extra = headers || {};
  Object.keys(extra).forEach(function (key) {
    options.headers[key] = extra[key];
  });
  if (payload !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(site() + path, options);
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    // An HTML shell or Express's own 404 is not JSON. The status is
    // what the check reads.
    body = null;
  }
  const cache = response.headers.get('cache-control') || '';
  log.debug('Leaving call(). status=' + response.status);
  return { status: response.status, body: body, text: text, cache: cache };
}

function bearer(token) {
  log.debug('Entering bearer().');
  log.debug('Leaving bearer().');
  return { authorization: 'Bearer ' + token };
}

async function mint(url, id, secret, scope, resource) {
  log.debug('Entering mint().');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: scope,
    resource: resource
  });
  const response = await fetch(url, {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: 'Basic ' +
        Buffer.from(id + ':' + secret).toString('base64')
    },
    body: form.toString()
  });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in mint(): ' + ((e && e.message) || e));
    body = null;
  }
  assert.strictEqual(response.status, HttpStatus.OK, text.slice(0, 400));
  assert.ok(body && body.access_token, text.slice(0, 300));
  log.debug('Leaving mint().');
  return body.access_token;
}

async function adminTokens() {
  log.debug('Entering adminTokens().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET or ' +
    'ADMIN_API_CLIENT_SECRET is set');
  const resource = base + '/admin-api';
  writer = await mint(base + '/oauth2/token', 'sts-api-client', secret,
    'admin:read admin:write', resource);
  reader = await mint(base + '/oauth2/token', 'sts-api-client', secret,
    'admin:read', resource);
  log.debug('Leaving adminTokens().');
}

async function person(username) {
  log.debug('Entering person(). ' + username);
  const answer = await call('POST', '/admin-api/users/create', {
    username: username, invent: false,
    attributes: {
      cn: username, givenName: 'Agent', sn: username,
      mail: username + '@' + REALM + '.example.net'
    }
  });
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  log.debug('Leaving person().');
}

// A write that has to succeed, and its answer.
async function act(path, payload) {
  log.debug('Entering act(). ' + path);
  const answer = await call('POST', '/admin-api' + path, payload);
  assert.ok(answer.status === HttpStatus.OK && answer.body &&
    answer.body.ok !== false, path + ': ' + answer.status + ' ' +
    answer.text.slice(0, 400));
  log.debug('Leaving act().');
  return answer.body;
}

async function personDn(username) {
  log.debug('Entering personDn().');
  const answer = await call('GET', '/admin-api/ldap/directory?per=50&q=' +
    encodeURIComponent(username));
  const row = ((answer.body && answer.body.entries) || []).filter(
    function (entry) {
      return String(entry.dn).toLowerCase().indexOf(
        '=' + username + ',ou=users,') > 0;
    })[0];
  assert.ok(row, answer.text.slice(0, 400));
  log.debug('Leaving personDn().');
  return row.dn;
}

async function grant(from, agentId, audiences, expiresAt) {
  log.debug('Entering grant().');
  const made = await act('/agent-delegations/grant', { delegator: from,
    delegate: 'urn:uuid:' + agentId, sponsor: from,
    expiresAt: expiresAt || FUTURE,
    scopes: [READ], heldScopes: [READ], audiences: audiences,
    resources: audiences, operations: ['read'] });
  log.debug('Leaving grant().');
  return made.relationship.id;
}

async function openOn(agentId, delegationId, audience) {
  log.debug('Entering openOn().');
  const answer = await call('POST', OPEN_PATH, { agentId: agentId,
    delegationId: delegationId, audience: audience });
  log.debug('Leaving openOn().');
  return answer;
}

function refusedWith(answer, sentence) {
  log.debug('Entering refusedWith().');
  assert.strictEqual(answer.status, HttpStatus.BAD_REQUEST,
    answer.text.slice(0, 400));
  says(answer, sentence);
  noCode(answer.text);
  log.debug('Leaving refusedWith().');
}

// What a session rests on is read when it is opened.
async function needsItsDelegation(agentId, alice) {
  log.debug('Entering needsItsDelegation().');
  const invented = await openOn(agentId, 'delegation-' + STAMP,
    AUDIENCE_ONE);
  const other = await act('/agents/create', { owner: ALICE, sponsor: ALICE,
    purpose: 'pending ' + STAMP });
  const theirs = await openOn(other.agent.id, DELEGATION, AUDIENCE_ONE);
  const elsewhere = await openOn(agentId, DELEGATION,
    'https://elsewhere.example/');
  check('an invented delegation, another agent and another audience are ' +
    'refused', function () {
    refusedWith(invented, 'A session needs a live delegation.');
    refusedWith(theirs, 'That delegation does not name that agent.');
    refusedWith(elsewhere, 'That delegation does not name that audience.');
  });
  await act('/agents/activate', { id: other.agent.id });
  const own = await grant(alice, other.agent.id, [AUDIENCE_ONE]);
  const held = await openOn(other.agent.id, own, AUDIENCE_ONE);
  assert.strictEqual(held.status, HttpStatus.OK, held.text.slice(0, 300));
  await act('/agents/suspend', { id: other.agent.id });
  const stopped = await one(held.body.session.id);
  const barred = await openOn(other.agent.id, own, AUDIENCE_ONE);
  await act('/agents/resume', { id: other.agent.id });
  const after = await one(held.body.session.id);
  check('a suspended agent\'s session is not live, and a resume brings ' +
    'none back', function () {
    assert.strictEqual(stopped.body.session.live, false);
    assert.ok(stopped.body.session.endReason, stopped.text);
    assert.strictEqual(barred.status, HttpStatus.BAD_REQUEST, barred.text);
    assert.strictEqual(after.body.session.live, false, after.text);
    assert.strictEqual(stopped.body.correlation.person, alice);
    assert.deepStrictEqual(stopped.body.correlation.chain, [own]);
    assert.ok(after.body.correlation.events.some(function (event) {
      return event.kind === 'end';
    }), after.text);
  });
  log.debug('Leaving needsItsDelegation().');
}

// Nothing asks for these sessions between the act and the read.
async function endsWithItsDelegation(agentId, alice) {
  log.debug('Entering endsWithItsDelegation().');
  const audience = ENDING;
  await act('/agent-delegations/revoke', { id: DELEGATION });
  const revoked = await listed();
  check('revoking the delegation ends every session on it', function () {
    const mine = revoked.body.sessions.filter(function (row) {
      return row.delegationId === DELEGATION;
    });
    assert.ok(mine.length > 0);
    mine.forEach(function (row) {
      assert.strictEqual(row.live, false, JSON.stringify(row));
      assert.ok(row.endedAt && row.endReason, JSON.stringify(row));
    });
  });
  const fresh = await grant(alice, agentId, [audience]);
  const before = await openOn(agentId, fresh, audience);
  assert.strictEqual(before.status, HttpStatus.OK, before.text);
  await act('/agent-delegations/suspend', { id: fresh });
  const barred = await openOn(agentId, fresh, audience);
  await act('/agent-delegations/resume', { id: fresh });
  const old = await one(before.body.session.id);
  const next = await openOn(agentId, fresh, audience);
  check('a suspended and resumed delegation revives no session',
    function () {
      refusedWith(barred, 'A session needs a live delegation.');
      assert.strictEqual(old.body.session.live, false, old.text);
      assert.strictEqual(next.status, HttpStatus.OK, next.text);
      assert.strictEqual(next.body.session.live, true);
    });
  const ids = [];
  for (let i = 0; i <= LIVE_CAP; i += 1) {
    const opened = await openOn(agentId, fresh, audience);
    assert.strictEqual(opened.status, HttpStatus.OK, opened.text);
    ids.push(opened.body.session.id);
  }
  const all = (await listed()).body.sessions;
  check('session ' + (LIVE_CAP + 1) + ' of one delegation ends its oldest',
    function () {
      const live = all.filter(function (row) {
        return row.delegationId === fresh && row.live;
      });
      assert.strictEqual(live.length, LIVE_CAP);
      assert.strictEqual(rowOf(all, ids[0]).endReason, 'replaced');
      assert.strictEqual(rowOf(all, ids[LIVE_CAP]).live, true);
    });
  // One delegation in a direction at a time.
  await act('/agent-delegations/revoke', { id: fresh });
  await sweeps(agentId, alice);
  log.debug('Leaving endsWithItsDelegation().');
}

// The retention job's run, waited for: what it says it did.
async function retention() {
  log.debug('Entering retention().');
  const asked = await call('POST', '/admin-api/scheduler/run',
    { job: 'agents.records-retention', realm: REALM });
  assert.ok(asked.body && asked.body.ok && asked.body.runId,
    asked.status + ' ' + asked.text.slice(0, 400));
  let run = {};
  for (let i = 0; i < 150 && !/succeeded|failed/.test(run.state); i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 200);
    });
    const seen = await call('GET', '/admin-api/scheduler?run=' +
      encodeURIComponent(asked.body.runId));
    run = (seen.body && seen.body.detail) || {};
  }
  assert.strictEqual(run.state, 'succeeded', JSON.stringify(run));
  log.debug('Leaving retention().');
  return JSON.parse(run.result);
}

// What every retention run of this realm that started after `since` wrote
// down. The hour's own run of a new realm comes when the service gets to it,
// so it may be the one that finds a session, and not the run asked for here.
async function endedSince(since) {
  log.debug('Entering endedSince().');
  const list = await call('GET', '/admin-api/scheduler?per=500' +
    '&job=agents.records-retention');
  assert.strictEqual(list.status, HttpStatus.OK, list.text.slice(0, 300));
  let ended = 0;
  for (const one of list.body.runs.filter(function (run) {
    return run.realm === REALM && Date.parse(run.startedAt) >= since;
  })) {
    const seen = await call('GET', '/admin-api/scheduler?run=' +
      encodeURIComponent(one.runId));
    const run = (seen.body && seen.body.detail) || {};
    assert.strictEqual(run.state, 'succeeded', JSON.stringify(run));
    ended += JSON.parse(run.result).sessionsEnded;
  }
  log.debug('Leaving endedSince(). ' + ended);
  return ended;
}

// An act that ends a delegation ends its sessions there and then; an expiry is
// nobody's act. Every read answers from the delegation, so only the job's own
// count shows that it wrote the ends down.
async function sweeps(agentId, alice) {
  log.debug('Entering sweeps().');
  const audience = EXPIRING;
  // What died before this is written down first: a run after the grant would
  // count these sessions itself when the machine is slow.
  await retention();
  const began = Date.now();
  const ends = began + 10000;
  const brief = await grant(alice, agentId, [audience],
    new Date(ends).toISOString());
  for (let i = 0; i < 3; i += 1) {
    const opened = await openOn(agentId, brief, audience);
    assert.strictEqual(opened.status, HttpStatus.OK, opened.text);
  }
  await new Promise(function (resolve) {
    setTimeout(resolve, Math.max(0, ends - Date.now()) + 1100);
  });
  await retention();
  const second = await retention();
  const ended = await endedSince(began);
  check('the retention job writes down each session of an expired delegation',
    function () {
      assert.strictEqual(ended, 3);
      assert.strictEqual(second.sessionsEnded, 0, JSON.stringify(second));
    });
  log.debug('Leaving sweeps().');
}

async function openSession(agentId, audience, headers) {
  log.debug('Entering openSession().');
  const answer = await call('POST', OPEN_PATH, {
    agentId: agentId,
    delegationId: DELEGATION,
    audience: audience
  }, headers);
  log.debug('Leaving openSession().');
  return answer;
}

async function endSession(id, payload, headers) {
  log.debug('Entering endSession().');
  const body = payload || { id: id };
  const answer = await call('POST', END_PATH, body, headers);
  log.debug('Leaving endSession().');
  return answer;
}

async function one(id) {
  log.debug('Entering one().');
  const answer = await call('GET', LIST_PATH + '?session=' +
    encodeURIComponent(id));
  log.debug('Leaving one().');
  return answer;
}

async function listed() {
  log.debug('Entering listed().');
  const answer = await call('GET', LIST_PATH);
  log.debug('Leaving listed().');
  return answer;
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'sessions (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  const madeB = await call('POST', '/admin-api/realms/create', {
    id: REALM_B, domain: REALM_B + '.example.net',
    name: 'sessions B (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the other realm is created', function () {
    assert.strictEqual(madeB.status, HttpStatus.OK,
      madeB.text.slice(0, 400));
  });
  realmBMade = true;
  prefix = '/realm/' + REALM;
  await agentKit.classify(base + prefix);
  await person(ALICE);
  const agent = await call('POST', '/admin-api/agents/create', {
    owner: ALICE, sponsor: ALICE, purpose: 'sessions ' + STAMP
  });
  const agentId = agent.body && agent.body.agent && agent.body.agent.id;
  check('the agent is a directory entry, not the owner\'s name',
    function () {
      assert.strictEqual(agent.status, HttpStatus.OK,
        agent.text.slice(0, 400));
      assert.ok(agentId && agentId !== ALICE && agentId !== 'the-admin',
        agent.text.slice(0, 400));
    });

  const audiences = [AUDIENCE_ONE, AUDIENCE_TWO, TOOLS + 'read',
    TOOLS + 'three', TOOLS + 'batch/new'];
  for (let i = 0; i < 8; i += 1) {
    audiences.push(TOOLS + 'batch/' + i);
  }
  await act('/applications/create', { identifier: 'tool-' + STAMP,
    kind: 'oauth2-client', name: 'tool', protocols: ['oauth2'],
    fields: { oauthClientId: ['tool-' + STAMP],
      oauthAudience: audiences.concat(ENDING, EXPIRING),
      oauthPermissionBaseUri: TOOLS, oauthPermission: [READ_NAME],
      oauthAllowedScope: [READ] } });
  await act('/agents/activate', { id: agentId });
  const alice = await personDn(ALICE);
  DELEGATION = await grant(alice, agentId, audiences);
  await needsItsDelegation(agentId, alice);

  const first = await openSession(agentId, AUDIENCE_ONE);
  const second = await openSession(agentId, AUDIENCE_TWO);
  const firstId = first.body && first.body.session &&
    first.body.session.id;
  const secondId = second.body && second.body.session &&
    second.body.session.id;
  check('two live sessions share the delegation and not the id',
    function () {
      assert.strictEqual(first.status, HttpStatus.OK,
        first.text.slice(0, 400));
      assert.strictEqual(second.status, HttpStatus.OK,
        second.text.slice(0, 400));
      stored(first);
      assert.ok(firstId && secondId && firstId !== secondId, firstId);
      assert.strictEqual(first.body.session.live, true);
      assert.strictEqual(second.body.session.live, true);
      assert.strictEqual(first.body.session.delegationId, DELEGATION);
      assert.strictEqual(second.body.session.delegationId, DELEGATION);
      assert.strictEqual(first.body.session.audience, AUDIENCE_ONE);
      assert.strictEqual(second.body.session.audience, AUDIENCE_TWO);
      assert.strictEqual(first.body.session.agentId, agentId);
      assert.strictEqual(keysOf(first.body.session), SHAPE);
      // Alice delegated to this agent herself, so it came through no other.
      assert.deepStrictEqual(first.body.session.agents,
        ['urn:uuid:' + agentId]);
      // An administrator opened it: it follows no session, and nobody showed
      // what the agent runs on.
      assert.deepStrictEqual([first.body.session.from,
        first.body.session.workload, first.body.session.workloadExpiresAt],
      ['', '', '']);
    });

  prefix = '/realm/' + REALM_B;
  const foreign = await listed();
  check('realm B does not list realm A\'s sessions', function () {
    assert.strictEqual(foreign.status, HttpStatus.OK,
      foreign.text.slice(0, 400));
    const rows = (foreign.body && foreign.body.sessions) || [];
    assert.strictEqual(rowOf(rows, firstId), null);
    assert.strictEqual(rowOf(rows, secondId), null);
  });
  const foreignEnd = await endSession(firstId);
  check('realm B does not terminate realm A\'s session', function () {
    assert.strictEqual(foreignEnd.status, HttpStatus.NOT_FOUND,
      foreignEnd.text.slice(0, 400));
    says(foreignEnd, NO_SESSION);
    noCode(foreignEnd.text);
  });
  prefix = '/realm/' + REALM;
  const stillFirst = await one(firstId);
  const stillSecond = await one(secondId);
  check('both sessions stay live in their own realm', function () {
    assert.strictEqual(stillFirst.status, HttpStatus.OK,
      stillFirst.text.slice(0, 400));
    assert.strictEqual(stillSecond.status, HttpStatus.OK,
      stillSecond.text.slice(0, 400));
    assert.strictEqual(stillFirst.body.session.live, true);
    assert.strictEqual(stillSecond.body.session.live, true);
    assert.strictEqual(stillSecond.body.session.delegationId, DELEGATION);
  });

  const stopped = await endSession(firstId);
  const sibling = await one(secondId);
  const ended = await one(firstId);
  const both = await listed();
  check('terminating one leaves the sibling live and the ended row ' +
    'readable', function () {
    assert.strictEqual(stopped.status, HttpStatus.OK,
      stopped.text.slice(0, 400));
    stored(stopped);
    assert.strictEqual(stopped.body.session.live, false);
    assert.strictEqual(stopped.body.session.id, firstId);
    assert.strictEqual(stopped.body.session.delegationId, DELEGATION);
    assert.strictEqual(sibling.status, HttpStatus.OK,
      sibling.text.slice(0, 400));
    assert.strictEqual(sibling.body.session.live, true);
    assert.strictEqual(sibling.body.session.delegationId, DELEGATION);
    assert.strictEqual(sibling.body.session.audience, AUDIENCE_TWO);
    assert.strictEqual(ended.status, HttpStatus.OK,
      ended.text.slice(0, 400));
    assert.strictEqual(ended.body.session.live, false);
    const rows = both.body.sessions;
    assert.strictEqual(both.status, HttpStatus.OK, both.text.slice(0, 400));
    assert.strictEqual(rowOf(rows, firstId).live, false);
    assert.strictEqual(rowOf(rows, secondId).live, true);
  });

  const again = await endSession(firstId);
  const siblingAfter = await one(secondId);
  check('terminating a session that is not live is refused', function () {
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST,
      again.text.slice(0, 400));
    says(again, NOT_LIVE);
    noCode(again.text);
    assert.strictEqual(siblingAfter.body.session.live, true);
  });

  const missing = await endSession(null, {});
  check('terminate with no id is refused', function () {
    assert.strictEqual(missing.status, HttpStatus.BAD_REQUEST,
      missing.text.slice(0, 400));
    says(missing, NAME_SESSION);
    noCode(missing.text);
  });
  const blank = await endSession(null, { id: '   ' });
  check('a blank id is a missing id', function () {
    assert.strictEqual(blank.status, HttpStatus.BAD_REQUEST,
      blank.text.slice(0, 400));
    says(blank, NAME_SESSION);
  });
  const swapped = await endSession(null, { session: secondId });
  const afterSwap = await one(secondId);
  check('a session member is not the id, and the sibling stays live',
    function () {
      assert.strictEqual(swapped.status, HttpStatus.BAD_REQUEST,
        swapped.text.slice(0, 400));
      says(swapped, NOT_SESSION_MEMBER);
      noCode(swapped.text);
      assert.strictEqual(afterSwap.body.session.live, true);
      assert.strictEqual(afterSwap.body.session.delegationId, DELEGATION);
    });
  const unknown = await endSession('no-such-session');
  check('an unknown id is refused and is not a live session', function () {
    assert.strictEqual(unknown.status, HttpStatus.NOT_FOUND,
      unknown.text.slice(0, 400));
    says(unknown, NO_SESSION);
    noCode(unknown.text);
    assert.ok(!unknown.body.session || unknown.body.session.live !== true);
  });

  const readList = await call('GET', LIST_PATH, undefined, bearer(reader));
  check('a token with admin:read can list', function () {
    assert.strictEqual(readList.status, HttpStatus.OK,
      readList.text.slice(0, 400));
    stored(readList);
    assert.strictEqual(rowOf(readList.body.sessions, secondId).live, true);
  });
  const readOpen = await openSession(agentId, 'https://tools.example/read',
    bearer(reader));
  check('a token without admin:write does not open', function () {
    assert.strictEqual(readOpen.status, HttpStatus.FORBIDDEN,
      readOpen.text.slice(0, 400));
    says(readOpen, NEEDS_WRITE);
    noCode(readOpen.text);
    stored(readOpen);
  });
  const readEnd = await endSession(secondId, { id: secondId },
    bearer(reader));
  const afterRead = await one(secondId);
  check('a token without admin:write does not terminate', function () {
    assert.strictEqual(readEnd.status, HttpStatus.FORBIDDEN,
      readEnd.text.slice(0, 400));
    says(readEnd, NEEDS_WRITE);
    noCode(readEnd.text);
    assert.strictEqual(afterRead.body.session.live, true);
  });
  const garbage = await endSession(secondId, { id: secondId },
    { authorization: 'Bearer not-a-token' });
  const afterGarbage = await one(secondId);
  check('a token that does not verify does not terminate', function () {
    assert.strictEqual(garbage.status, HttpStatus.UNAUTHORIZED,
      garbage.text.slice(0, 400));
    noCode(garbage.text);
    assert.strictEqual(afterGarbage.body.session.live, true);
    assert.strictEqual(afterGarbage.body.session.delegationId, DELEGATION);
  });

  const poked = await endSession(null, { id: secondId, live: true });
  const afterPoke = await one(secondId);
  check('live in the body is refused and the session stays live',
    function () {
      assert.strictEqual(poked.status, HttpStatus.BAD_REQUEST,
        poked.text.slice(0, 400));
      says(poked, NOT_LIVE_MEMBER);
      noCode(poked.text);
      assert.strictEqual(afterPoke.body.session.live, true);
    });

  const badQuery = await call('GET', LIST_PATH + '?live=1');
  check('a query parameter the operation does not take is refused',
    function () {
      assert.strictEqual(badQuery.status, HttpStatus.BAD_REQUEST,
        badQuery.text.slice(0, 400));
      says(badQuery, UNKNOWN_QUERY);
      noCode(badQuery.text);
    });
  const repeated = await call('GET', LIST_PATH + '?session=a&session=b');
  check('a repeated session query is not the list', function () {
    assert.strictEqual(repeated.status, HttpStatus.BAD_REQUEST,
      repeated.text.slice(0, 400));
    says(repeated, NOT_A_STRING);
    assert.ok(!repeated.body || !Array.isArray(repeated.body.sessions));
  });
  const blanks = await call('GET', LIST_PATH + '?session=%20%20');
  check('a blank session query is the list', function () {
    assert.strictEqual(blanks.status, HttpStatus.OK,
      blanks.text.slice(0, 400));
    assert.strictEqual(rowOf(blanks.body.sessions, firstId).live, false);
    assert.strictEqual(rowOf(blanks.body.sessions, secondId).live, true);
  });

  const noAgent = await openSession('   ', 'https://tools.example/none');
  const afterNoAgent = await listed();
  check('opening with no agent is refused and adds no live session',
    function () {
      assert.strictEqual(noAgent.status, HttpStatus.BAD_REQUEST,
        noAgent.text.slice(0, 400));
      says(noAgent, NAME_AGENT);
      noCode(noAgent.text);
      const before = (both.body && both.body.sessions) || [];
      const after = afterNoAgent.body.sessions;
      assert.strictEqual(after.length, before.length);
    });

  const third = await openSession(agentId, 'https://tools.example/three');
  const thirdId = third.body && third.body.session &&
    third.body.session.id;
  const endedStill = await one(firstId);
  check('an ended session does not stop a new open and stays readable',
    function () {
      assert.strictEqual(third.status, HttpStatus.OK,
        third.text.slice(0, 400));
      assert.strictEqual(third.body.session.live, true);
      assert.strictEqual(third.body.session.delegationId, DELEGATION);
      assert.notStrictEqual(thirdId, secondId);
      assert.strictEqual(endedStill.status, HttpStatus.OK,
        endedStill.text.slice(0, 400));
      assert.strictEqual(endedStill.body.session.live, false);
    });

  const batch = [];
  for (let i = 0; i < 8; i += 1) {
    const opened = await openSession(agentId,
      'https://tools.example/batch/' + i);
    assert.strictEqual(opened.status, HttpStatus.OK,
      opened.text.slice(0, 400));
    const id = opened.body.session.id;
    const done = await endSession(id);
    assert.strictEqual(done.status, HttpStatus.OK, done.text.slice(0, 400));
    assert.strictEqual(done.body.session.live, false);
    batch.push(id);
  }
  const more = await openSession(agentId, 'https://tools.example/batch/new');
  const held = await listed();
  const siblingHeld = rowOf(held.body && held.body.sessions, secondId);
  check('ended sessions stay listed and do not block the next open',
    function () {
      assert.strictEqual(more.status, HttpStatus.OK,
        more.text.slice(0, 400));
      assert.strictEqual(more.body.session.live, true);
      batch.forEach(function (id) {
        const row = rowOf(held.body.sessions, id);
        assert.ok(row, id);
        assert.strictEqual(row.live, false);
      });
      assert.ok(siblingHeld && siblingHeld.live === true &&
        siblingHeld.delegationId === DELEGATION);
    });

  const audit = await agentKit.auditRows('', 'session=' +
    encodeURIComponent(firstId), function (all) {
    return ['opened', 'terminated'].every(function (what) {
      return all.some(function (row) {
        return row.action === 'agent.session.' + what;
      });
    });
  }, function (path) {
    return call('GET', path);
  });
  check('the session id correlates the open and the terminate',
    function () {
      const events = audit.rows;
      const opened = events.filter(function (row) {
        return row.action === 'agent.session.opened' &&
          row.detail && row.detail.sessionId === firstId &&
          row.detail.delegationId === DELEGATION &&
          row.detail.agentId === agentId;
      });
      const terminated = events.filter(function (row) {
        return row.action === 'agent.session.terminated' &&
          row.detail && row.detail.sessionId === firstId &&
          row.target === firstId;
      });
      assert.ok(opened.length >= 1, JSON.stringify(events));
      assert.ok(terminated.length >= 1, JSON.stringify(events));
    });

  await endsWithItsDelegation(agentId, alice);

  assert.ok(checks >= 26, 'only ' + checks + ' checks ran');
  log.info('sts_agent_session: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  prefix = '';
  if (realmBMade) {
    const gone = await call('POST', '/admin-api/realms/remove',
      { id: REALM_B });
    log.info('removed the realm ' + REALM_B + ' (' + gone.status + ')');
  }
  if (realmMade) {
    const answer = await call('POST', '/admin-api/realms/remove',
      { id: REALM });
    log.info('removed the realm ' + REALM + ' (' + answer.status + ')');
  }
  log.debug('Leaving cleanup().');
}

async function run() {
  log.debug('Entering run().');
  try {
    await main();
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    log.error('FAILED after ' + checks + ' check(s): ' +
      ((e && e.stack) || e));
    try {
      await cleanup();
    } catch (clean) {
      log.debug('Caught in run(): ' +
        ((clean && clean.message) || clean));
      // The failure above is the verdict. Cleanup is said and left.
      log.warn('could not clean up: ' +
        ((clean && clean.message) || clean));
    }
    log.debug('Leaving run(). Failed.');
    process.exit(1);
  }
  try {
    await cleanup();
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    log.warn('could not clean up: ' + ((e && e.message) || e));
  }
  log.info('Test completed successfully.');
  log.debug('Leaving run().');
  process.exit(process.exitCode || 0);
}

run();
