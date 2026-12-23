// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_credentials.js
//
// ===========================================================================
// A CREDENTIAL OF AN AGENT IS A REFERENCE (#3028), OVER HTTP.
//
// An OAuth client id, a certificate fingerprint and a SPIFFE ID are
// references. A live reference is unique across the realm's agents.
// The credential starts active only when the agent a reader sees is
// active or restricted. Suspending the agent suspends an active
// credential and leaves an inactive one. Resume does not turn it back
// on, and an OAuth client that was never activated does not authenticate. Rotating keeps the agent's id. A credential confers no authority.
// A suspended or revoked OAuth client of an agent is refused at the
// token endpoint. A client no agent stores is not. The agent's
// entryUUID stays across issue, rotate, suspend, revoke and history.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const exchangeKit = require('./agent_exchange_kit.js');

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
  name: 'sts_agent_credentials',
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
const REALM = ('agtc' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ALICE = ('agtc' + STAMP).slice(0, 32);
const CLIENT = ('agt-client-' + STAMP).slice(0, 64);
const ROTATED = ('agt-rotated-' + STAMP).slice(0, 64);
const NO_APP = 'That client is not an application in this realm.';
const BOUND = 'That credential is already bound to an agent.';
const OTHER = 'That credential is bound to a different agent.';
const NO_CRED = 'No such credential.';
const USABLE = 'The credential is usable as evidence. It confers no ' +
  'authority.';
const NOT_USABLE = 'The credential is not usable. It confers no ' +
  'authority.';
const TERMINAL = 'The agent is in a terminal state, so it cannot be ' +
  'changed that way.';
const CLIENT_BLOCKED = 'That OAuth client credential is suspended or ' +
  'revoked.';
const PLAIN = ('agt-plain-' + STAMP).slice(0, 64);
const CLIENT_INACTIVE = 'That OAuth client credential has not been ' +
  'activated.';
const IDLE = ('agt-idle-' + STAMP).slice(0, 64);
const LIVE = ('agt-live-' + STAMP).slice(0, 64);
const NEXT = ('agt-next-' + STAMP).slice(0, 64);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

let checks = 0;
let realmMade = false;
let prefix = '';
let writer = '';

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

async function call(method, path, payload) {
  log.debug('Entering call(). ' + method + ' ' + path);
  const options = { method: method, redirect: 'manual', headers: {} };
  if (writer) {
    options.headers.authorization = 'Bearer ' + writer;
  }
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
    // An HTML shell is not JSON. The status is what the check reads.
    body = null;
  }
  log.debug('Leaving call(). status=' + response.status);
  return { status: response.status, body: body, text: text };
}

function says(answer, sentence) {
  log.debug('Entering says().');
  const errors = (answer.body && answer.body.errors) || [];
  assert.deepStrictEqual(errors, [sentence], JSON.stringify(errors));
  log.debug('Leaving says().');
}

function fingerprint(label) {
  log.debug('Entering fingerprint().');
  const hex = crypto.createHash('sha256').update(String(label))
    .digest('hex');
  log.debug('Leaving fingerprint().');
  return 'certificate-sha256:' + hex;
}

function withRef(agent, ref) {
  log.debug('Entering withRef().');
  const rows = (agent && agent.credentials) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.ref === ref && row.status !== 'revoked') {
      found = row;
    }
  });
  log.debug('Leaving withRef().');
  return found;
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

async function application(identifier) {
  log.debug('Entering application(). ' + identifier);
  const answer = await call('POST', '/admin-api/applications/create', {
    identifier: identifier
  });
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  assert.ok(answer.body && answer.body.ok !== false,
    answer.text.slice(0, 400));
  log.debug('Leaving application().');
}

async function act(action, payload) {
  log.debug('Entering act(). ' + action);
  const answer = await call('POST', '/admin-api/agents/' + action,
    payload);
  noCode(answer.text);
  log.debug('Leaving act().');
  return answer;
}

async function adminTokens() {
  log.debug('Entering adminTokens().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET or ' +
    'ADMIN_API_CLIENT_SECRET is set');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: 'admin:read admin:write',
    resource: base + '/admin-api'
  });
  const response = await fetch(base + '/oauth2/token', {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: 'Basic ' +
        Buffer.from('sts-api-client:' + secret).toString('base64')
    },
    body: form.toString()
  });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in adminTokens(): ' + ((e && e.message) || e));
    body = null;
  }
  assert.strictEqual(response.status, HttpStatus.OK, text.slice(0, 400));
  assert.ok(body && body.access_token, text.slice(0, 300));
  writer = body.access_token;
  log.debug('Leaving adminTokens().');
}

async function tokenPost(id, secret) {
  log.debug('Entering tokenPost().');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: id,
    client_secret: secret
  });
  const response = await fetch(site() + '/oauth2/token', {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded'
    },
    body: form.toString()
  });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in tokenPost(): ' + ((e && e.message) || e));
    body = null;
  }
  log.debug('Leaving tokenPost(). status=' + response.status);
  return { status: response.status, body: body, text: text };
}

async function tokenClient(identifier) {
  log.debug('Entering tokenClient(). ' + identifier);
  const secret = crypto.randomBytes(24).toString('hex');
  const answer = await call('POST', '/admin-api/applications/create', {
    identifier: identifier, kind: 'oauth2-client',
    name: identifier.slice(0, 64), protocols: ['oauth2'],
    fields: {
      oauthClientId: [identifier],
      oauthClientSecret: secret,
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: ['client_credentials']
    }
  });
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  assert.ok(answer.body && answer.body.ok !== false,
    answer.text.slice(0, 400));
  log.debug('Leaving tokenClient().');
  return secret;
}

function byId(agent, id) {
  log.debug('Entering byId().');
  const rows = (agent && agent.credentials) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving byId().');
  return found;
}

function refsOf(agent, ref) {
  log.debug('Entering refsOf().');
  const rows = ((agent && agent.credentials) || []).filter(
    function (row) {
      return row.ref === ref;
    });
  log.debug('Leaving refsOf().');
  return rows;
}

async function entryUuid(id) {
  log.debug('Entering entryUuid().');
  const answer = await call('GET', '/admin-api/ldap/directory?q=' +
    encodeURIComponent(id) + '&per=20');
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 400));
  const rows = (answer.body && answer.body.entries) || [];
  const want = 'cn=' + String(id).toLowerCase() + ',';
  let found = null;
  rows.forEach(function (row) {
    const dn = String((row && row.dn) || '').toLowerCase();
    if (dn.indexOf(want) === 0) {
      found = row;
    }
  });
  assert.ok(found, 'no directory row for ' + id);
  const attributes = found.attributes || {};
  const held = {};
  Object.keys(attributes).forEach(function (key) {
    held[String(key).toLowerCase()] = [].concat(attributes[key]);
  });
  const value = String((held.entryuuid || [])[0] || '');
  log.debug('Leaving entryUuid().');
  return value;
}

function refusedClient(answer, sentence) {
  log.debug('Entering refusedClient().');
  assert.strictEqual(answer.status, HttpStatus.UNAUTHORIZED,
    answer.text.slice(0, 300));
  assert.strictEqual(answer.body && answer.body.error, 'invalid_client');
  assert.strictEqual(answer.body && answer.body.error_description,
    sentence || CLIENT_BLOCKED);
  noCode(answer.text);
  log.debug('Leaving refusedClient().');
}

async function tokenRows() {
  log.debug('Entering tokenRows().');
  const plainSecret = await tokenClient(PLAIN);
  const idleSecret = await tokenClient(IDLE);
  const liveSecret = await tokenClient(LIVE);
  const nextSecret = await tokenClient(NEXT);
  const plain = await tokenPost(PLAIN, plainSecret);
  check('a client no agent stores still authenticates', function () {
    assert.strictEqual(plain.status, HttpStatus.OK,
      plain.text.slice(0, 300));
    assert.ok(plain.body && plain.body.access_token,
      plain.text.slice(0, 300));
  });

  const created = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'token ' + STAMP
  });
  const id = created.body.agent.id;
  const firstUuid = await entryUuid(id);
  check('the agent entry has an entryUUID', function () {
    assert.ok(UUID.test(firstUuid.toLowerCase()), firstUuid);
  });

  const idle = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: IDLE
  });
  const idleCred = withRef(idle.body.agent, IDLE);
  const afterIssue = await entryUuid(id);
  const idleToken = await tokenPost(IDLE, idleSecret);
  check('a client credential nobody activated does not authenticate',
    function () {
      assert.strictEqual(idle.status, HttpStatus.OK,
        idle.text.slice(0, 300));
      assert.strictEqual(idleCred.status, 'inactive');
      assert.ok(idleCred.history.length >= 1,
        JSON.stringify(idleCred.history));
      assert.strictEqual(afterIssue, firstUuid, afterIssue);
      refusedClient(idleToken, CLIENT_INACTIVE);
    });

  await act('activate', { id: id });
  const stillIdle = await tokenPost(IDLE, idleSecret);
  check('activating the agent does not activate its credential',
    function () {
      refusedClient(stillIdle, CLIENT_INACTIVE);
    });

  const turnedOn = await act('activateCredential', {
    id: id, credential: idleCred.id
  });
  const nowActive = await tokenPost(IDLE, idleSecret);
  check('activating the credential lets the client authenticate',
    function () {
      assert.strictEqual(turnedOn.status, HttpStatus.OK,
        turnedOn.text.slice(0, 300));
      assert.strictEqual(nowActive.status, HttpStatus.OK,
        nowActive.text.slice(0, 300));
      assert.ok(nowActive.body && nowActive.body.access_token,
        nowActive.text.slice(0, 300));
    });

  const live = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: LIVE
  });
  const liveCred = withRef(live.body.agent, LIVE);
  const liveToken = await tokenPost(LIVE, liveSecret);
  check('an active client credential authenticates', function () {
    assert.strictEqual(live.status, HttpStatus.OK,
      live.text.slice(0, 300));
    assert.strictEqual(liveCred.status, 'active');
    assert.ok(liveCred.history.length >= 1,
      JSON.stringify(liveCred.history));
    assert.strictEqual(liveToken.status, HttpStatus.OK,
      liveToken.text.slice(0, 300));
    assert.ok(liveToken.body && liveToken.body.access_token,
      liveToken.text.slice(0, 300));
  });

  const rotated = await act('rotateCredential', {
    id: id, credential: liveCred.id, ref: NEXT
  });
  const old = byId(rotated.body.agent, liveCred.id);
  const next = withRef(rotated.body.agent, NEXT);
  const afterRotate = await entryUuid(id);
  check('rotating keeps the entryUUID and the old reference',
    function () {
      assert.strictEqual(rotated.status, HttpStatus.OK,
        rotated.text.slice(0, 300));
      assert.strictEqual(rotated.body.agent.id, id);
      assert.strictEqual(old.status, 'revoked');
      assert.strictEqual(old.ref, LIVE);
      assert.ok(old.history.length >= 1,
        JSON.stringify(old.history));
      assert.strictEqual(next.status, 'active');
      assert.strictEqual(next.rotatedFrom, liveCred.id);
      assert.ok(next.history.length >= 1,
        JSON.stringify(next.history));
      assert.strictEqual(afterRotate, firstUuid, afterRotate);
    });
  const oldToken = await tokenPost(LIVE, liveSecret);
  check('the rotated client is refused at the token endpoint',
    function () {
      refusedClient(oldToken);
    });
  const nextToken = await tokenPost(NEXT, nextSecret);
  check('the replacement client authenticates', function () {
    assert.strictEqual(nextToken.status, HttpStatus.OK,
      nextToken.text.slice(0, 300));
    assert.ok(nextToken.body && nextToken.body.access_token,
      nextToken.text.slice(0, 300));
  });

  const suspended = await act('suspendCredential', {
    id: id, credential: next.id
  });
  const suspendedCred = byId(suspended.body.agent, next.id);
  const afterSuspend = await entryUuid(id);
  check('suspending keeps the credential id, its history and the ' +
    'entryUUID', function () {
    assert.strictEqual(suspended.status, HttpStatus.OK,
      suspended.text.slice(0, 300));
    assert.strictEqual(suspendedCred.id, next.id);
    assert.strictEqual(suspendedCred.status, 'suspended');
    assert.ok(suspendedCred.history.length > next.history.length,
      JSON.stringify(suspendedCred.history));
    assert.strictEqual(afterSuspend, firstUuid, afterSuspend);
  });
  const suspendedToken = await tokenPost(NEXT, nextSecret);
  check('a suspended client credential is refused at the token ' +
    'endpoint', function () {
    refusedClient(suspendedToken);
  });

  const revoked = await act('revokeCredential', {
    id: id, credential: next.id
  });
  const revokedCred = byId(revoked.body.agent, next.id);
  const afterRevoke = await entryUuid(id);
  check('revoking keeps the credential id, its history and the ' +
    'entryUUID', function () {
    assert.strictEqual(revoked.status, HttpStatus.OK,
      revoked.text.slice(0, 300));
    assert.strictEqual(revokedCred.id, next.id);
    assert.strictEqual(revokedCred.status, 'revoked');
    assert.strictEqual(revokedCred.ref, NEXT);
    assert.ok(revokedCred.history.length > suspendedCred.history.length,
      JSON.stringify(revokedCred.history));
    assert.strictEqual(afterRevoke, firstUuid, afterRevoke);
  });
  const revokedToken = await tokenPost(NEXT, nextSecret);
  check('a revoked client credential is refused while the reference ' +
    'remains', function () {
    refusedClient(revokedToken);
  });

  const again = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: NEXT
  });
  const both = refsOf(again.body.agent, NEXT);
  const againToken = await tokenPost(NEXT, nextSecret);
  const afterAgain = await entryUuid(id);
  check('recording the revoked reference again authenticates, and ' +
    'both rows remain', function () {
    assert.strictEqual(again.status, HttpStatus.OK,
      again.text.slice(0, 300));
    assert.strictEqual(both.length, 2, JSON.stringify(both));
    assert.ok(both.some(function (row) {
      return row.id === next.id && row.status === 'revoked';
    }), JSON.stringify(both));
    assert.ok(both.some(function (row) {
      return row.id !== next.id && row.status === 'active';
    }), JSON.stringify(both));
    assert.strictEqual(againToken.status, HttpStatus.OK,
      againToken.text.slice(0, 300));
    assert.ok(againToken.body && againToken.body.access_token,
      againToken.text.slice(0, 300));
    assert.strictEqual(afterAgain, firstUuid, afterAgain);
  });
  log.debug('Leaving tokenRows().');
}

// AN OUTSIDE PLATFORM'S WORKLOAD is its issuer and its subject together.
async function outsideWorkloads() {
  log.debug('Entering outsideWorkloads().');
  const issuers = ['https://one.example/' + STAMP,
    'https://two.example/' + STAMP];
  const subject = crypto.randomUUID();
  const ids = [];
  for (const issuer of issuers) {
    const made = await act('create', { owner: ALICE, sponsor: ALICE,
      purpose: 'outside ' + STAMP });
    ids.push(made.body.agent.id);
    const bound = await act('issueCredential', { id: made.body.agent.id,
      kind: 'workload', issuer: issuer, subject: subject });
    check('a workload of ' + issuer.slice(8, 11) + ' is recorded with its ' +
      'issuer and its subject', function () {
      assert.strictEqual(bound.status, HttpStatus.OK,
        bound.text.slice(0, 300));
      const held = bound.body.agent.credentials[0];
      assert.deepStrictEqual([held.issuer, held.subject],
        [issuer, subject]);
    });
  }
  const whose = async function (issuer, name) {
    const r = await act('resolveCredential', { kind: 'workload',
      issuer: issuer, subject: name });
    return r.status === HttpStatus.OK ? r.body.agent.id : '';
  };
  const found = [await whose(issuers[0], subject),
    await whose(issuers[1], subject),
    await whose(issuers[0], subject + 'A'),
    await whose(issuers[0].toUpperCase(), subject),
    await whose('https://three.example', subject)];
  const again = await act('issueCredential', { id: ids[1],
    kind: 'workload', issuer: issuers[0], subject: subject });
  check('one subject under two issuers is two agents, and the pair is ' +
    'bound once', function () {
    assert.deepStrictEqual(found, [ids[0], ids[1], '', '', '']);
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST,
      again.text.slice(0, 300));
  });
  log.debug('Leaving outsideWorkloads().');
}

// ONE AGENT'S CREDENTIAL PRESENTED AS ANOTHER'S, AND A ROTATION WHILE
// EXCHANGES ARE IN FLIGHT, each at a real token exchange.
async function exchanges() {
  log.debug('Entering exchanges().');
  const world = await exchangeKit.world(site());
  const a = await world.agent('a');
  const b = await world.agent('b');
  const person = await world.signIn();
  const own = await world.token(b.client, {
    grant_type: 'client_credentials', scope: exchangeKit.SCOPE });
  assert.ok(exchangeKit.issued(own), own.text.slice(0, 300));
  const asOther = await world.exchange(a.client, person, {
    actor_token: own.json.access_token,
    actor_token_type: exchangeKit.TYPE + 'access_token' });
  check('one agent\'s client with another agent\'s token is refused',
    function () {
      assert.strictEqual(asOther.status, HttpStatus.BAD_REQUEST,
        asOther.text.slice(0, 300));
      assert.ok(!asOther.json.access_token);
      noCode(asOther.text);
    });
  const next = await world.client('next');
  const subjects = [];
  for (let i = 0; i < 12; i += 1) {
    subjects.push(await world.signIn());
  }
  let rotated = null;
  const spans = [];
  const turned = { from: 0, to: 0 };
  let turning = null;
  const flying = Promise.all(subjects.map(async function (subject, i) {
    // Spread over the rotation, so that some are before it and some after.
    await new Promise(function (resolve) {
      setTimeout(resolve, i * 15);
    });
    const span = { from: performance.now(), to: 0 };
    spans.push(span);
    const sent = world.exchange(a.client, subject);
    if (i === 3) {
      // Sent while this exchange has not been answered.
      turned.from = performance.now();
      turning = act('rotateCredential', { id: a.id,
        credential: a.credential, ref: next }).then(function (answer) {
        turned.to = performance.now();
        rotated = answer;
      });
    }
    const answer = await sent;
    span.to = performance.now();
    return answer;
  }));
  const answers = await flying;
  await turning;
  check('an exchange was under way while the credential was rotated',
    function () {
      const during = spans.filter(function (span) {
        return span.from < turned.to && span.to > turned.from;
      });
      assert.ok(during.length > 0, JSON.stringify([spans, turned]));
    });
  check('every exchange in flight over a rotation is issued or refused',
    function () {
      assert.strictEqual(rotated.status, HttpStatus.OK,
        rotated.text.slice(0, 300));
      answers.forEach(function (one) {
        assert.ok(exchangeKit.issued(one) ||
          (one.status === HttpStatus.UNAUTHORIZED &&
           one.json.error === 'invalid_client') ||
          (one.status === HttpStatus.BAD_REQUEST && !one.json.access_token),
        one.status + ' ' + one.text.slice(0, 300));
      });
    });
  await call('POST', '/admin-api/agent-hosts/create', {
    displayName: 'host of ' + next, owners: [world.dn], clientId: next });
  const old = await world.exchange(a.client, await world.signIn());
  const fresh = await world.exchange(next, await world.signIn());
  check('after it the new credential exchanges and the old does not',
    function () {
      assert.strictEqual(old.status, HttpStatus.UNAUTHORIZED,
        old.text.slice(0, 300));
      assert.strictEqual(old.json.error, 'invalid_client');
      assert.ok(exchangeKit.issued(fresh), fresh.text.slice(0, 300));
    });
  log.debug('Leaving exchanges().');
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'agent credentials (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  await person(ALICE);
  await application(CLIENT);
  await application(ROTATED);

  const created = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'cred ' + STAMP
  });
  const id = created.body.agent.id;
  check('a new agent lists no credentials', function () {
    assert.strictEqual(created.status, HttpStatus.OK,
      created.text.slice(0, 300));
    assert.deepStrictEqual(created.body.agent.credentials, []);
    assert.deepStrictEqual(created.body.agent.attestations, []);
  });

  const unknown = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: 'missing-' + STAMP
  });
  check('an unknown client is refused', function () {
    assert.strictEqual(unknown.status, HttpStatus.BAD_REQUEST,
      unknown.text.slice(0, 300));
    says(unknown, NO_APP);
  });

  const pendingCert = fingerprint('pending-' + STAMP);
  const pending = await act('issueCredential', {
    id: id, kind: 'certificate', ref: pendingCert
  });
  check('a pending agent gets an inactive credential', function () {
    assert.strictEqual(pending.status, HttpStatus.OK,
      pending.text.slice(0, 300));
    const cred = withRef(pending.body.agent, pendingCert);
    assert.ok(cred, pending.text.slice(0, 300));
    assert.strictEqual(cred.status, 'inactive');
    assert.strictEqual(cred.usable, false);
    assert.strictEqual(cred.authority, false);
    assert.strictEqual(pending.body.message,
      'The credential ' + cred.id + ' was recorded.');
  });

  const activated = await act('activate', { id: id });
  check('activating the agent leaves the credential inactive',
    function () {
      assert.strictEqual(activated.status, HttpStatus.OK,
        activated.text.slice(0, 300));
      assert.strictEqual(withRef(activated.body.agent,
        pendingCert).status, 'inactive');
    });

  const issued = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: CLIENT
  });
  let clientCred = null;
  check('an active agent gets a usable credential with no authority',
    function () {
      assert.strictEqual(issued.status, HttpStatus.OK,
        issued.text.slice(0, 300));
      clientCred = withRef(issued.body.agent, CLIENT);
      assert.ok(clientCred, issued.text.slice(0, 300));
      assert.strictEqual(clientCred.status, 'active');
      assert.strictEqual(clientCred.usable, true);
      assert.strictEqual(clientCred.authority, false);
    });

  const duplicate = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: CLIENT
  });
  check('a live reference cannot be recorded twice', function () {
    assert.strictEqual(duplicate.status, HttpStatus.BAD_REQUEST,
      duplicate.text.slice(0, 300));
    says(duplicate, BOUND);
  });

  const suspended = await act('suspend', { id: id });
  check('suspending the agent suspends the active credential only',
    function () {
      assert.strictEqual(suspended.status, HttpStatus.OK,
        suspended.text.slice(0, 300));
      assert.strictEqual(withRef(suspended.body.agent, CLIENT).status,
        'suspended');
      assert.strictEqual(withRef(suspended.body.agent,
        pendingCert).status, 'inactive');
    });
  const resumed = await act('resume', { id: id });
  check('resuming the agent does not reactivate the credential',
    function () {
      assert.strictEqual(resumed.status, HttpStatus.OK,
        resumed.text.slice(0, 300));
      assert.strictEqual(resumed.body.agent.lifecycle, 'active');
      assert.strictEqual(withRef(resumed.body.agent, CLIENT).status,
        'suspended');
      assert.strictEqual(withRef(resumed.body.agent, CLIENT).usable,
        false);
    });

  const back = await act('activateCredential', {
    id: id, credential: clientCred.id
  });
  check('the credential is activated by its own act', function () {
    assert.strictEqual(back.status, HttpStatus.OK,
      back.text.slice(0, 300));
    assert.strictEqual(withRef(back.body.agent, CLIENT).usable, true);
    assert.strictEqual(back.body.message,
      'The credential ' + clientCred.id + ' is active.');
  });

  const rotated = await act('rotateCredential', {
    id: id, credential: clientCred.id, ref: ROTATED
  });
  check('rotating keeps the agent and revokes the old reference',
    function () {
      assert.strictEqual(rotated.status, HttpStatus.OK,
        rotated.text.slice(0, 300));
      assert.strictEqual(rotated.body.agent.id, id);
      const old = rotated.body.agent.credentials.filter(function (row) {
        return row.id === clientCred.id;
      })[0];
      const next = withRef(rotated.body.agent, ROTATED);
      assert.strictEqual(old.status, 'revoked');
      assert.strictEqual(next.status, 'active');
      assert.strictEqual(next.rotatedFrom, clientCred.id);
      assert.strictEqual(next.authority, false);
      assert.strictEqual(rotated.body.message,
        'The credential ' + next.id + ' replaced ' + clientCred.id + '.');
    });

  const again = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: CLIENT
  });
  check('a revoked reference can be recorded again', function () {
    assert.strictEqual(again.status, HttpStatus.OK,
      again.text.slice(0, 300));
    assert.strictEqual(withRef(again.body.agent, CLIENT).status,
      'active');
  });

  const other = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'other ' + STAMP
  });
  const otherId = other.body.agent.id;
  await act('activate', { id: otherId });
  const taken = await act('issueCredential', {
    id: otherId, kind: 'oauth-client', ref: ROTATED
  });
  check('another agent cannot take a live reference', function () {
    assert.strictEqual(taken.status, HttpStatus.BAD_REQUEST,
      taken.text.slice(0, 300));
    says(taken, BOUND);
  });

  const resolved = await act('resolveCredential', {
    kind: 'oauth-client', ref: ROTATED
  });
  check('resolving a live reference names its agent', function () {
    assert.strictEqual(resolved.status, HttpStatus.OK,
      resolved.text.slice(0, 300));
    assert.strictEqual(resolved.body.agent.id, id);
    assert.strictEqual(resolved.body.message, USABLE);
  });
  const elsewhere = await act('resolveCredential', {
    id: otherId, kind: 'oauth-client', ref: ROTATED
  });
  check('a reference bound to another agent is refused', function () {
    assert.strictEqual(elsewhere.status, HttpStatus.BAD_REQUEST,
      elsewhere.text.slice(0, 300));
    says(elsewhere, OTHER);
  });
  const unbound = await act('resolveCredential', {
    kind: 'oauth-client', ref: 'missing-' + STAMP
  });
  check('an unbound reference is no such credential', function () {
    assert.strictEqual(unbound.status, HttpStatus.BAD_REQUEST,
      unbound.text.slice(0, 300));
    says(unbound, NO_CRED);
  });

  const revoked = await act('revoke', { id: id });
  check('revoking the agent revokes its live credentials', function () {
    assert.strictEqual(revoked.status, HttpStatus.OK,
      revoked.text.slice(0, 300));
    revoked.body.agent.credentials.forEach(function (row) {
      assert.strictEqual(row.status, 'revoked', row.ref);
    });
  });
  const late = await act('issueCredential', {
    id: id, kind: 'certificate', ref: fingerprint('late-' + STAMP)
  });
  check('a revoked agent cannot take a credential', function () {
    assert.strictEqual(late.status, HttpStatus.BAD_REQUEST,
      late.text.slice(0, 300));
    says(late, TERMINAL);
  });
  const gone = await act('resolveCredential', {
    kind: 'oauth-client', ref: ROTATED
  });
  check('a revoked reference is not usable evidence', function () {
    assert.strictEqual(gone.status, HttpStatus.BAD_REQUEST,
      gone.text.slice(0, 300));
    says(gone, NO_CRED);
    assert.notStrictEqual(gone.body.message, NOT_USABLE);
  });

  await tokenRows();
  await outsideWorkloads();
  await exchanges();

  assert.ok(checks >= 22, 'only ' + checks + ' checks ran');
  log.info('sts_agent_credentials: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  if (realmMade) {
    prefix = '';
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
