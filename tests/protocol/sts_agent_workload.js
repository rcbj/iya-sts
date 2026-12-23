// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_workload.js
//
// ===========================================================================
// A WORKLOAD ATTESTATION IS A DIGEST (#3028), OVER HTTP.
//
// A SPIFFE ID is a credential reference. It is not required to exist in
// the SPIRE registry. The attestation bytes are hashed and not stored.
// The same digest is refused on every agent. A trust domain alone, and
// the reserved path, are refused. The digest confers no authority.
// A missing or garbage expiry is refused. A revoked SPIFFE credential
// cannot record a digest. Every call sends an access token.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');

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
  name: 'sts_agent_workload',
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
const REALM = ('agtw' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ALICE = ('agtw' + STAMP).slice(0, 32);
const CLIENT = ('agt-work-' + STAMP).slice(0, 64);
const SPIFFE = 'spiffe://example.test/workload/' + STAMP;
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const NO_CREDENTIAL = 'No such credential.';
const NOT_SPIFFE = 'That is not a SPIFFE ID.';
const NO_WORKLOAD = 'That SPIFFE ID does not name a workload.';
const RESERVED_ID = 'That SPIFFE ID is reserved.';
const NOT_BINDING = 'That credential is not a SPIFFE binding.';
const REPLAY = 'That attestation was already presented.';
const BAD_ATT_EXP = 'The attestation expiry must be an ISO-8601 ' +
  'instant in UTC, in the future.';
const USABLE = 'The credential is usable as evidence. It confers no ' +
  'authority.';
const CRED_ACT = 'That credential act is not allowed from the ' +
  'credential\'s current state.';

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

async function agentOf(id) {
  log.debug('Entering agentOf().');
  const answer = await call('GET', '/admin-api/agents?agent=' +
    encodeURIComponent(id));
  noCode(answer.text);
  log.debug('Leaving agentOf().');
  return answer;
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'agent workload (#3028)',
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

  const created = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'work ' + STAMP
  });
  const id = created.body.agent.id;
  await act('activate', { id: id });

  const bad = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: 'not-a-spiffe'
  });
  check('a SPIFFE credential must be a SPIFFE ID', function () {
    assert.strictEqual(bad.status, HttpStatus.BAD_REQUEST,
      bad.text.slice(0, 300));
    says(bad, NOT_SPIFFE);
  });
  const domain = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: 'spiffe://example.test'
  });
  check('a trust domain alone does not name a workload', function () {
    assert.strictEqual(domain.status, HttpStatus.BAD_REQUEST,
      domain.text.slice(0, 300));
    says(domain, NO_WORKLOAD);
  });
  const reserved = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: 'spiffe://example.test/spire/server'
  });
  check('a reserved SPIFFE path is refused', function () {
    assert.strictEqual(reserved.status, HttpStatus.BAD_REQUEST,
      reserved.text.slice(0, 300));
    says(reserved, RESERVED_ID);
  });

  const issued = await act('issueCredential', {
    id: id, kind: 'spiffe', ref: SPIFFE
  });
  let cred = null;
  check('the SPIFFE ID is stored and confers no authority', function () {
    assert.strictEqual(issued.status, HttpStatus.OK,
      issued.text.slice(0, 300));
    cred = issued.body.agent.credentials.filter(function (row) {
      return row.ref === SPIFFE;
    })[0];
    assert.ok(cred, issued.text.slice(0, 300));
    assert.strictEqual(cred.kind, 'spiffe');
    assert.strictEqual(cred.status, 'active');
    assert.strictEqual(cred.authority, false);
    assert.strictEqual(cred.usable, true);
  });

  const client = await act('issueCredential', {
    id: id, kind: 'oauth-client', ref: CLIENT
  });
  const clientCred = client.body.agent.credentials.filter(function (row) {
    return row.ref === CLIENT;
  })[0];
  const wrong = await act('attestWorkload', {
    id: id, credential: clientCred.id,
    attestation: 'not-a-workload-' + STAMP, expiresAt: FUTURE
  });
  check('an attestation names a SPIFFE credential', function () {
    assert.strictEqual(wrong.status, HttpStatus.BAD_REQUEST,
      wrong.text.slice(0, 300));
    says(wrong, NOT_BINDING);
  });

  const material = 'workload-attestation-' + STAMP;
  const digest = crypto.createHash('sha256').update(material)
    .digest('hex');
  const attested = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: material, expiresAt: FUTURE
  });
  check('the attestation is a digest and the bytes are not stored',
    function () {
      assert.strictEqual(attested.status, HttpStatus.OK,
        attested.text.slice(0, 300));
      assert.ok(attested.text.indexOf(material) < 0, 'the bytes');
      const row = attested.body.agent.attestations.filter(function (one) {
        return one.digest === digest;
      })[0];
      assert.ok(row, attested.text.slice(0, 300));
      assert.strictEqual(row.credentialId, cred.id);
      assert.strictEqual(row.fresh, true);
      assert.strictEqual(row.expiresAt, FUTURE);
      assert.strictEqual(attested.body.message,
        'The attestation ' + row.id + ' was recorded.');
    });

  const stale = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'later-' + STAMP,
    expiresAt: PAST
  });
  check('an attestation expiry in the past is refused', function () {
    assert.strictEqual(stale.status, HttpStatus.BAD_REQUEST,
      stale.text.slice(0, 300));
    says(stale, BAD_ATT_EXP);
  });

  const missingExpiry = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'missing-' + STAMP
  });
  const afterMissing = await agentOf(id);
  check('a missing attestation expiry is refused', function () {
    assert.strictEqual(missingExpiry.status, HttpStatus.BAD_REQUEST,
      missingExpiry.text.slice(0, 300));
    says(missingExpiry, BAD_ATT_EXP);
    assert.strictEqual(afterMissing.body.agent.attestations.length, 1,
      afterMissing.text.slice(0, 300));
  });
  const garbage = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'garbage-' + STAMP,
    expiresAt: 'not-a-date'
  });
  const afterGarbage = await agentOf(id);
  check('a garbage attestation expiry is refused', function () {
    assert.strictEqual(garbage.status, HttpStatus.BAD_REQUEST,
      garbage.text.slice(0, 300));
    says(garbage, BAD_ATT_EXP);
    assert.strictEqual(afterGarbage.body.agent.attestations.length, 1,
      afterGarbage.text.slice(0, 300));
  });
  const resolved = await act('resolveCredential', {
    kind: 'spiffe', ref: SPIFFE
  });
  check('resolving the SPIFFE ID names the agent and no authority',
    function () {
      assert.strictEqual(resolved.status, HttpStatus.OK,
        resolved.text.slice(0, 300));
      assert.strictEqual(resolved.body.agent.id, id);
      assert.strictEqual(resolved.body.message, USABLE);
    });

  const revoked = await act('revokeCredential', {
    id: id, credential: cred.id
  });
  const afterRevoke = await act('attestWorkload', {
    id: id, credential: cred.id, attestation: 'revoked-' + STAMP,
    expiresAt: FUTURE
  });
  const stillOne = await agentOf(id);
  check('a revoked SPIFFE credential cannot record a digest',
    function () {
      assert.strictEqual(revoked.status, HttpStatus.OK,
        revoked.text.slice(0, 300));
      assert.strictEqual(afterRevoke.status, HttpStatus.BAD_REQUEST,
        afterRevoke.text.slice(0, 300));
      says(afterRevoke, CRED_ACT);
      assert.strictEqual(stillOne.body.agent.attestations.length, 1,
        stillOne.text.slice(0, 300));
    });

  const second = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'replay ' + STAMP
  });
  const secondId = second.body.agent.id;
  await act('activate', { id: secondId });
  const secondIssued = await act('issueCredential', {
    id: secondId, kind: 'spiffe',
    ref: 'spiffe://example.test/other/' + STAMP
  });
  const secondCred = secondIssued.body.agent.credentials[0];
  const replay = await act('attestWorkload', {
    id: secondId, credential: secondCred.id, attestation: material,
    expiresAt: FUTURE
  });
  check('the same digest is refused on another agent', function () {
    assert.strictEqual(replay.status, HttpStatus.BAD_REQUEST,
      replay.text.slice(0, 300));
    says(replay, REPLAY);
  });

  const gone = await act('resolveCredential', {
    kind: 'spiffe', ref: SPIFFE
  });
  check('a revoked SPIFFE credential resolves to nobody', function () {
    assert.strictEqual(gone.status, HttpStatus.BAD_REQUEST,
      gone.text.slice(0, 300));
    says(gone, NO_CREDENTIAL);
    assert.ok(!gone.body.agent, gone.text.slice(0, 300));
  });

  assert.ok(checks >= 14, 'only ' + checks + ' checks ran');
  log.info('sts_agent_workload: ' + checks + ' check(s) passed.');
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
