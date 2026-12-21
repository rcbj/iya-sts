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
// on. Rotating keeps the agent's id. A credential confers no authority,
// and this job does not ask for a token.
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

let checks = 0;
let realmMade = false;
let prefix = '';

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

async function main() {
  log.debug('Entering main().');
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

  assert.ok(checks >= 16, 'only ' + checks + ' checks ran');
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
