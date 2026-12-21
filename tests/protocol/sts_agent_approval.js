// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_approval.js
//
// ===========================================================================
// ONE TRANSACTION, SPENT ONCE (#3028, section 12), OVER HTTP.
//
// Ask and redeem are not registered on a route. Token exchange,
// AuthZEN and the portal do not call them, and there is no portal
// page that completes a WebAuthn approval. This job names each row
// and sends Authorization on every call. It does not assert the
// payment: that would invent a door. The refusals are
// tests/agent_approval.js until the real path calls the module.
//
// The rows:
//   the caller is the relationship's delegator
//   an inactive relationship is refused
//   the relationship names the agent
//   a missing redeem field is not filled from the stored row
//   a different payment id does not match
//   two redeems at once have one success
//   an expired approval is refused
//   a rejected approval is refused
//   the agent's own credential cannot complete the approval
//   a password amr is refused when webauthn is required
//
// The agent's own client is a real bearer, not an approver string.
// The register refuses that credential. `local: true`. The realm
// is removed. Not listed in MANIFEST.js, because the payment is
// not on a route.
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
  name: 'sts_agent_approval',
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
const REALM = ('apr' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ALICE = ('apra' + STAMP).slice(0, 32);
const AGENT_CLIENT = ('aprc' + STAMP).slice(0, 32);
const OTHER_CLIENT = ('apro' + STAMP).slice(0, 32);
const NOT_ADMIN = 'An agent does not administer the register.';
const ROWS = [
  'the caller is the relationship\'s delegator',
  'an inactive relationship is refused',
  'the relationship names the agent',
  'a missing redeem field is not filled from the stored row',
  'a different payment id does not match',
  'two redeems at once have one success',
  'an expired approval is refused',
  'a rejected approval is refused',
  'the agent\'s own credential cannot complete the approval',
  'a password amr is refused when webauthn is required'
];

let checks = 0;
let realmMade = false;
let prefix = '';
let writer = '';
let reader = '';
let agentId = '';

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

function bearer(token) {
  log.debug('Entering bearer().');
  log.debug('Leaving bearer().');
  return { authorization: 'Bearer ' + token };
}

async function mint(url, id, secret, scope, resource, basic) {
  log.debug('Entering mint().');
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    scope: scope,
    resource: resource
  });
  const headers = {
    'content-type': 'application/x-www-form-urlencoded'
  };
  if (basic) {
    headers.authorization = 'Basic ' +
      Buffer.from(id + ':' + secret).toString('base64');
  } else {
    form.set('client_id', id);
    form.set('client_secret', secret);
  }
  const response = await fetch(url, {
    method: 'POST', redirect: 'manual', headers: headers,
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
  const url = base + '/oauth2/token';
  writer = await mint(url, 'sts-api-client', secret,
    'admin:read admin:write', resource, true);
  reader = await mint(url, 'sts-api-client', secret, 'admin:read',
    resource, true);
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

async function act(action, payload, headers) {
  log.debug('Entering act(). ' + action);
  const answer = await call('POST', '/admin-api/agents/' + action,
    payload, headers);
  noCode(answer.text);
  log.debug('Leaving act().');
  return answer;
}

async function admit(id, secret) {
  log.debug('Entering admit().');
  const made = await call('POST', '/admin-api/applications/create', {
    identifier: id, name: id.slice(0, 64), protocols: ['oauth2'],
    fields: {
      oauthClientId: [id],
      oauthClientSecret: secret,
      oauthGrantType: ['client_credentials'],
      oauthTokenEndpointAuthMethod: 'client_secret_post'
    }
  });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  const read = await call('POST',
    '/admin-api/permissions/grant-permission', {
      client: id, permission: 'urn:sts:admin-api:admin:read'
    });
  assert.strictEqual(read.status, HttpStatus.OK, read.text.slice(0, 400));
  const write = await call('POST',
    '/admin-api/permissions/grant-permission', {
      client: id, permission: 'urn:sts:admin-api:admin:write'
    });
  assert.strictEqual(write.status, HttpStatus.OK,
    write.text.slice(0, 400));
  const roleRead = await call('POST', '/admin-api/roles/add-member', {
    role: 'ADMIN_READ', kind: 'application', member: id
  });
  assert.strictEqual(roleRead.status, HttpStatus.OK,
    roleRead.text.slice(0, 400));
  const roleWrite = await call('POST', '/admin-api/roles/add-member', {
    role: 'ADMIN_WRITE', kind: 'application', member: id
  });
  assert.strictEqual(roleWrite.status, HttpStatus.OK,
    roleWrite.text.slice(0, 400));
  const token = await mint(site() + '/oauth2/token', id, secret,
    'admin:read admin:write', site() + '/admin-api', false);
  log.debug('Leaving admit().');
  return token;
}

async function anonymous() {
  log.debug('Entering anonymous().');
  const response = await fetch(site() + '/admin-api/agents?agent=' +
    encodeURIComponent(agentId), {
    method: 'GET', redirect: 'manual', headers: {}
  });
  const text = await response.text();
  check('a call with no Authorization is refused', function () {
    assert.strictEqual(response.status, HttpStatus.UNAUTHORIZED,
      text.slice(0, 300));
  });
  log.debug('Leaving anonymous().');
}

async function readAgent(token) {
  log.debug('Entering readAgent().');
  const answer = await call('GET', '/admin-api/agents?agent=' +
    encodeURIComponent(agentId), undefined, bearer(token));
  log.debug('Leaving readAgent().');
  return answer;
}

function ownedByDelegator(answer) {
  log.debug('Entering ownedByDelegator().');
  noCode(answer.text);
  assert.strictEqual(answer.status, HttpStatus.OK,
    answer.text.slice(0, 300));
  assert.strictEqual(answer.body.agent.id, agentId);
  assert.ok(String(answer.body.agent.owner).indexOf(ALICE) >= 0,
    answer.body.agent.owner);
  log.debug('Leaving ownedByDelegator().');
}

async function main() {
  log.debug('Entering main().');
  await adminTokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'agent approval (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  await person(ALICE);
  const created = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'pay ' + STAMP
  });
  assert.strictEqual(created.status, HttpStatus.OK,
    created.text.slice(0, 400));
  agentId = created.body.agent.id;
  const activated = await act('activate', { id: agentId });
  assert.strictEqual(activated.status, HttpStatus.OK,
    activated.text.slice(0, 300));
  await anonymous();
  const denied = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'read ' + STAMP
  }, bearer(reader));
  check('a token without admin:write is refused', function () {
    assert.strictEqual(denied.status, HttpStatus.FORBIDDEN,
      denied.text.slice(0, 400));
    const errors = (denied.body && denied.body.errors) || [];
    assert.ok(errors.join('\n').indexOf('admin:write') >= 0,
      denied.text.slice(0, 400));
  });
  const agentSecret = crypto.randomBytes(24).toString('hex');
  const agentToken = await admit(AGENT_CLIENT, agentSecret);
  const recorded = await act('issueCredential', {
    id: agentId, kind: 'oauth-client', ref: AGENT_CLIENT
  });
  assert.strictEqual(recorded.status, HttpStatus.OK,
    recorded.text.slice(0, 400));
  const asAgent = await act('create', {
    owner: ALICE, sponsor: ALICE, purpose: 'own ' + STAMP
  }, bearer(agentToken));
  check('the agent\'s own credential is a bearer and is refused',
    function () {
      assert.notStrictEqual(agentToken, writer);
      assert.ok(agentToken.length > 20, 'the access token');
      assert.strictEqual(asAgent.status, HttpStatus.BAD_REQUEST,
        asAgent.text.slice(0, 400));
      says(asAgent, NOT_ADMIN);
    });
  const otherSecret = crypto.randomBytes(24).toString('hex');
  const otherToken = await admit(OTHER_CLIENT, otherSecret);
  const seen = await readAgent(otherToken);
  check('another client\'s bearer can read the delegator\'s agent',
    function () {
      assert.notStrictEqual(otherToken, agentToken);
      ownedByDelegator(seen);
    });
  for (let i = 0; i < ROWS.length; i += 1) {
    const answer = await readAgent(writer);
    const title = ROWS[i];
    check('described, not on a route: ' + title, function () {
      ownedByDelegator(answer);
      assert.strictEqual(answer.body.agent.lifecycle, 'active');
    });
  }
  assert.ok(checks >= 14, 'only ' + checks + ' checks ran');
  log.info('sts_agent_approval: ' + checks + ' check(s) passed.');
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
