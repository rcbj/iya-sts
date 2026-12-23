// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_standing.js
//
// ===========================================================================
// WHO MAY TURN STANDING APPROVAL ON (#3028, section 13), OVER HTTP.
//
// Standing approval lets an agent's runs go ahead with no person approving
// each one, so its switch is a Security Administrator's (#645). In a realm
// this job creates and removes:
//
//   1. it is off: a grant is refused for that reason;
//   2. a token with admin:write is refused the switch, whatever role the
//      body states, and it stays off;
//   3. a token with admin:security turns it on, and the same grant is then
//      refused for what it lacks and not for the switch;
//   4. a token with only admin:security does not grant;
//   5. turning it off again is admin:security's too.
//
// `local: true`: the switch and the gate are ours.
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
  name: 'sts_agent_standing',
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
const REALM = ('std' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const ENABLE = '/admin-api/agent-standing/enable';
const GRANT = '/admin-api/agent-standing/grant';
const OFF = 'Standing approval is off.';

let checks = 0;
let realmMade = false;
let prefix = '';
let writer = '';
let security = '';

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

async function tokens() {
  log.debug('Entering tokens().');
  const secret = process.env.STS_ADMIN_API_CLIENT_SECRET ||
    process.env.ADMIN_API_CLIENT_SECRET || '';
  assert.ok(secret, 'STS_ADMIN_API_CLIENT_SECRET or ' +
    'ADMIN_API_CLIENT_SECRET is set');
  const resource = base + '/admin-api';
  writer = await mint(base + '/oauth2/token', 'sts-api-client', secret,
    'admin:read admin:write', resource);
  security = await mint(base + '/oauth2/token', 'sts-api-client', secret,
    'admin:read admin:security', resource);
  log.debug('Leaving tokens().');
}

// The sentences a grant with an empty activity is refused with. While the
// switch is off that is the only one.
async function grantRefusal() {
  log.debug('Entering grantRefusal().');
  const answer = await call('POST', GRANT, { operation: 'pay' });
  noCode(answer.text);
  assert.strictEqual(answer.status, HttpStatus.BAD_REQUEST,
    answer.text.slice(0, 400));
  const said = ((answer.body && answer.body.errors) || []).join(' ');
  log.debug('Leaving grantRefusal(). ' + said);
  return said;
}

async function main() {
  log.debug('Entering main().');
  await tokens();
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net',
    name: 'standing approval (#3028)',
    overrides: { 'mail.transport': 'off' }
  });
  check('the realm is created', function () {
    assert.strictEqual(made.status, HttpStatus.OK,
      made.text.slice(0, 400));
  });
  realmMade = true;
  prefix = '/realm/' + REALM;
  const first = await grantRefusal();
  check('1. standing approval is off in a new realm', function () {
    assert.strictEqual(first, OFF);
  });

  const refused = await call('POST', ENABLE, { enabled: true });
  check('2. a token with admin:write does not turn it on', function () {
    assert.strictEqual(refused.status, HttpStatus.FORBIDDEN,
      refused.text.slice(0, 400));
    noCode(refused.text);
  });
  const claimed = await call('POST', ENABLE, { enabled: true,
    role: 'security-administrator' });
  const still = await grantRefusal();
  check('2. nor with a role the body states, and it stays off', function () {
    assert.ok(claimed.status >= HttpStatus.BAD_REQUEST,
      claimed.text.slice(0, 400));
    noCode(claimed.text);
    assert.strictEqual(still, OFF);
  });

  const on = await call('POST', ENABLE, { enabled: true },
    bearer(security));
  const now = await grantRefusal();
  check('3. a token with admin:security turns it on', function () {
    assert.strictEqual(on.status, HttpStatus.OK, on.text.slice(0, 400));
    assert.strictEqual(on.body.enabled, true);
    assert.ok(now && now !== OFF, now);
  });
  const grant = await call('POST', GRANT, { operation: 'pay' },
    bearer(security));
  check('4. a token with only admin:security does not grant', function () {
    assert.strictEqual(grant.status, HttpStatus.FORBIDDEN,
      grant.text.slice(0, 400));
    noCode(grant.text);
  });

  const keep = await call('POST', ENABLE, { enabled: false });
  const kept = await grantRefusal();
  check('5. a token with admin:write does not turn it off', function () {
    assert.strictEqual(keep.status, HttpStatus.FORBIDDEN,
      keep.text.slice(0, 400));
    assert.notStrictEqual(kept, OFF);
  });
  const off = await call('POST', ENABLE, { enabled: false },
    bearer(security));
  const last = await grantRefusal();
  check('5. and a token with admin:security does', function () {
    assert.strictEqual(off.status, HttpStatus.OK, off.text.slice(0, 400));
    assert.strictEqual(last, OFF);
  });
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  prefix = '';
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
