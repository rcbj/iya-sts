// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_standing.js
//
// ===========================================================================
// STANDING APPROVALS (#3028, section 13), OVER HTTP.
//
// In a realm this job creates and removes:
//
//   1. no operation grants one, counts a run or turns them on;
//   2. a new realm has none, and an act on one that is not there says so.
//
// `local: true`: the operations are ours.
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
const STANDING = '/admin-api/agent-standing';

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
  log.debug('Leaving tokens().');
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
  for (const gone of ['enable', 'grant', 'run']) {
    const answer = await call('POST', STANDING + '/' + gone,
      { enabled: true, approvalId: 'mine' });
    check('1. there is no operation to ' + gone + ' one', function () {
      assert.strictEqual(answer.status, HttpStatus.NOT_FOUND,
        answer.text.slice(0, 400));
    });
  }
  const none = await call('GET', STANDING);
  check('2. a new realm has none', function () {
    assert.strictEqual(none.status, HttpStatus.OK, none.text.slice(0, 400));
    assert.deepStrictEqual(none.body.standing, []);
  });
  for (const act of ['revoke', 'restore', 'schedule']) {
    const answer = await call('POST', STANDING + '/' + act, { id: 'mine' });
    check('2. ' + act + ' of one that is not there is 404', function () {
      assert.strictEqual(answer.status, HttpStatus.NOT_FOUND,
        answer.text.slice(0, 400));
      noCode(answer.text);
    });
  }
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
