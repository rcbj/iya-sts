// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration.js
//
// ===========================================================================
// REALM SELF-REGISTRATION, OVER HTTP (#1395).
//
// The cases a client that only speaks HTTP can see, in one realm:
// discovery with the master off, a native POST refused while it is off,
// a missing surname, a create, the same username again, a body that
// names a role, a social start that names no provider, and discovery
// again when the children are on and the master is off. An account-api
// read with no token is refused. The anonymous JSON never carries an
// STS- code.
//
// Not driven here. Each needs a second browser, a mail token, a real
// provider, two realms or a scheduler run: social success, a provider
// email verified or not, a provider with no email, duplicate mail and
// external subject, concurrent creates and linking, a subject already
// linked, unlinking the last mechanism, provider removal, mail-token
// expiry and replay, transaction replay under warn, the rate limit,
// approval that must not skip unverified mail, suspension, the deletion
// and expiry jobs, two realms, the audit row's code, an administrative
// default refused at the setting, terms against marketing withdrawal,
// fedSelfRegistration, the bot and risk arms, a rejected person's
// sign-in, and a zero retention.
//
// `local: true`. The switches this job turns on are put back, and the
// people it creates are deleted.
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
  name: 'registration',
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
const origin = new URL(base).origin;
const STAMP = Date.now().toString(36) +
  crypto.randomBytes(3).toString('hex');
const PASSWORD = 'Registration-Test-Passphrase-1395!';

let checks = 0;
const created = [];
const switched = [];

function check(what, fn) {
  log.debug('Entering check().');
  fn();
  checks += 1;
  log.info('  ok ' + what);
  log.debug('Leaving check().');
}

function noCode(text) {
  log.debug('Entering noCode().');
  const clean = String(text || '').indexOf('STS-') < 0;
  log.debug('Leaving noCode().');
  return clean;
}

function jar() {
  log.debug('Entering jar().');
  const cookies = {};
  log.debug('Leaving jar().');
  return cookies;
}

function remember(cookies, response) {
  log.debug('Entering remember().');
  const set = response.headers.getSetCookie
    ? response.headers.getSetCookie() : [];
  set.forEach(function (one) {
    const pair = String(one).split(';')[0];
    const at = pair.indexOf('=');
    if (at <= 0) {
      return;
    }
    const value = pair.slice(at + 1);
    if (value === '' || /Expires=Thu, 01 Jan 1970/i.test(String(one))) {
      delete cookies[pair.slice(0, at)];
    } else {
      cookies[pair.slice(0, at)] = value;
    }
  });
  log.debug('Leaving remember().');
}

function cookieHeader(cookies) {
  log.debug('Entering cookieHeader().');
  const header = Object.keys(cookies).map(function (name) {
    return name + '=' + cookies[name];
  }).join('; ');
  log.debug('Leaving cookieHeader().');
  return header;
}

async function call(method, path, payload, headers) {
  log.debug('Entering call(). ' + method + ' ' + path);
  const options = { method: method, redirect: 'manual', headers: {} };
  if (headers) {
    Object.keys(headers).forEach(function (name) {
      options.headers[name] = headers[name];
    });
  }
  if (payload !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(base + path, options);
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
  return { status: response.status, body: body, text: text,
    response: response };
}

async function setSwitch(key, value) {
  log.debug('Entering setSwitch(). ' + key);
  const answer = await call('POST', '/admin-api/config/set',
    { key: key, value: value });
  assert.strictEqual(answer.status, HttpStatus.OK,
    key + ' ' + answer.text.slice(0, 300));
  if (switched.indexOf(key) < 0) {
    switched.push(key);
  }
  log.debug('Leaving setSwitch().');
}

async function arrive() {
  log.debug('Entering arrive().');
  const cookies = jar();
  const shell = await call('GET', '/authn/register', undefined,
    { cookie: cookieHeader(cookies) });
  remember(cookies, shell.response);
  const status = await call('GET', '/authn-api/register/status',
    undefined, { cookie: cookieHeader(cookies) });
  remember(cookies, status.response);
  const csrf = status.body && status.body.csrf
    ? String(status.body.csrf) : '';
  assert.ok(csrf, 'the arrival status carried no CSRF token: ' +
    status.status + ' ' + status.text.slice(0, 300));
  log.debug('Leaving arrive().');
  return { cookies: cookies, csrf: csrf };
}

async function act(operationId, path, payload) {
  log.debug('Entering act(). ' + operationId);
  const session = await arrive();
  const headers = {
    cookie: cookieHeader(session.cookies),
    origin: origin,
    'X-CSRF-Token': session.csrf
  };
  const minted = await call('POST', '/authn-api/transactions',
    { operation: operationId, type: 'api' }, headers);
  remember(session.cookies, minted.response);
  assert.strictEqual(minted.status, HttpStatus.OK,
    'transaction ' + minted.text.slice(0, 300));
  const id = minted.body && minted.body.transactionId;
  assert.ok(id, 'no transaction id: ' + minted.text.slice(0, 300));
  headers.cookie = cookieHeader(session.cookies);
  headers['Iya-Transaction-ID'] = String(id);
  const answer = await call('POST', path, payload, headers);
  log.debug('Leaving act(). status=' + answer.status);
  return answer;
}

function person(username, extra) {
  log.debug('Entering person().');
  const body = {
    username: username,
    password: PASSWORD,
    sn: 'Registrant',
    givenName: 'Reg',
    cn: 'Reg Registrant'
  };
  if (extra) {
    Object.keys(extra).forEach(function (key) {
      body[key] = extra[key];
    });
  }
  log.debug('Leaving person().');
  return body;
}

function closed(body) {
  log.debug('Entering closed().');
  assert.strictEqual(body.enabled, false);
  assert.strictEqual(body.nativeRegistration, false);
  assert.strictEqual(body.socialRegistration, false);
  assert.strictEqual(body.identityLinking, false);
  assert.strictEqual(body.emailVerificationRequired, false);
  assert.strictEqual(body.additionalSteps, false);
  assert.strictEqual(body.marketingOffered, false);
  assert.deepStrictEqual(body.terms, { required: false });
  assert.deepStrictEqual(body.privacy, { required: false });
  assert.deepStrictEqual(body.requiredAttributes, []);
  assert.deepStrictEqual(body.allowedEmailDomains, []);
  assert.deepStrictEqual(body.providers, []);
  assert.ok(!Object.prototype.hasOwnProperty.call(body, 'ok'));
  log.debug('Leaving closed().');
}

async function main() {
  log.debug('Entering main().');
  const discovery = await call('GET', '/authn-api/register/discovery');
  check('discovery is closed while the master is off', function () {
    assert.strictEqual(discovery.status, HttpStatus.OK,
      discovery.text.slice(0, 300));
    closed(discovery.body);
    assert.ok(noCode(discovery.text), discovery.text.slice(0, 300));
  });

  const refused = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person('reg-off-' + STAMP));
  check('native registration is unavailable while the switch is off',
    function () {
      assert.strictEqual(refused.status, HttpStatus.FORBIDDEN,
        refused.text.slice(0, 400));
      assert.strictEqual(refused.body.error, 'registration_unavailable');
      assert.ok(/Registration is not available/.test(
        (refused.body.errors || []).join(' ')), refused.text.slice(0, 400));
      assert.ok(noCode(refused.text), refused.text.slice(0, 400));
    });

  const mechanisms = await call('GET',
    '/account-api/self-service/mechanisms');
  check('self-service without a token is unauthorized', function () {
    assert.strictEqual(mechanisms.status, HttpStatus.UNAUTHORIZED,
      mechanisms.text.slice(0, 300));
  });

  await setSwitch('selfService.enabled', true);
  await setSwitch('selfService.nativeRegistration', true);

  const missing = await act('postAuthnRegisterNative',
    '/authn-api/register/native', {
      username: 'reg-shape-' + STAMP,
      password: PASSWORD,
      givenName: 'Reg',
      cn: 'Reg Registrant'
    });
  check('a body without sn is refused before a lookup', function () {
    assert.strictEqual(missing.status, HttpStatus.BAD_REQUEST,
      missing.text.slice(0, 400));
    assert.ok(/The field "sn" is missing/.test(
      (missing.body.errors || []).join(' ')), missing.text.slice(0, 400));
    assert.ok(noCode(missing.text), missing.text.slice(0, 400));
  });

  const name = 'reg-' + STAMP;
  const made = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(name));
  check('native registration creates the person', function () {
    assert.strictEqual(made.status, HttpStatus.CREATED,
      made.text.slice(0, 500));
    assert.strictEqual(made.body.ok, true, made.text.slice(0, 500));
    assert.ok(made.body.status, made.text.slice(0, 500));
    assert.ok(noCode(made.text), made.text.slice(0, 500));
  });
  created.push(name);

  const again = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(name));
  check('the same username is one public refusal', function () {
    assert.strictEqual(again.status, HttpStatus.CONFLICT,
      again.text.slice(0, 400));
    assert.strictEqual(again.body.error, 'registration_failed');
    assert.ok(/Registration could not be completed/.test(
      (again.body.errors || []).join(' ')), again.text.slice(0, 400));
    assert.ok(noCode(again.text), again.text.slice(0, 400));
  });

  const poison = 'reg-poison-' + STAMP;
  const injected = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(poison, { roles: ['ADMIN'] }));
  check('a role in the body creates nobody', function () {
    assert.strictEqual(injected.status, HttpStatus.BAD_REQUEST,
      injected.text.slice(0, 400));
    assert.strictEqual(injected.body.error, 'registration_failed');
    assert.ok(/That field cannot be set/.test(
      (injected.body.errors || []).join(' ')),
      injected.text.slice(0, 400));
    assert.ok(noCode(injected.text), injected.text.slice(0, 400));
  });
  const afterPoison = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(poison));
  check('the poisoned name can still be registered', function () {
    assert.strictEqual(afterPoison.status, HttpStatus.CREATED,
      afterPoison.text.slice(0, 500));
  });
  created.push(poison);

  await setSwitch('selfService.socialRegistration', true);
  const social = await act('postAuthnRegisterSocialStart',
    '/authn-api/register/social/start', {
      provider: 'not-a-provider',
      username: 'reg-social-' + STAMP,
      sn: 'Registrant',
      givenName: 'Reg',
      cn: 'Reg Registrant'
    });
  check('an unknown provider is not available', function () {
    assert.strictEqual(social.status, HttpStatus.FORBIDDEN,
      social.text.slice(0, 400));
    assert.strictEqual(social.body.error, 'registration_unavailable');
    assert.ok(/Registration is not available/.test(
      (social.body.errors || []).join(' ')), social.text.slice(0, 400));
    assert.ok(noCode(social.text), social.text.slice(0, 400));
  });

  await setSwitch('selfService.enabled', false);
  const children = await call('GET', '/authn-api/register/discovery');
  check('children stored on stay off while the master is off',
    function () {
      assert.strictEqual(children.status, HttpStatus.OK,
        children.text.slice(0, 300));
      closed(children.body);
      assert.ok(noCode(children.text), children.text.slice(0, 300));
    });

  log.info('registration: ' + checks + ' check(s) passed.');
  log.debug('Leaving main().');
}

async function cleanup() {
  log.debug('Entering cleanup().');
  for (let i = 0; i < switched.length; i += 1) {
    const answer = await call('POST', '/admin-api/config/set',
      { key: switched[i], value: false });
    log.info('restored ' + switched[i] + ' (' + answer.status + ')');
  }
  for (let j = 0; j < created.length; j += 1) {
    const answer = await call('POST', '/admin-api/users/delete',
      { user: created[j] });
    log.info('deleted ' + created[j] + ' (' + answer.status + ')');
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
      log.debug('Caught in run(): ' + ((clean && clean.message) || clean));
      // The failure above is the verdict. Cleanup is said and left.
      log.warn('could not clean up: ' + ((clean && clean.message) ||
        clean));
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
