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
// AND THE SECURITY REVIEW'S WIRE CASES (PR #2754): the anonymous JSON
// social finish is not routed; an address already held and a new one get
// the same answer, and the held one creates nobody; a reserved username is
// refused; a claim source in the body is refused. And A PENDING PERSON IS
// REFUSED AT EVERY DOOR THIS JOB CAN REACH: the sign-in screen with a
// password, a passwordless start, the password grant, a management API
// token, and an LDAP simple bind. The control is the same person after an
// administrator approves: the password grant then issues, and the bind
// succeeds.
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
const ldapjs = require('ldapjs');
const authnSignin = require('./authn_signin');
const registry = require('./sts_applications.js');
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
const APP = 'reg-app-' + STAMP;
const REDIRECT = 'https://rp.example/' + APP + '/cb';

let checks = 0;
const created = [];
const switched = [];
// Settings that are not booleans, and the value each is put back to.
const restore = {};
let appMade = false;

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

async function setValue(key, value, back) {
  log.debug('Entering setValue(). ' + key);
  const answer = await call('POST', '/admin-api/config/set',
    { key: key, value: value });
  assert.strictEqual(answer.status, HttpStatus.OK,
    key + ' ' + answer.text.slice(0, 300));
  if (!Object.prototype.hasOwnProperty.call(restore, key)) {
    restore[key] = back;
  }
  log.debug('Leaving setValue().');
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

// The public client the doors below are asked through: the code flow,
// and the password grant where the mode offers it (product refuses that
// grant to everybody, RFC 9700 section 2.4).
async function makeApp() {
  log.debug('Entering makeApp().');
  const made = await call('POST', '/admin-api/applications/create', {
    identifier: APP, name: APP, protocols: ['oauth2', 'oidc'],
    fields: { oauthClientId: [APP], oauthRedirectUri: [REDIRECT],
      oauthTokenEndpointAuthMethod: 'none',
      oauthGrantType: ['authorization_code', 'password'],
      oauthAllowedScope: ['openid', 'profile'],
      oauthDelegatedPermission: ['urn:sts:admin-api:admin:read'] } });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  appMade = true;
  const consent = await call('POST',
    '/admin-api/consent/grant-global-consent',
    { client: APP, scope: 'openid' });
  assert.strictEqual(consent.status, HttpStatus.OK,
    consent.text.slice(0, 300));
  log.debug('Leaving makeApp().');
}

async function tokenForm(fields) {
  log.debug('Entering tokenForm().');
  const response = await fetch(base + '/oauth2/token', {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(Object.assign({ client_id: APP }, fields))
      .toString() });
  const text = await response.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in tokenForm(): ' + ((e && e.message) || e));
    // A token endpoint answers JSON; the status is what is read otherwise.
    body = null;
  }
  log.debug('Leaving tokenForm(). ' + response.status);
  return { status: response.status, body: body || {}, text: text };
}

async function authorizeAt() {
  log.debug('Entering authorizeAt().');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const response = await fetch(base + '/oauth2/authorize?' +
    new URLSearchParams({ response_type: 'code', client_id: APP,
      redirect_uri: REDIRECT, scope: 'openid', state: 's' + STAMP,
      nonce: 'n' + STAMP,
      code_challenge: crypto.createHash('sha256').update(verifier)
        .digest('base64url'),
      code_challenge_method: 'S256' }).toString(), { redirect: 'manual' });
  await response.text();
  const where = response.headers.get('location') || '';
  log.debug('Leaving authorizeAt(). ' + response.status);
  return where ? new URL(where, base).toString() : '';
}

function hostOf(url) {
  log.debug('Entering hostOf().');
  log.debug('Leaving hostOf().');
  return new URL(url).hostname;
}

// One LDAP simple bind on a connection of its own: its result code.
function ldapBind(dn, password) {
  log.debug('Entering ldapBind().');
  const url = process.env.STS_LDAPS_URL || ('ldaps://' + hostOf(base) +
    ':' + (process.env.STS_LDAPS_PORT || 636));
  const client = ldapjs.createClient({ url: url, reconnect: false,
    timeout: 20000, connectTimeout: 15000,
    tlsOptions: { rejectUnauthorized: true, servername: hostOf(url) } });
  client.on('error', function (e) {
    // The bind in flight reports the error; this only keeps it from
    // being an unhandled event.
    log.debug('The LDAP client emitted an error: ' + e.message);
  });
  log.debug('Leaving ldapBind().');
  return new Promise(function (resolve) {
    client.bind(dn, password, function (e) {
      const code = e ? (e.code || -1) : 0;
      try {
        client.unbind(function () {
          resolve(code);
        });
      } catch (u) {
        log.debug('Caught in ldapBind(): ' + ((u && u.message) || u));
        // A connection the server closed cannot be unbound.
        resolve(code);
      }
    });
  });
}

async function dnOf(name) {
  log.debug('Entering dnOf(). ' + name);
  const answer = await call('GET', '/admin-api/users?user=' +
    encodeURIComponent(name));
  const dn = String((((answer.body || {}).ldap || {}).entry || {}).dn || '');
  assert.ok(dn, 'no DN for ' + name + ': ' + answer.text.slice(0, 300));
  log.debug('Leaving dnOf().');
  return dn;
}

// A PENDING PERSON IS REFUSED AT EVERY DOOR THIS JOB CAN REACH, and the
// same person approved is not. Development mode checks no password, so a
// refusal here is the registration status and nothing else.
async function pendingDoors() {
  log.debug('Entering pendingDoors().');
  const product = await registry.isProduct(base);
  await makeApp();
  await setSwitch('selfService.administratorApprovalRequired', true);
  const who = 'reg-pend-' + STAMP;
  const made = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(who));
  created.push(who);
  check('a registration that needs approval is created pending',
    function () {
      assert.strictEqual(made.status, HttpStatus.CREATED,
        made.text.slice(0, 400));
      assert.notStrictEqual(made.body.status, 'active',
        made.text.slice(0, 400));
    });
  const where = await authorizeAt();
  const screen = await authnSignin.submit(base, where,
    { action: 'login', username: who, password: PASSWORD }, {});
  check('P1. the sign-in screen refuses a pending person\'s password',
    function () {
      assert.strictEqual(screen.next, 'refused', String(screen.text)
        .slice(0, 400));
      assert.ok(noCode(screen.text), String(screen.text).slice(0, 400));
    });
  const where2 = await authorizeAt();
  const passwordless = await authnSignin.submit(base, where2,
    { action: 'login', username: who, password: '', webauthn_only: '1' },
    {});
  // In product a name with no passkey is answered with a decoy assertion
  // ceremony before anything else is asked (ASVS 6.3.8), so there the
  // check is that no session comes of it; in development the refusal is
  // the registration status, which the control below shows.
  check('P2. a passwordless start for a pending person is refused',
    function () {
      if (product) {
        assert.ok(passwordless.next !== 'redirect' && !passwordless.location,
          String(passwordless.text).slice(0, 400));
      } else {
        assert.strictEqual(passwordless.next, 'refused',
          String(passwordless.text).slice(0, 400));
      }
    });
  if (!product) {
    const grant = await tokenForm({ grant_type: 'password', username: who,
      password: PASSWORD, scope: 'openid' });
    check('P3. the password grant is invalid_grant for a pending person',
      function () {
        assert.strictEqual(grant.status, HttpStatus.BAD_REQUEST,
          grant.text.slice(0, 300));
        assert.strictEqual(grant.body.error, 'invalid_grant');
      });
    const apiToken = await tokenForm({ grant_type: 'password',
      username: who, password: PASSWORD, scope: 'admin:read',
      resource: base + '/admin-api' });
    check('P4. no management API token is issued to a pending person',
      function () {
        assert.strictEqual(apiToken.status, HttpStatus.BAD_REQUEST,
          apiToken.text.slice(0, 300));
        assert.ok(!apiToken.body.access_token);
      });
  }
  const dn = await dnOf(who);
  const bound = await ldapBind(dn, PASSWORD);
  check('P5. an LDAP simple bind as a pending person is refused',
    function () {
      assert.notStrictEqual(bound, 0, 'the bind succeeded');
    });
  const approved = await call('POST', '/admin-api/registration/approve',
    { username: who });
  check('the administrator approves the registration', function () {
    assert.strictEqual(approved.status, HttpStatus.OK,
      approved.text.slice(0, 300));
  });
  const after = product ? null : await tokenForm({ grant_type: 'password',
    username: who, password: PASSWORD, scope: 'openid' });
  const boundAfter = await ldapBind(dn, PASSWORD);
  // P2'S CONTROL (#1395's review, D9): the same passwordless start for the
  // same person, now approved, is not refused. It goes on to a passkey
  // ceremony (an enrolment in development, an assertion in product), so
  // P2's refusal was the registration status and not the missing passkey.
  if (!product) {
    const where3 = await authorizeAt();
    const passwordlessAfter = await authnSignin.submit(base, where3,
      { action: 'login', username: who, password: '', webauthn_only: '1' },
      {});
    check('P2 control. approved, the same passwordless start is not ' +
      'refused', function () {
        assert.notStrictEqual(passwordlessAfter.next, 'refused',
          String(passwordlessAfter.text).slice(0, 400));
      });
  }
  check('P6. approved, the same person binds (and, where the mode offers ' +
    'the grant, is issued a token): the refusals above were the status',
    function () {
      if (after) {
        assert.strictEqual(after.status, HttpStatus.OK,
          after.text.slice(0, 300));
      }
      assert.strictEqual(boundAfter, 0, 'the bind answered ' + boundAfter);
    });
  await setSwitch('selfService.administratorApprovalRequired', false);
  log.debug('Leaving pendingDoors().');
}

// THE REVIEW'S ANONYMOUS CASES (PR #2754).
async function reviewCases() {
  log.debug('Entering reviewCases().');
  const forger = 'reg-forge-' + STAMP;
  const forged = await act('postAuthnRegisterNative',
    '/authn-api/register/social/finish', { username: forger, sn: 'F',
      cn: 'F', provider: 'google', subject: '110169484474386276334' });
  const forgedEntry = await call('GET', '/admin-api/users?user=' + forger);
  check('R1. the anonymous JSON social finish is not routed, and makes ' +
    'nobody', function () {
      assert.ok(forged.status >= HttpStatus.BAD_REQUEST,
        forged.status + ' ' + forged.text.slice(0, 300));
      assert.ok(!(((forgedEntry.body || {}).ldap || {}).entry),
        forgedEntry.text.slice(0, 300));
    });
  await setValue('selfService.defaultAccountStatus', 'active', 'inactive');
  const owner = 'reg-mail-' + STAMP;
  const address = owner + '@registration.test';
  const first = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(owner, { mail: address }));
  created.push(owner);
  check('R2. a registration naming a free address creates the person',
    function () {
      assert.strictEqual(first.status, HttpStatus.CREATED,
        first.text.slice(0, 400));
    });
  const fresh = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person('reg-new-' + STAMP,
      { mail: 'reg-new-' + STAMP + '@registration.test' }));
  created.push('reg-new-' + STAMP);
  const copy = 'reg-copy-' + STAMP;
  const held = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person(copy,
      { MAIL: address.toUpperCase() }));
  const copyEntry = await call('GET', '/admin-api/users?user=' + copy);
  check('R3. an address already held, in any case, gets the answer a new ' +
    'one gets, and creates nobody', function () {
      assert.strictEqual(held.status, fresh.status, held.text.slice(0, 300));
      assert.deepStrictEqual(held.body, fresh.body);
      assert.ok(!(((copyEntry.body || {}).ldap || {}).entry),
        copyEntry.text.slice(0, 300));
      assert.ok(noCode(held.text));
    });
  const reserved = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person('Adm1n'));
  check('R4. a reserved username\'s lookalike is refused', function () {
    assert.strictEqual(reserved.status, HttpStatus.CONFLICT,
      reserved.text.slice(0, 300));
    assert.ok(noCode(reserved.text));
  });
  const claimSource = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person('reg-title-' + STAMP,
      { title: 'Chief Executive' }));
  check('R5. a claim source in the body is refused', function () {
    assert.strictEqual(claimSource.status, HttpStatus.BAD_REQUEST,
      claimSource.text.slice(0, 300));
  });
  log.debug('Leaving reviewCases().');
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

  await pendingDoors();
  await reviewCases();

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
  const keys = Object.keys(restore);
  for (let k = 0; k < keys.length; k += 1) {
    const answer = await call('POST', '/admin-api/config/set',
      { key: keys[k], value: restore[keys[k]] });
    log.info('restored ' + keys[k] + ' (' + answer.status + ')');
  }
  if (appMade) {
    const answer = await call('POST', '/admin-api/applications/forget',
      { application: APP });
    log.info('deleted ' + APP + ' (' + answer.status + ')');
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
