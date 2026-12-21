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
// NATIVE REGISTRATION IS EMAIL FIRST (PR #2754's sixth round): step 1
// names an address and is answered the same 202 for every one; step 2
// spends the mailed link. So everything after the switches are on runs in
// A REALM OF ITS OWN whose mail this job can read: delivered to the Mailpit
// catcher where there is one, captured (development) where there is not,
// and skipped in a product process with no catcher. Native registration
// cannot be turned on while the realm has no mail transport, which is
// checked first.
//
// AND THE SECURITY REVIEW'S WIRE CASES (PR #2754): the anonymous JSON
// social finish is not routed; step 1 answers an address already held and
// a new one alike, and creates nobody; a reserved username is refused; a
// claim source in the body is refused; a spent link is refused. And A PENDING PERSON IS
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
const MAILPIT = String(process.env.MAILPIT_API_URL || '').replace(/\/+$/, '');
const SMTP_HOST = process.env.MAILPIT_SMTP_HOST || 'mailpit';
const SMTP_PORT = process.env.MAILPIT_SMTP_PORT || '1025';
const CA_FILE = process.env.MAILPIT_CA_FILE ||
  '/run/sts-test/mailpit/server.crt';
const REALM = ('reg' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
// The realm prefix every call below carries once the realm is made.
let prefix = '';
let realmMade = false;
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

// The service, or this job's realm on it once the realm is made.
function site() {
  log.debug('Entering site().');
  log.debug('Leaving site().');
  return base + prefix;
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

function sleep(ms) {
  log.debug('Entering sleep().');
  log.debug('Leaving sleep().');
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// The token of the newest sign-up link mailed to an address: from the
// catcher, or from the realm's captured outbox.
async function mailedToken(address, seen) {
  log.debug('Entering mailedToken(). ' + address);
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    let text = '';
    if (MAILPIT) {
      const r = await fetch(MAILPIT + '/api/v1/search?query=' +
        encodeURIComponent('to:' + address));
      const json = await r.json();
      const fresh = ((json && json.messages) || []).filter(function (m) {
        return seen.indexOf(m.ID) < 0;
      })[0];
      if (fresh) {
        seen.push(fresh.ID);
        const whole = await (await fetch(MAILPIT + '/api/v1/message/' +
          fresh.ID)).json();
        text = String((whole && (whole.Text || whole.HTML)) || '');
      }
    } else {
      const listed = await call('GET', '/admin-api/mail/outbox?q=' +
        encodeURIComponent(address));
      const row = (((listed.body || {}).rows) || []).filter(function (one) {
        return one.template === 'registration-signup' &&
          seen.indexOf(one.id) < 0;
      })[0];
      if (row) {
        seen.push(row.id);
        const one = await call('GET', '/admin-api/mail/outbox?message=' +
          encodeURIComponent(row.id));
        text = String((((one.body || {}).message) || {}).text || '');
      }
    }
    const found = /#token=([A-Za-z0-9._~%-]+)/.exec(text);
    if (found) {
      log.debug('Leaving mailedToken().');
      return decodeURIComponent(found[1]);
    }
    await sleep(500);
  }
  log.debug('Leaving mailedToken(). None.');
  throw new Error('no sign-up link reached ' + address);
}

const seenMail = [];

// STEP 1 for an address, and the link's token from the mail.
async function startFor(address) {
  log.debug('Entering startFor().');
  const started = await act('postAuthnRegisterStart',
    '/authn-api/register/start', { mail: address });
  assert.strictEqual(started.status, HttpStatus.ACCEPTED,
    started.text.slice(0, 300));
  const token = await mailedToken(address, seenMail);
  log.debug('Leaving startFor().');
  return token;
}

// BOTH STEPS: a link for the body's address (or one made from the
// username), then step 2 with it. The address stays out of step 2's body.
async function register(username, extra) {
  log.debug('Entering register(). ' + username);
  const body = person(username, extra);
  const address = String(body.mail || body.MAIL ||
    (username.toLowerCase() + '@registration.test'));
  delete body.mail;
  delete body.MAIL;
  body.token = await startFor(address);
  const answer = await act('postAuthnRegisterNative',
    '/authn-api/register/native', body);
  answer.token = body.token;
  log.debug('Leaving register().');
  return answer;
}

// A REALM OF ITS OWN, its mail readable by this job. Native registration
// is refused there while it has no transport, which is checked first.
async function openRealm() {
  log.debug('Entering openRealm().');
  const product = await registry.isProduct(base);
  if (!MAILPIT && product) {
    log.debug('Leaving openRealm(). No catcher in product.');
    return false;
  }
  const made = await call('POST', '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.net', name: 'registration (#1395)',
    overrides: { 'mail.transport': 'off' } });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 300));
  realmMade = true;
  prefix = '/realm/' + REALM;
  await setSwitch('selfService.enabled', true);
  const refused = await call('POST', '/admin-api/config/set',
    { key: 'selfService.nativeRegistration', value: true });
  check('native registration cannot be turned on in a realm with no mail ' +
    'transport', function () {
      assert.ok(refused.status >= HttpStatus.BAD_REQUEST,
        refused.status + ' ' + refused.text.slice(0, 300));
      assert.ok(/mail provider/.test(refused.text),
        refused.text.slice(0, 300));
    });
  const mail = MAILPIT ? {
    'mail.transport': 'smtp', 'mail.smtpHost': SMTP_HOST,
    'mail.smtpPort': SMTP_PORT, 'mail.smtpTls': 'starttls',
    'mail.smtpCaFile': CA_FILE, 'mail.smtpAuth': 'none'
  } : { 'mail.transport': 'capture' };
  const wired = await call('POST', '/admin-api/config/set-many',
    Object.assign(mail, { 'mail.ratePerCategory': '100',
      'mail.ratePerRecipient': '30', 'global.publicBaseUrl': base,
      'selfService.maxSignupsPerHourPerClient': '100' }));
  assert.strictEqual(wired.status, HttpStatus.OK, wired.text.slice(0, 300));
  await setSwitch('selfService.nativeRegistration', true);
  log.debug('Leaving openRealm().');
  return true;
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
  const response = await fetch(site() + '/oauth2/token', {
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
  const response = await fetch(site() + '/oauth2/authorize?' +
    new URLSearchParams({ response_type: 'code', client_id: APP,
      redirect_uri: REDIRECT, scope: 'openid', state: 's' + STAMP,
      nonce: 'n' + STAMP,
      code_challenge: crypto.createHash('sha256').update(verifier)
        .digest('base64url'),
      code_challenge_method: 'S256' }).toString(), { redirect: 'manual' });
  await response.text();
  const where = response.headers.get('location') || '';
  log.debug('Leaving authorizeAt(). ' + response.status);
  return where ? new URL(where, site()).toString() : '';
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
  const made = await register(who);
  created.push(who);
  check('a registration that needs approval is created pending',
    function () {
      assert.strictEqual(made.status, HttpStatus.CREATED,
        made.text.slice(0, 400));
      assert.notStrictEqual(made.body.status, 'active',
        made.text.slice(0, 400));
    });
  const where = await authorizeAt();
  const screen = await authnSignin.submit(site(), where,
    { action: 'login', username: who, password: PASSWORD }, {});
  check('P1. the sign-in screen refuses a pending person\'s password',
    function () {
      assert.strictEqual(screen.next, 'refused', String(screen.text)
        .slice(0, 400));
      assert.ok(noCode(screen.text), String(screen.text).slice(0, 400));
    });
  const where2 = await authorizeAt();
  const passwordless = await authnSignin.submit(site(), where2,
    { action: 'login', username: who, password: '', webauthn_only: '1' },
    {});
  // In product a name with no passkey is answered with a decoy assertion
  // ceremony before anything else is asked (ASVS 6.3.8): `next: mfa`, step
  // `webauthn`, and a location that is the ceremony's own page — not the
  // request's redirect (#3024: the check said no location at all, which
  // the ceremony always has). So there the check is that no session comes
  // of it, and that a name nobody holds is answered the same way, so the
  // answer says nothing about the pending person. In development the
  // refusal is the registration status, which the control below shows.
  const nobody = product ? await authnSignin.submit(site(),
    await authorizeAt(), { action: 'login', username: 'reg-nobody-' + STAMP,
      password: '', webauthn_only: '1' }, {}) : null;
  check('P2. a passwordless start for a pending person is refused',
    function () {
      if (product) {
        const said = String(passwordless.text).slice(0, 400);
        assert.notStrictEqual(passwordless.next, 'redirect', said);
        assert.ok(passwordless.next === 'refused' ||
          (passwordless.next === 'mfa' && passwordless.step === 'webauthn' &&
           /\/authn\/webauthn\?/.test(String(passwordless.location || ''))),
          said);
        assert.strictEqual(passwordless.next, nobody.next,
          said + ' / ' + String(nobody.text).slice(0, 400));
        assert.strictEqual(passwordless.step, nobody.step, said);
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
    const passwordlessAfter = await authnSignin.submit(site(), where3,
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
  const first = await register(owner, { mail: address });
  created.push(owner);
  check('R2. both steps for a free address create the person',
    function () {
      assert.strictEqual(first.status, HttpStatus.CREATED,
        first.text.slice(0, 400));
      assert.strictEqual(first.body.verification, 'satisfied',
        first.text.slice(0, 400));
    });
  const fresh = await act('postAuthnRegisterStart',
    '/authn-api/register/start', { mail: 'reg-new-' + STAMP +
      '@registration.test' });
  const held = await act('postAuthnRegisterStart',
    '/authn-api/register/start', { mail: address.toUpperCase() });
  check('R3. step 1 answers an address already held, in any case, as it ' +
    'answers a new one, and creates nobody', function () {
      assert.strictEqual(held.status, HttpStatus.ACCEPTED,
        held.text.slice(0, 300));
      assert.strictEqual(held.status, fresh.status, held.text.slice(0, 300));
      assert.deepStrictEqual(held.body, fresh.body);
      assert.ok(noCode(held.text));
    });
  const spent = await act('postAuthnRegisterNative',
    '/authn-api/register/native', person('reg-spent-' + STAMP,
      { token: first.token }));
  check('R6. a spent sign-up link is refused', function () {
    assert.strictEqual(spent.status, HttpStatus.BAD_REQUEST,
      spent.text.slice(0, 300));
    assert.ok(/This link is not valid/.test(spent.text),
      spent.text.slice(0, 300));
    assert.ok(noCode(spent.text));
  });
  // R7. AT THE DEFAULT MAIL CEILING (mail.ratePerCategory 5 an hour per
  // recipient), six step-1 posts for one address: the sixth mails nothing,
  // and the last link that WAS mailed still makes the account. Until round
  // seven the sixth replaced the fifth's record and then failed to mail,
  // which left the address with no working link (the rate raised above
  // for the rest of this job had hidden it).
  const ceiling = await call('POST', '/admin-api/config/set',
    { key: 'mail.ratePerCategory', value: '5' });
  assert.strictEqual(ceiling.status, HttpStatus.OK,
    ceiling.text.slice(0, 300));
  // AN ADDRESS NOTHING ELSE IN THIS JOB MAILS (#3024): the ceiling counts
  // every sign-up mail to the mailbox in the hour, and `reg-again-` already
  // had one from the step-2 collision in main(), so the fifth of these
  // posts — not the sixth — met the ceiling and its link never came.
  const repeated = 'reg-ceiling-' + STAMP;
  const repeatedAt = repeated + '@registration.test';
  let lastMailed = '';
  for (let k = 0; k < 5; k++) {
    lastMailed = await startFor(repeatedAt);
  }
  const sixth = await act('postAuthnRegisterStart',
    '/authn-api/register/start', { mail: repeatedAt });
  await sleep(2000);
  const restored = await call('POST', '/admin-api/config/set',
    { key: 'mail.ratePerCategory', value: '100' });
  assert.strictEqual(restored.status, HttpStatus.OK,
    restored.text.slice(0, 300));
  const afterCeiling = await act('postAuthnRegisterNative',
    '/authn-api/register/native', Object.assign(person(repeated),
      { token: lastMailed }));
  if (afterCeiling.status === HttpStatus.CREATED) {
    created.push(repeated);
  }
  check('R7. past the default mail ceiling a step 1 mails nothing and the ' +
    'last link mailed still works', function () {
      assert.strictEqual(sixth.status, HttpStatus.ACCEPTED,
        sixth.text.slice(0, 300));
      assert.strictEqual(afterCeiling.status, HttpStatus.CREATED,
        afterCeiling.text.slice(0, 400));
    });
  const reserved = await register('Adm1n');
  check('R4. a reserved username\'s lookalike is refused', function () {
    assert.strictEqual(reserved.status, HttpStatus.CONFLICT,
      reserved.text.slice(0, 300));
    assert.ok(noCode(reserved.text));
  });
  const claimSource = await register('reg-title-' + STAMP,
    { title: 'Chief Executive' });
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

  const refused = await act('postAuthnRegisterStart',
    '/authn-api/register/start', { mail: 'reg-off-' + STAMP +
      '@registration.test' });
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

  const opened = await openRealm();
  if (!opened) {
    log.info('  skip native registration\'s two steps: a product process ' +
      'with no mail catcher (MAILPIT_API_URL) cannot read a sign-up link');
    log.info('registration: ' + checks + ' check(s) passed.');
    log.debug('Leaving main(). Skipped.');
    return;
  }

  const shapeToken = await startFor('reg-shape-' + STAMP +
    '@registration.test');
  const missing = await act('postAuthnRegisterNative',
    '/authn-api/register/native', {
      token: shapeToken,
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
  const made = await register(name);
  check('native registration creates the person', function () {
    assert.strictEqual(made.status, HttpStatus.CREATED,
      made.text.slice(0, 500));
    assert.strictEqual(made.body.ok, true, made.text.slice(0, 500));
    assert.ok(made.body.status, made.text.slice(0, 500));
    assert.ok(noCode(made.text), made.text.slice(0, 500));
  });
  created.push(name);

  const again = await register(name, { mail: 'reg-again-' + STAMP +
    '@registration.test' });
  check('the same username is said to be taken at step 2', function () {
    assert.strictEqual(again.status, HttpStatus.CONFLICT,
      again.text.slice(0, 400));
    assert.strictEqual(again.body.error, 'registration_failed');
    assert.ok(/That username is taken/.test(
      (again.body.errors || []).join(' ')), again.text.slice(0, 400));
    assert.ok(noCode(again.text), again.text.slice(0, 400));
  });

  const poison = 'reg-poison-' + STAMP;
  const injected = await register(poison, { roles: ['ADMIN'] });
  check('a role in the body creates nobody', function () {
    assert.strictEqual(injected.status, HttpStatus.BAD_REQUEST,
      injected.text.slice(0, 400));
    assert.strictEqual(injected.body.error, 'registration_failed');
    assert.ok(/That field cannot be set/.test(
      (injected.body.errors || []).join(' ')),
      injected.text.slice(0, 400));
    assert.ok(noCode(injected.text), injected.text.slice(0, 400));
  });
  const afterPoison = await register(poison);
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
