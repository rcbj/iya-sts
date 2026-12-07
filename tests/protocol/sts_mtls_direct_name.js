// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_mtls_direct_name.js
//
// ---------------------------------------------------------------------------
// A DIRECT NAME FOR MUTUAL TLS, OVER HTTP (#1342). local: true.
//
// A throwaway realm pins global.publicBaseUrl at a name this job never
// dials and global.mtlsBaseUrl at a host already on the listener
// certificate (localhost, sts, sts-mock or sts.example.com) and the port
// this job dials. No custom listener is added, so the job can run in
// cells mode. The realm is left standing.
//
//   1. Discovery on the direct host is 303 to the pinned issuer. The
//      Location is not taken from X-Forwarded-Host.
//   2. Discovery on any other host is 200 and names five
//      mtls_endpoint_aliases on the direct origin.
//   3. AuthZEN's evaluation endpoint follows the caller authentication.
//   4. GET /authn/login is the sign-in shell. The session cookie has no
//      Domain. The pending view carries a navigation token only when
//      certSignIn.handoff is also on.
//   5. A document navigation of GET /tls/sign-in with no certificate is
//      303 to that screen with an empty query and fragment. A program
//      that sends no Sec-Fetch-* is told mtls_sign_in and no token.
//      Development does not answer same-origin with 403.
//   6. A dead navigation token is 400. Continue, holder and accept refuse
//      a continuation they do not know, and the wrong Origin is 403.
// ---------------------------------------------------------------------------

const assert = require('assert');
const https = require('https');
const { Command, Option } = require('commander');
const { usernameFor } = require('./random_username.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  appconfigProblem = e;
  appconfig = {};
}
const bunyan = require('bunyan');
const log = bunyan.createLogger({
  name: 'sts_mtls_direct_name',
  level: appconfig.LOG_LEVEL || 'info'
});
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
            'empty: ' + appconfigProblem.message);
}

const stsUrl = process.env.WSTRUST_STS_URL || 'https://localhost:8081/sts';
const base = String(process.env.OID4VCI_ISSUER_URL ||
  stsUrl.replace(/\/sts\/?$/, '')).replace(/\/+$/, '');
const PUBLIC = 'https://public.mtls1342.example';
const LISTED = ['localhost', 'sts', 'sts-mock', 'sts.example.com'];

function stamp() {
  log.debug('Entering stamp().');
  const id = usernameFor('m1342').toLowerCase().replace(/[^a-z0-9]/g, '')
    .slice(0, 16);
  log.debug('Leaving stamp().');
  return id;
}

const REALM = stamp();
let checks = 0;

function check(what, fn) {
  log.debug('Entering check().');
  fn();
  checks += 1;
  log.info('  [ok] ' + what);
  log.debug('Leaving check().');
}

function realmBase() {
  log.debug('Entering realmBase().');
  log.debug('Leaving realmBase().');
  return base + '/realm/' + REALM;
}

function directOrigin() {
  log.debug('Entering directOrigin().');
  const dial = new URL(base);
  const named = LISTED.indexOf(dial.hostname.toLowerCase()) >= 0
    ? dial.hostname.toLowerCase() : 'localhost';
  const port = dial.port && dial.port !== '443' ? ':' + dial.port : '';
  log.debug('Leaving directOrigin().');
  return 'https://' + named + port;
}

function directHostHeader() {
  log.debug('Entering directHostHeader().');
  log.debug('Leaving directHostHeader().');
  return new URL(directOrigin()).host;
}

async function call(method, url, body, headers) {
  log.debug('Entering call(). ' + method + ' ' + url);
  const sent = Object.assign({}, headers || {});
  let payload;
  if (body !== undefined && typeof body !== 'string') {
    if (!sent['Content-Type']) {
      sent['Content-Type'] = 'application/json';
    }
    payload = JSON.stringify(body);
  } else {
    payload = body;
  }
  const response = await fetch(url, {
    method: method, redirect: 'manual', headers: sent, body: payload
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    json = null;
  }
  const setCookie = response.headers.getSetCookie
    ? response.headers.getSetCookie() : [];
  log.debug('Leaving call(). status=' + response.status);
  return {
    status: response.status, json: json, text: text,
    location: response.headers.get('location') || '',
    cache: response.headers.get('cache-control') || '',
    setCookie: setCookie
  };
}

function raw(method, url, headers, body) {
  log.debug('Entering raw(). ' + method + ' ' + url);
  const target = new URL(url);
  const sent = Object.assign({ host: target.host }, headers || {});
  return new Promise(function (resolve, reject) {
    const req = https.request({
      method: method,
      hostname: target.hostname,
      port: target.port || 443,
      path: target.pathname + target.search,
      servername: target.hostname,
      rejectUnauthorized: false,
      headers: sent
    }, function (res) {
      const chunks = [];
      res.on('data', function (chunk) { chunks.push(chunk); });
      res.on('end', function () {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug('Caught in raw(): ' + ((e && e.message) || e));
          json = null;
        }
        const set = res.headers['set-cookie'];
        log.debug('Leaving raw(). status=' + res.statusCode);
        resolve({
          status: res.statusCode, json: json, text: text,
          location: res.headers.location || '',
          cache: res.headers['cache-control'] || '',
          setCookie: set ? [].concat(set) : []
        });
      });
    });
    req.on('error', function (e) {
      log.debug('Caught in raw(): ' + ((e && e.message) || e));
      reject(e);
    });
    if (body) {
      req.write(body);
    }
    req.end();
  });
}

async function ok(url, body, what) {
  log.debug('Entering ok().');
  const answer = await call('POST', url, body);
  assert.ok(answer.status === 200 && answer.json &&
    answer.json.ok !== false,
    what + ': ' + answer.status + ' ' + answer.text.slice(0, 400));
  log.debug('Leaving ok().');
  return answer.json;
}

function cookieHeader(jar) {
  log.debug('Entering cookieHeader().');
  const header = Object.keys(jar).map(function (name) {
    return name + '=' + jar[name];
  }).join('; ');
  log.debug('Leaving cookieHeader().');
  return header;
}

function keep(jar, setCookie) {
  log.debug('Entering keep().');
  setCookie.forEach(function (one) {
    const pair = String(one).split(';')[0];
    const at = pair.indexOf('=');
    if (at <= 0) {
      log.debug('keep(): a Set-Cookie with no name.');
      return;
    }
    const value = pair.slice(at + 1);
    if (value === '') {
      delete jar[pair.slice(0, at)];
    } else {
      jar[pair.slice(0, at)] = value;
    }
  });
  log.debug('Leaving keep().');
}

async function test() {
  log.debug('Entering test().');
  const direct = directOrigin();
  const prefix = '/realm/' + REALM;
  log.info('Direct name ' + direct + ' for realm ' + REALM + ' at ' + base);
  await ok(base + '/admin-api/realms/create', {
    id: REALM, domain: REALM + '.example.test',
    name: 'mutual TLS direct name (#1342)',
    overrides: {
      'global.publicBaseUrl': PUBLIC,
      'global.mtlsBaseUrl': direct
    }
  }, 'created the realm');
  const discovery = realmBase() + '/.well-known/openid-configuration';
  const redirected = await raw('GET', discovery, {
    host: directHostHeader(),
    'x-forwarded-host': 'evil.example'
  });
  check('discovery on the direct host is 303 to the pinned issuer',
    function () {
      assert.strictEqual(redirected.status, 303, redirected.text.slice(0,
        300));
      const loc = new URL(redirected.location);
      assert.strictEqual(loc.origin, PUBLIC);
      assert.strictEqual(loc.pathname, prefix +
        '/.well-known/openid-configuration');
      assert.strictEqual(loc.search, '');
      assert.strictEqual(loc.hash, '');
      assert.ok(redirected.location.indexOf('evil.example') < 0,
        redirected.location);
      assert.ok(/no-store/i.test(redirected.cache), redirected.cache);
    });
  const published = await raw('GET', discovery, {
    host: 'public.mtls1342.example'
  });
  check('discovery on the public host names five aliases', function () {
    assert.strictEqual(published.status, 200, published.text.slice(0, 300));
    const aliases = published.json && published.json.mtls_endpoint_aliases;
    assert.ok(aliases, published.text.slice(0, 400));
    ['token_endpoint', 'revocation_endpoint', 'introspection_endpoint',
     'pushed_authorization_request_endpoint', 'userinfo_endpoint'
    ].forEach(function (name) {
      assert.ok(String(aliases[name] || '').indexOf(direct + prefix) === 0,
        name + ' ' + aliases[name]);
    });
    assert.ok(published.json.token_endpoint.indexOf(direct) !== 0,
      published.json.token_endpoint);
    const methods = published.json.token_endpoint_auth_methods_supported ||
      [];
    assert.ok(methods.indexOf('tls_client_auth') >= 0, methods.join(','));
  });
  const authzen = await call('GET', realmBase() +
    '/.well-known/authzen-configuration');
  check('AuthZEN mutual TLS evaluates on the direct base', function () {
    assert.strictEqual(authzen.status, 200, authzen.text.slice(0, 300));
    assert.ok(String(authzen.json.access_evaluation_endpoint)
      .indexOf(direct + prefix + '/access/v1/evaluation') === 0,
      authzen.json.access_evaluation_endpoint);
    assert.ok(String(authzen.json.policy_decision_point)
      .indexOf(PUBLIC) === 0, authzen.json.policy_decision_point);
  });
  await ok(realmBase() + '/admin-api/config/set-many', {
    'authzen.callerAuthentication': 'bearer'
  }, 'bearer caller authentication');
  const bearer = await call('GET', realmBase() +
    '/.well-known/authzen-configuration');
  check('a bearer AuthZEN caller stays on the public name', function () {
    assert.ok(String(bearer.json.access_evaluation_endpoint)
      .indexOf(PUBLIC + prefix + '/access/v1/evaluation') === 0,
      bearer.json && bearer.json.access_evaluation_endpoint);
    assert.ok(String(bearer.json.policy_decision_point)
      .indexOf(PUBLIC) === 0,
      bearer.json && bearer.json.policy_decision_point);
  });
  const jar = {};
  const login = await call('GET', realmBase() + '/authn/login');
  keep(jar, login.setCookie);
  check('the sign-in shell sets a host-only session cookie', function () {
    assert.strictEqual(login.status, 200, login.text.slice(0, 300));
    assert.ok(login.text.indexOf('/authn/signin.js') >= 0,
      'the shell has no sign-in script');
    const session = login.setCookie.filter(function (one) {
      return /sts_session=/.test(String(one));
    });
    assert.ok(session.length === 1, login.setCookie.join(' | '));
    assert.ok(!/;\s*Domain=/i.test(session[0]), session[0]);
  });
  const pendingOff = await call('GET', realmBase() + '/authn-api/pending',
    undefined, { cookie: cookieHeader(jar) });
  check('the pending view has no navigation token until the handoff ' +
        'is on', function () {
    assert.strictEqual(pendingOff.status, 200,
      pendingOff.text.slice(0, 300));
    assert.ok(!pendingOff.json.navigationToken, pendingOff.text.slice(0,
      300));
  });
  await ok(realmBase() + '/admin-api/config/set-many', {
    'certSignIn.handoff': true
  }, 'turned the certificate handoff on');
  const pendingOn = await call('GET', realmBase() + '/authn-api/pending',
    undefined, { cookie: cookieHeader(jar) });
  check('the pending view offers a navigation token', function () {
    assert.strictEqual(pendingOn.status, 200, pendingOn.text.slice(0, 300));
    assert.equal(typeof pendingOn.json.navigationToken, 'string');
    assert.ok(pendingOn.json.navigationToken.indexOf('.') > 0);
    assert.ok(String(pendingOn.json.signInAction)
      .indexOf(direct + prefix + '/tls/sign-in') === 0,
      pendingOn.json.signInAction);
  });
  const documentNav = await call('GET', realmBase() + '/tls/sign-in',
    undefined, {
      'sec-fetch-dest': 'document',
      'sec-fetch-mode': 'navigate'
    });
  check('a document navigation with no certificate goes to the pinned ' +
        'screen', function () {
    assert.strictEqual(documentNav.status, 303, documentNav.text.slice(0,
      300));
    const loc = new URL(documentNav.location);
    assert.strictEqual(loc.origin, PUBLIC);
    assert.strictEqual(loc.pathname, prefix + '/authn/login');
    assert.strictEqual(loc.search, '');
    assert.strictEqual(loc.hash, '');
    assert.ok(/no-store/i.test(documentNav.cache), documentNav.cache);
  });
  const sameOrigin = await call('GET', realmBase() + '/tls/sign-in',
    undefined, {
      'sec-fetch-site': 'same-origin',
      'sec-fetch-dest': 'document',
      'sec-fetch-mode': 'navigate'
    });
  check('development does not refuse a same-origin document navigation',
    function () {
      assert.notStrictEqual(sameOrigin.status, 403, sameOrigin.text.slice(0,
        300));
      assert.strictEqual(sameOrigin.status, 303);
    });
  const program = await call('GET', realmBase() + '/tls/sign-in');
  check('a program is told the direct sign-in and no navigation token',
    function () {
      assert.strictEqual(program.status, 200, program.text.slice(0, 300));
      assert.strictEqual(program.json.mtls_sign_in,
        direct + prefix + '/tls/sign-in');
      assert.ok(!('navigationToken' in program.json),
        program.text.slice(0, 300));
    });
  const dead = await call('POST', realmBase() + '/tls/sign-in',
    'navigationToken=not-a-token', {
      'Content-Type': 'application/x-www-form-urlencoded'
    });
  check('a dead navigation token is 400 and the code is not in the body',
    function () {
      assert.strictEqual(dead.status, 400, dead.text.slice(0, 300));
      assert.ok(dead.text.indexOf('STS-TLS-0095') < 0, dead.text);
    });
  const id43 = 'a'.repeat(43);
  const id55 = 'b'.repeat(55);
  const missing = await call('POST', realmBase() +
    '/authn/certificate/continue?h=' + id43, '');
  const stamped = await call('POST', realmBase() +
    '/authn/certificate/continue?h=' + id55, '');
  check('continue without a live handoff is 400', function () {
    assert.strictEqual(missing.status, 400, missing.text.slice(0, 300));
    assert.strictEqual(stamped.status, 400, stamped.text.slice(0, 300));
  });
  const csrf = String((pendingOn.json && pendingOn.json.csrf) || '');
  const holderOrigin = await call('POST', realmBase() +
    '/authn/certificate/holder?h=' + id43,
    { continuation: 'nope' }, {
      origin: 'https://evil.example',
      'x-csrf-token': csrf,
      cookie: cookieHeader(jar)
    });
  check('holder from the wrong origin is 403', function () {
    assert.strictEqual(holderOrigin.status, 403,
      holderOrigin.text.slice(0, 300));
    assert.ok(holderOrigin.text.indexOf('STS-TLS-0097') < 0,
      holderOrigin.text);
  });
  const holderBad = await call('POST', realmBase() +
    '/authn/certificate/holder?h=' + id43,
    { continuation: 'nope' }, {
      origin: PUBLIC,
      'x-csrf-token': csrf,
      cookie: cookieHeader(jar)
    });
  check('holder with an unknown continuation is 400', function () {
    assert.strictEqual(holderBad.status, 400, holderBad.text.slice(0, 300));
    assert.ok(holderBad.text.indexOf('STS-TLS') < 0, holderBad.text);
  });
  const acceptOrigin = await call('POST', realmBase() +
    '/authn/certificate/accept?h=' + id43,
    { continuation: 'nope' }, {
      origin: 'https://evil.example',
      'x-csrf-token': csrf,
      cookie: cookieHeader(jar)
    });
  check('accept from the wrong origin is 403', function () {
    assert.strictEqual(acceptOrigin.status, 403,
      acceptOrigin.text.slice(0, 300));
    assert.ok(acceptOrigin.text.indexOf('STS-TLS-0097') < 0,
      acceptOrigin.text);
  });
  const acceptBad = await call('POST', realmBase() +
    '/authn/certificate/accept?h=' + id43,
    { continuation: 'nope' }, {
      origin: PUBLIC,
      'x-csrf-token': csrf,
      cookie: cookieHeader(jar)
    });
  check('accept with an unknown continuation is 400', function () {
    assert.strictEqual(acceptBad.status, 400, acceptBad.text.slice(0, 300));
    assert.ok(acceptBad.text.indexOf('STS-TLS') < 0, acceptBad.text);
  });
  assert.ok(checks >= 12, 'only ' + checks + ' checks ran');
  log.info(checks + ' check(s) passed.');
  log.info('Test completed successfully. The realm ' + REALM +
           ' is left in place.');
  log.debug('Leaving test().');
}

const program = new Command();
program
  .name('sts_mtls_direct_name')
  .description('A direct name for mutual TLS behind a CDN (#1342), over ' +
               'HTTP, in a throwaway realm.')
  .addOption(new Option('-u, --url <url>',
                        'base url (unused: the issuer URL is the ' +
                        'environment)'))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
