// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_mtls_direct_name.js
//
// ---------------------------------------------------------------------------
// A DIRECT NAME FOR MUTUAL TLS, OVER HTTP (#1342, #2478). local: true.
//
// `global.mtlsBaseUrl` is the SERVICE'S since #2478 (a per-process row: no
// realm carries it), so this job sets it on the process, beside the public
// pin its write rule needs: the process's `global.publicBaseUrl` is pinned
// to the origin this job dials when nothing pins it already, and the base is
// a host already on the listener certificate (localhost, sts, sts-mock or
// sts.example.com) other than that pin, on the port this job dials, reached
// by dialling the usual address with that Host header. Both are put back at
// the end, pass or fail, the base first. A deployment that already sets the
// base (an AWS target) is used as it is, and its direct name dialled.
//
// EXCLUSIVE (MANIFEST.js), because a process-wide base moves every realm's
// aliases and a process pin moves every unpinned realm's issuer while it
// runs. A throwaway realm pins its own `global.publicBaseUrl` at a name this
// job never dials, so its issuer is that name; a request on any host but the
// direct one is a request on the public name. No custom listener is added,
// so the job can run in cells mode. The realm is removed when the job passes
// and kept when it fails (rcbj, 2026-11-18, tests/CLAUDE.md).
//
//   A. A realm cannot carry the base, through its own config/set or the
//      root's realms/set, and a realm's public pin cannot be moved onto the
//      direct host while the base is set (STS-TLS-0100).
//   B. Discovery on the direct host is 303 to the pinned issuer, whatever
//      X-Forwarded-Host says. On the public name it names the aliases on
//      the direct origin — device authorization and grant management among
//      them — each the same path as its endpoint.
//   C. AuthZEN: every decision endpoint, batch and search included,
//      follows the caller authentication.
//   D. A password grant at the token ALIAS, with a certificate, is a bound
//      token whose `iss` is the public issuer; UserInfo on the public name,
//      which sees no certificate, refuses it (401 invalid_token,
//      STS-OAUTH-0091) and the UserInfo alias answers it; introspection
//      carries its cnf. private_key_jwt, the issuer as `aud`, still works at
//      the PUBLIC token endpoint.
//   E. The shell, the pending view (a navigation token only to a browser
//      holding a session to bind it to) and GET /tls/sign-in.
//   F. Flow A: the cross-host handoff refuses a wrong proof without burning
//      the row, then completes with the right one and the accept, once.
//   G. Flow B: a navigation token from browser A, posted with a certificate
//      to the direct name, is a transfer browser B can neither read nor
//      accept (403, STS-TLS-0098: the login CSRF) and browser A accepts
//      once.
//   H. The refusals of a continuation nobody minted.
//
// NOT HERE, and why: an RFC 9440 header injected by an edge peer. Making
// the runner's address an edge (`global.edgeProxies`) refuses every request
// it sends without the deployment's edge secret, this job's own resets
// included; `tests/mtls_direct_name.js` holds it in process.
// ---------------------------------------------------------------------------

const assert = require('assert');
const https = require('https');
const nodeCrypto = require('crypto');
const anchors = require('../tools/pep-credential.js');
const authnSignin = require('./authn_signin');
const K = require('./oauth_wire_kit.js').kit('sts_mtls_direct_name');
const HttpStatus = require('../../common/http_status');
const log = K.log;

// Twenty-four: A1-A2, B1-B2, C three times, D1-D4, E1-E6, F1-F3, G1-G3
// and H. It read 25 from #2478, one more than the job has ever made, so a
// run that passed every check still failed the floor (cells mode, develop
// run 48362528549).
const FLOOR = 24;
const PUBLIC = 'https://public.mtls1342.example';
const LISTED = ['localhost', 'sts', 'sts-mock', 'sts.example.com'];
const RP = 'https://rp.mtls1342.example';
const added = [];
// What this job wrote on the process, so the end puts back only that.
const written = { base: false, pin: false };

function check(what, fn) {
  log.debug('Entering check().');
  K.check(what, fn);
  log.debug('Leaving check().');
}

// One request on its own connection: `o.host` the Host header (the URL's
// by default), `o.connect` the address to dial (the URL's host by default),
// `o.tls` a client certificate, `o.form` or `o.json` a body. Redirects are
// the caller's.
function call(method, url, o) {
  log.debug('Entering call(). ' + method + ' ' + url);
  const opts = o || {};
  const u = new URL(url);
  let body = '';
  const headers = Object.assign({ accept: 'application/json' },
                                opts.headers || {});
  headers.host = opts.host || u.host;
  if (opts.json !== undefined) {
    body = JSON.stringify(opts.json);
    headers['content-type'] = 'application/json';
  } else if (opts.form !== undefined) {
    body = new URLSearchParams(opts.form).toString();
    headers['content-type'] = 'application/x-www-form-urlencoded';
  }
  if (method !== 'GET') {
    headers['content-length'] = Buffer.byteLength(body);
  }
  return new Promise(function (resolve, reject) {
    const req = https.request({
      method: method, host: opts.connect || u.hostname,
      port: u.port || 443, path: u.pathname + u.search, headers: headers,
      agent: false, servername: u.hostname,
      // The direct name is reached at another address than it names, so
      // the certificate is not this job's question; the first version of
      // this job did the same.
      rejectUnauthorized: false,
      cert: opts.tls ? opts.tls.cert : undefined,
      key: opts.tls ? opts.tls.key : undefined
    }, function (res) {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', function (chunk) {
        text += chunk;
      });
      res.on('end', function () {
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug('Caught in call(): ' + ((e && e.message) || e));
          // Not JSON: the caller reads the text.
          json = null;
        }
        log.debug('Leaving call(). ' + res.statusCode);
        resolve({ status: res.statusCode, json: json, text: text,
                  location: String(res.headers.location || ''),
                  cache: String(res.headers['cache-control'] || ''),
                  wwwAuthenticate: String(res.headers['www-authenticate'] ||
                                          ''),
                  setCookies: [].concat(res.headers['set-cookie'] || []) });
      });
    });
    req.on('error', function (e) {
      log.debug('Caught in call(): ' + e.message);
      reject(e);
    });
    req.end(body || undefined);
  });
}

function spkiSha256(pem) {
  log.debug('Entering spkiSha256().');
  const spki = new nodeCrypto.X509Certificate(pem).publicKey
    .export({ type: 'spki', format: 'der' });
  log.debug('Leaving spkiSha256().');
  return nodeCrypto.createHash('sha256').update(spki).digest('hex');
}

function claimsOf(jwt) {
  log.debug('Entering claimsOf().');
  const claims = JSON.parse(Buffer.from(String(jwt).split('.')[1] || '',
                                        'base64url').toString('utf8'));
  log.debug('Leaving claimsOf().');
  return claims;
}

function cookieOf(answer, cookie) {
  log.debug('Entering cookieOf().');
  const folded = authnSignin.foldCookies(cookie || '', answer.setCookies);
  log.debug('Leaving cookieOf().');
  return folded;
}

function startsSession(answer) {
  log.debug('Entering startsSession().');
  const started = answer.setCookies.some(function (c) {
    return /^sts_session=[^;]+/.test(String(c));
  });
  log.debug('Leaving startsSession(). ' + started);
  return started;
}

// The process's value of one setting, off GET /admin-api/config.
async function processSetting(key) {
  log.debug('Entering processSetting(). ' + key);
  const r = await K.send(K.base + '/admin-api/config');
  let found;
  const walk = function (node) {
    if (found !== undefined || !node || typeof node !== 'object') {
      return;
    }
    if (!Array.isArray(node) && node.key === key && 'value' in node) {
      found = node.value;
      return;
    }
    Object.keys(node).forEach(function (name) {
      walk(node[name]);
    });
  };
  walk(r.json);
  log.debug('Leaving processSetting().');
  return found === undefined || found === null ? '' : String(found);
}

function hostOf(url) {
  log.debug('Entering hostOf().');
  let host = '';
  try {
    host = new URL(String(url || '')).hostname.toLowerCase();
  } catch (e) {
    log.debug('Caught in hostOf(): ' + ((e && e.message) || e));
    // Not a URL: nothing pins that host.
    host = '';
  }
  log.debug('Leaving hostOf().');
  return host;
}

// THE PROCESS'S BASE AND PIN (header): where the direct name is and the
// address it is dialled at.
async function processBase() {
  log.debug('Entering processBase().');
  const dial = new URL(K.base);
  const preset = (await processSetting('global.mtlsBaseUrl'))
    .replace(/\/+$/, '');
  if (preset) {
    log.debug('Leaving processBase(). Already set.');
    return { origin: preset, connect: new URL(preset).hostname };
  }
  let pin = await processSetting('global.publicBaseUrl');
  const issuer = await processSetting('oauth2.issuer');
  if (!pin && !issuer) {
    pin = dial.origin;
    await K.setProcess('global.publicBaseUrl', pin);
    written.pin = true;
  }
  const taken = [hostOf(pin), hostOf(issuer)];
  const name = LISTED.filter(function (one) {
    return taken.indexOf(one) < 0;
  })[0];
  const port = dial.port && dial.port !== '443' ? ':' + dial.port : '';
  const origin = 'https://' + name + port;
  await K.setProcess('global.mtlsBaseUrl', origin);
  written.base = true;
  log.debug('Leaving processBase(). ' + origin);
  return { origin: origin, connect: dial.hostname };
}

async function putBack() {
  log.debug('Entering putBack().');
  // The base first: the public pin cannot be cleared while it is set.
  if (written.base) {
    const r = await K.send(K.base + '/admin-api/config/reset',
                           { json: { key: 'global.mtlsBaseUrl' } });
    log.info('reset global.mtlsBaseUrl: ' + r.status);
  }
  if (written.pin) {
    const r = await K.send(K.base + '/admin-api/config/reset',
                           { json: { key: 'global.publicBaseUrl' } });
    log.info('reset global.publicBaseUrl: ' + r.status);
  }
  log.debug('Leaving putBack().');
}

async function setUp(s) {
  log.debug('Entering setUp().');
  s.direct = await processBase();
  s.realm = await K.realm('m1342', 'development',
                          { 'global.publicBaseUrl': PUBLIC });
  s.rb = K.rb(s.realm);
  s.prefix = '/realm/' + s.realm;
  await K.set(s.realm, 'security.rateLimitPerAddress', 10000);
  s.alice = 'mdn-' + K.STAMP;
  await K.ok(s.rb + '/admin-api/users/create', { username: s.alice,
    invent: false, credential: 'none', attributes: { cn: s.alice,
      givenName: s.alice, sn: s.alice,
      mail: s.alice + '@mdn.example.test' } },
    'created ' + s.alice);
  const card = await anchors.mint({ subject: 'CN=MDN.' + K.STAMP +
                                    ',O=direct name authority',
                                    rootSubject: 'CN=direct name Root ' +
                                      K.STAMP });
  const installed = await anchors.trustRecorded(K.base, card.anchorPem,
                                                added);
  assert.ok(installed.ok, 'the outside Root was not admitted: ' +
            String(installed.why || installed.status));
  await K.set(s.realm, 'certSignIn.profiles', JSON.stringify([{
    id: 'direct', issuers: [spkiSha256(card.anchorPem)],
    keyUsage: ['digitalSignature'], extendedKeyUsage: ['1.3.6.1.5.5.7.3.2'],
    bindings: ['issuer-serial'] }]));
  await K.ok(s.rb + '/admin-api/users/add-attribute', { user: s.alice,
    attribute: 'stsCertificateBinding', value: 'issuer-serial:' +
      spkiSha256(card.issuing.pem) + ':' +
      String(card.leaf.serialHex).toLowerCase() },
    'bound the leaf to ' + s.alice);
  s.tls = { cert: card.certPem, key: card.keyPem };
  log.debug('Leaving setUp().');
}

// A request to the direct name: its own origin in the URL and the Host
// header, dialled where the base is reached.
function atDirect(s, method, path, o) {
  log.debug('Entering atDirect(). ' + path);
  log.debug('Leaving atDirect().');
  return call(method, s.direct.origin + s.prefix + path,
              Object.assign({ connect: s.direct.connect }, o || {}));
}

// A request to the public name: any host but the direct one.
function atPublic(s, method, path, o) {
  log.debug('Entering atPublic(). ' + path);
  log.debug('Leaving atPublic().');
  return call(method, s.rb + path, o);
}

function refused(r) {
  log.debug('Entering refused().');
  log.debug('Leaving refused().');
  return r.status >= HttpStatus.BAD_REQUEST && r
    .status < HttpStatus.INTERNAL_SERVER_ERROR;
}

async function serviceOnly(s) {
  log.debug('Entering serviceOnly().');
  log.info('=== A. the base is the service\'s ===');
  const own = await K.send(s.rb + '/admin-api/config/set', { json: {
    key: 'global.mtlsBaseUrl', value: s.direct.origin } });
  const root = await K.send(K.base + '/admin-api/realms/set', { json: {
    id: s.realm, key: 'global.mtlsBaseUrl', value: s.direct.origin } });
  check('A1. a realm cannot carry global.mtlsBaseUrl, through its own ' +
        'config/set or the root\'s realms/set', function () {
    assert.ok(refused(own), K.shown(own));
    assert.ok(refused(root), K.shown(root));
  });
  const moved = await K.send(K.base + '/admin-api/realms/set', { json: {
    id: s.realm, key: 'global.publicBaseUrl', value: s.direct.origin } });
  check('A2. while the base is set a realm\'s public pin cannot move onto ' +
        'the direct host (STS-TLS-0100)', function () {
    assert.ok(refused(moved), K.shown(moved));
  });
  log.debug('Leaving serviceOnly().');
}

async function discovery(s) {
  log.debug('Entering discovery().');
  log.info('=== B. discovery ===');
  await K.set(s.realm, 'oauth2.deviceAuthorization', true);
  const redirected = await atDirect(s, 'GET',
    '/.well-known/openid-configuration',
    { headers: { 'x-forwarded-host': 'evil.example' } });
  check('B1. discovery on the direct host is 303 to the pinned issuer, ' +
        'not to X-Forwarded-Host', function () {
    assert.strictEqual(redirected.status, HttpStatus.SEE_OTHER, redirected.text
      .slice(0, 300));
    const loc = new URL(redirected.location);
    assert.strictEqual(loc.origin, PUBLIC);
    assert.strictEqual(loc.pathname, s.prefix +
                       '/.well-known/openid-configuration');
    assert.strictEqual(loc.search + loc.hash, '');
    assert.ok(redirected.location.indexOf('evil.example') < 0);
    assert.ok(/no-store/i.test(redirected.cache), redirected.cache);
  });
  const published = await atPublic(s, 'GET',
                                   '/.well-known/openid-configuration');
  const doc = published.json || {};
  const aliases = doc.mtls_endpoint_aliases || {};
  check('B2. on the public name every alias is on the direct origin, the ' +
        'same path as its endpoint, device authorization and grant ' +
        'management included', function () {
    assert.strictEqual(published.status, HttpStatus.OK, published.text.slice(0,
      300));
    ['token_endpoint', 'revocation_endpoint', 'introspection_endpoint',
     'pushed_authorization_request_endpoint', 'userinfo_endpoint',
     'device_authorization_endpoint', 'grant_management_endpoint'
    ].forEach(function (name) {
      assert.ok(String(aliases[name] || '').indexOf(s.direct.origin +
                s.prefix + '/') === 0, name + ' ' + aliases[name]);
      assert.strictEqual(new URL(aliases[name]).pathname,
                         new URL(doc[name]).pathname, name);
    });
    assert.ok(String(doc.token_endpoint).indexOf(PUBLIC) === 0,
              doc.token_endpoint);
    assert.strictEqual(doc.issuer, PUBLIC + s.prefix);
  });
  log.debug('Leaving discovery().');
  return doc;
}

async function authzen(s) {
  log.debug('Entering authzen().');
  log.info('=== C. AuthZEN ===');
  await K.set(s.realm, 'authzen.batchEnabled', true);
  await K.set(s.realm, 'authzen.searchEnabled', true);
  const endpoints = ['access_evaluation_endpoint',
    'access_evaluations_endpoint', 'search_subject_endpoint',
    'search_resource_endpoint', 'search_action_endpoint'];
  for (const mode of ['mtls', 'mtls+bearer', 'bearer']) {
    await K.set(s.realm, 'authzen.callerAuthentication', mode);
    const doc = await atPublic(s, 'GET',
                               '/.well-known/authzen-configuration');
    const where = (mode === 'bearer' ? PUBLIC : s.direct.origin) + s.prefix +
      '/access/v1/';
    check('C. ' + mode + ': every decision endpoint is on the ' +
          (mode === 'bearer' ? 'public' : 'direct') + ' name, the ' +
          'decision point public', function () {
      assert.strictEqual(doc.status, HttpStatus.OK, doc.text.slice(0, 300));
      endpoints.forEach(function (name) {
        assert.ok(String(doc.json[name] || '').indexOf(where) === 0,
                  name + ' ' + doc.json[name]);
      });
      assert.ok(String(doc.json.policy_decision_point).indexOf(PUBLIC) === 0,
                doc.json.policy_decision_point);
    });
  }
  log.debug('Leaving authzen().');
}

async function tokens(s, meta) {
  log.debug('Entering tokens().');
  log.info('=== D. tokens at the alias and on the public name ===');
  const who = 'mdp-' + K.STAMP;
  const password = 'correct horse battery ' + K.STAMP;
  await K.person(s.realm, who, password);
  const bound = 'mdn-bound-' + K.STAMP;
  await K.ok(s.rb + '/admin-api/applications/create', { identifier: bound,
    protocols: ['oauth2'], fields: { oauthClientId: bound,
      oauthTokenEndpointAuthMethod: 'none',
      oauthTlsClientCertificateBoundAccessTokens: 'TRUE' } },
    'created ' + bound);
  const issued = await atDirect(s, 'POST', '/oauth2/token', {
    tls: s.tls, form: { grant_type: 'password', client_id: bound,
                        username: who, password: password,
                        scope: 'openid' } });
  const access = (issued.json && issued.json.access_token) || '';
  check('D1. a token from the alias endpoint, with a certificate, is bound ' +
        'and carries the public iss', function () {
    assert.strictEqual(issued.status, HttpStatus.OK, issued.text.slice(0, 300));
    const claims = claimsOf(access);
    assert.strictEqual(claims.iss, PUBLIC + s.prefix);
    assert.ok(claims.cnf && claims.cnf['x5t#S256'], JSON.stringify(claims));
  });
  const coded = await K.coded(s.realm, 'STS-OAUTH-0091', function () {
    return atPublic(s, 'GET', '/oauth2/userinfo',
                    { headers: { authorization: 'Bearer ' + access } });
  });
  check('D2. UserInfo on the public name, which sees no certificate, ' +
        'refuses the bound token: 401 invalid_token, STS-OAUTH-0091',
        function () {
    assert.strictEqual(coded.answer.status, HttpStatus.UNAUTHORIZED,
                       coded.answer.text.slice(0, 300));
    assert.ok(/invalid_token/.test(coded.answer.wwwAuthenticate),
              coded.answer.wwwAuthenticate);
    assert.ok(coded.rose > 0, 'no STS-OAUTH-0091 row');
  });
  const answered = await atDirect(s, 'GET', '/oauth2/userinfo', {
    tls: s.tls, headers: { authorization: 'Bearer ' + access } });
  const introspected = await atPublic(s, 'POST', '/oauth2/introspect',
                                      { form: { token: access } });
  check('D3. the UserInfo alias, with the certificate, answers it, and ' +
        'introspection on the public name carries its cnf for a resource ' +
        'server to refuse it by', function () {
    assert.strictEqual(answered.status, HttpStatus.OK, answered.text.slice(0,
      300));
    assert.strictEqual(introspected.status, HttpStatus.OK,
                       introspected.text.slice(0, 300));
    assert.ok((introspected.json.cnf || {})['x5t#S256'],
              introspected.text.slice(0, 300));
  });
  const jwtClient = 'mdn-jwt-' + K.STAMP;
  const key = K.keyPair('ES256', 'k1');
  await K.ok(s.rb + '/admin-api/applications/create', {
    identifier: jwtClient, protocols: ['oauth2'],
    fields: { oauthClientId: jwtClient,
              oauthTokenEndpointAuthMethod: 'private_key_jwt',
              oauthJwks: JSON.stringify({ keys: [key.jwk] }) } },
    'created ' + jwtClient);
  const now = Math.floor(Date.now() / 1000);
  // THE ISSUER AS `aud` (docs/v1.2.0/cdn.md): it names this authorization
  // server whichever of its two names the assertion is sent to.
  const assertion = K.jws('ES256', { kid: 'k1', typ: 'JWT' }, {
    iss: jwtClient, sub: jwtClient, aud: meta.issuer,
    jti: nodeCrypto.randomUUID(), iat: now, exp: now + 120 }, key);
  const pkj = await atPublic(s, 'POST', '/oauth2/token', { form: {
    grant_type: 'client_credentials', client_id: jwtClient,
    client_assertion_type:
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: assertion } });
  check('D4. private_key_jwt, the issuer as aud, still works at the public ' +
        'token endpoint, which sees no certificate', function () {
    assert.strictEqual(pkj.status, HttpStatus.OK, pkj.text.slice(0, 300));
    assert.strictEqual(claimsOf(pkj.json.access_token).iss,
                       PUBLIC + s.prefix);
  });
  log.debug('Leaving tokens().');
}

async function shell(s) {
  log.debug('Entering shell().');
  log.info('=== E. the shell, the pending view and GET /tls/sign-in ===');
  const login = await atPublic(s, 'GET', '/authn/login');
  const cookie = cookieOf(login, '');
  check('E1. the sign-in shell sets a host-only session cookie',
        function () {
    assert.strictEqual(login.status, HttpStatus.OK, login.text.slice(0, 300));
    const session = login.setCookies.filter(function (one) {
      return /sts_session=/.test(String(one));
    });
    assert.ok(session.length === 1, login.setCookies.join(' | '));
    assert.ok(!/;\s*Domain=/i.test(session[0]), session[0]);
  });
  const pendingOff = await atPublic(s, 'GET', '/authn-api/pending',
                                    { headers: { cookie: cookie } });
  check('E2. no navigation token until the handoff is on', function () {
    assert.strictEqual(pendingOff.status, HttpStatus.OK,
                       pendingOff.text.slice(0, 300));
    assert.ok(!pendingOff.json.navigationToken);
  });
  await K.set(s.realm, 'certSignIn.handoff', true);
  const pendingBare = await atPublic(s, 'GET', '/authn-api/pending');
  const pendingOn = await atPublic(s, 'GET', '/authn-api/pending',
                                   { headers: { cookie: cookie } });
  check('E3. with it on the view offers a navigation token, no-store, and ' +
        'only to a browser holding a session to bind it to', function () {
    assert.strictEqual(pendingOn.status, HttpStatus.OK, pendingOn.text.slice(0,
      300));
    assert.equal(typeof pendingOn.json.navigationToken, 'string');
    assert.ok(/no-store/i.test(pendingOn.cache), pendingOn.cache);
    assert.ok(String(pendingOn.json.signInAction).indexOf(s.direct.origin +
              s.prefix + '/tls/sign-in') === 0, pendingOn.json.signInAction);
    assert.ok(!(pendingBare.json && pendingBare.json.navigationToken),
              pendingBare.text.slice(0, 300));
  });
  const documentNav = await atPublic(s, 'GET', '/tls/sign-in', { headers: {
    'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate' } });
  check('E4. a document navigation with no certificate goes to the pinned ' +
        'screen with an empty query and fragment', function () {
    assert.strictEqual(documentNav.status, HttpStatus.SEE_OTHER,
                       documentNav.text.slice(0, 300));
    const loc = new URL(documentNav.location);
    assert.strictEqual(loc.origin, PUBLIC);
    assert.strictEqual(loc.pathname, s.prefix + '/authn/login');
    assert.strictEqual(loc.search + loc.hash, '');
  });
  const program = await atPublic(s, 'GET', '/tls/sign-in');
  check('E5. a program is told the direct sign-in and no navigation token',
        function () {
    assert.strictEqual(program.status, HttpStatus.OK, program.text.slice(0,
      300));
    assert.strictEqual(program.json.mtls_sign_in,
                       s.direct.origin + s.prefix + '/tls/sign-in');
    assert.ok(!('navigationToken' in program.json));
  });
  const dead = await atDirect(s, 'POST', '/tls/sign-in',
                              { form: { navigationToken: 'not-a-token' } });
  check('E6. a dead navigation token is 400, the code not in the body',
        function () {
    assert.strictEqual(dead.status, HttpStatus.BAD_REQUEST, dead.text.slice(0,
      300));
    assert.ok(!/STS-[A-Z]+-\d{4}/.test(dead.text), dead.text);
  });
  log.debug('Leaving shell().');
}

async function flowA(s) {
  log.debug('Entering flowA().');
  log.info('=== F. Flow A: the cross-host handoff and its proof ===');
  const client = 'mdn-a-' + K.STAMP;
  await K.app(s.realm, client, { oauthClientId: [client],
    oauthRedirectUri: [RP + '/cb'], oauthTokenEndpointAuthMethod: 'none',
    oauthGrantType: ['authorization_code'], oauthAllowedScope: ['openid'] });
  const pkce = K.pkce();
  const started = await atPublic(s, 'GET', '/oauth2/authorize?' +
    new URLSearchParams({ response_type: 'code', client_id: client,
      redirect_uri: RP + '/cb', scope: 'openid', state: 's1', nonce: 'n1',
      code_challenge: pkce.challenge, code_challenge_method: 'S256' })
      .toString());
  const pendingId = authnSignin.pendingIdOf(started.location);
  const at = new URL(started.location, K.base);
  const shellAnswer = await call('GET', K.base + at.pathname + at.search);
  const cookie = cookieOf(shellAnswer, '');
  const view = await atPublic(s, 'GET', '/authn-api/pending/' +
    encodeURIComponent(pendingId), { headers: { cookie: cookie } });
  const offer = (view.json && view.json.view &&
                 view.json.view.certificate) || {};
  check('F1. the screen offers a cross-host action on the direct name and ' +
        'a proof, never cached', function () {
    assert.strictEqual(view.status, HttpStatus.OK, view.text.slice(0, 300));
    assert.ok(String(offer.handoffAction || '').indexOf(s.direct.origin +
              s.prefix + '/authn/certificate/continue?h=') === 0,
              JSON.stringify(offer));
    assert.ok(offer.proof, JSON.stringify(offer));
    assert.ok(/no-store/i.test(view.cache), view.cache);
  });
  const action = new URL(offer.handoffAction);
  const wrong = await atDirect(s, 'POST', '/authn/certificate/continue' +
    action.search, { tls: s.tls, form: { proof: 'not-the-proof' } });
  const right = await atDirect(s, 'POST', '/authn/certificate/continue' +
    action.search, { tls: s.tls, form: { proof: offer.proof } });
  check('F2. a wrong proof is refused and burns nothing; the right one, ' +
        'with the certificate, goes back to the pinned screen with certcont',
        function () {
    assert.strictEqual(wrong.status, HttpStatus.BAD_REQUEST, wrong.text.slice(0,
      300));
    assert.strictEqual(right.status, HttpStatus.SEE_OTHER, right.text.slice(0,
      300));
    const loc = new URL(right.location);
    assert.strictEqual(loc.origin, PUBLIC);
    assert.ok(/certcont=/.test(loc.hash) && /[#&]h=/.test(loc.hash),
              right.location);
  });
  const fragment = new URLSearchParams(new URL(right.location).hash
    .replace(/^#/, ''));
  const acceptA = function () {
    return atPublic(s, 'POST', '/authn/certificate/accept?h=' +
      encodeURIComponent(fragment.get('h')),
      { json: { continuation: fragment.get('certcont') },
        headers: { cookie: cookie, origin: PUBLIC,
                   'x-csrf-token': view.json.csrf } });
  };
  const accepted = await acceptA();
  const again = await acceptA();
  check('F3. the accept on the public name completes the sign-in, once',
        function () {
    assert.ok(accepted.status === HttpStatus.OK || accepted
      .status === HttpStatus.SEE_OTHER,
              accepted.status + ' ' + accepted.text.slice(0, 300));
    assert.ok(refused(again), again.status + ' ' + again.text.slice(0, 300));
  });
  log.debug('Leaving flowA().');
}

// A browser on the public name with a session and its pending view.
async function arrival(s) {
  log.debug('Entering arrival().');
  const login = await atPublic(s, 'GET', '/authn/login');
  const cookie = cookieOf(login, '');
  const pending = await atPublic(s, 'GET', '/authn-api/pending',
                                 { headers: { cookie: cookie } });
  log.debug('Leaving arrival().');
  return { cookie: cookie, csrf: (pending.json && pending.json.csrf) || '',
           token: (pending.json && pending.json.navigationToken) || '' };
}

async function flowB(s) {
  log.debug('Entering flowB().');
  log.info('=== G. Flow B: a transfer belongs to its arrival browser ===');
  const a = await arrival(s);
  const victim = await arrival(s);
  const posted = await atDirect(s, 'POST', '/tls/sign-in', {
    tls: s.tls, form: { navigationToken: a.token } });
  check('G1. the navigation token and a certificate on the direct name are ' +
        'a transfer back to the pinned screen', function () {
    assert.ok(a.token, 'no navigation token');
    assert.strictEqual(posted.status, HttpStatus.SEE_OTHER, posted.text.slice(0,
      300));
    assert.ok(/certxfer=/.test(posted.location), posted.location);
    assert.strictEqual(new URL(posted.location).origin, PUBLIC);
  });
  const fragment = new URLSearchParams(new URL(posted.location).hash
    .replace(/^#/, ''));
  const h = encodeURIComponent(fragment.get('h'));
  const as = function (who) {
    return { json: { continuation: fragment.get('certxfer') },
             headers: { cookie: who.cookie, origin: PUBLIC,
                        'x-csrf-token': who.csrf } };
  };
  const named = await K.coded(s.realm, 'STS-TLS-0098', function () {
    return atPublic(s, 'POST', '/authn/certificate/holder?h=' + h,
                    as(victim));
  });
  const stolen = await K.coded(s.realm, 'STS-TLS-0098', function () {
    return atPublic(s, 'POST', '/authn/certificate/accept?h=' + h,
                    as(victim));
  });
  check('G2. the link in another browser names nobody and signs nobody ' +
        'in: 403, STS-TLS-0098, the login CSRF refused', function () {
    assert.strictEqual(named.answer.status, HttpStatus.FORBIDDEN,
                       named.answer.text.slice(0, 300));
    assert.strictEqual(stolen.answer.status, HttpStatus.FORBIDDEN,
                       stolen.answer.text.slice(0, 300));
    assert.ok(!startsSession(stolen.answer),
              JSON.stringify(stolen.answer.setCookies));
    assert.ok(named.rose > 0 && stolen.rose > 0, 'no STS-TLS-0098 rows');
  });
  // **ASKED AGAIN WHILE THE ROW HAS NOT ARRIVED (develop run 48362528549).**
  // The transfer row is written by the request on the DIRECT name and read
  // by these two on the PUBLIC one. In cluster mode the balancer may send
  // them to the other node, which has the row only once the store's change
  // log brings it, a moment later; the read barrier covers a session's own
  // writes, and the direct name's request carried no public session. That
  // node answers 400 (STS-TLS-0095, no live continuation), which writes and
  // burns nothing, and G3 read 400 for its own browser. So each is asked
  // again for at most ten seconds while it answers 400, as
  // sts_cert_sign_in_profiles.js does for the same lag: a transfer its own
  // browser can never read or accept still fails.
  const converged = async function (path) {
    log.debug('Entering converged().');
    const deadline = Date.now() + 10000;
    let r = await atPublic(s, 'POST', path, as(a));
    while (r.status === HttpStatus.BAD_REQUEST && Date.now() < deadline) {
      await K.sleep(250);
      r = await atPublic(s, 'POST', path, as(a));
    }
    log.debug('Leaving converged(). ' + r.status);
    return r;
  };
  const holder = await converged('/authn/certificate/holder?h=' + h);
  const accepted = await converged('/authn/certificate/accept?h=' + h);
  const twice = await atPublic(s, 'POST', '/authn/certificate/accept?h=' + h,
                               as(a));
  check('G3. its own browser reads the holder and accepts it, once',
        function () {
    assert.strictEqual(holder.status, HttpStatus.OK, holder.text.slice(0, 300));
    assert.strictEqual(holder.json.name, s.alice);
    assert.strictEqual(accepted.status, HttpStatus.OK, accepted.text.slice(0,
      300));
    assert.ok(startsSession(accepted), JSON.stringify(accepted.setCookies));
    assert.ok(refused(twice), twice.status + ' ' + twice.text.slice(0, 300));
  });
  log.debug('Leaving flowB().');
}

async function unminted(s) {
  log.debug('Entering unminted().');
  log.info('=== H. continuations nobody minted ===');
  const b = await arrival(s);
  const id43 = 'a'.repeat(43);
  const id55 = 'b'.repeat(55);
  const missing = await atDirect(s, 'POST',
    '/authn/certificate/continue?h=' + id43, { form: {} });
  const stamped = await atDirect(s, 'POST',
    '/authn/certificate/continue?h=' + id55, { form: {} });
  const wrongOrigin = await atPublic(s, 'POST',
    '/authn/certificate/accept?h=' + id43, { json: { continuation: 'x' },
      headers: { cookie: b.cookie, origin: 'https://evil.example',
                 'x-csrf-token': b.csrf } });
  const unknown = await atPublic(s, 'POST',
    '/authn/certificate/holder?h=' + id43, { json: { continuation: 'x' },
      headers: { cookie: b.cookie, origin: PUBLIC,
                 'x-csrf-token': b.csrf } });
  check('H. no live handoff is 400, the wrong Origin 403, an unknown ' +
        'continuation 400, and no code in any body', function () {
    assert.strictEqual(missing.status, HttpStatus.BAD_REQUEST, missing.text
      .slice(0, 300));
    assert.strictEqual(stamped.status, HttpStatus.BAD_REQUEST, stamped.text
      .slice(0, 300));
    assert.strictEqual(wrongOrigin.status, HttpStatus.FORBIDDEN,
                       wrongOrigin.text.slice(0, 300));
    assert.strictEqual(unknown.status, HttpStatus.BAD_REQUEST, unknown.text
      .slice(0, 300));
    [missing, stamped, wrongOrigin, unknown].forEach(function (r) {
      assert.ok(!/STS-[A-Z]+-\d{4}/.test(r.text), r.text);
    });
  });
  log.debug('Leaving unminted().');
}

async function guarded() {
  log.debug('Entering guarded().');
  let failure = null;
  const s = {};
  try {
    await setUp(s);
    log.info('Direct name ' + s.direct.origin + ' for realm ' + s.realm +
             ' at ' + K.base);
    await serviceOnly(s);
    const meta = await discovery(s);
    await authzen(s);
    await tokens(s, meta);
    await shell(s);
    await flowA(s);
    await flowB(s);
    await unminted(s);
  } catch (e) {
    log.debug('Caught in guarded(): ' + ((e && e.message) || e));
    // Rethrown after the process settings and the anchor are put back.
    failure = e;
  }
  try {
    await putBack();
  } catch (e) {
    log.debug('Caught in guarded(), putting back: ' +
              ((e && e.message) || e));
    // A reset that failed is said; the verdict is the test's.
    log.warn('Could not put the process settings back: ' + e.message);
  }
  await anchors.settleAnchors(K.base, added, failure);
  if (!failure && s.realm) {
    // A PASSING JOB REMOVES ITS REALM; a failing one keeps it as the record
    // of what it did (tests/CLAUDE.md, 2026-11-18).
    const removed = await K.send(K.base + '/admin-api/realms/remove',
                                 { json: { id: s.realm } });
    log.info('removed the realm ' + s.realm + ' (' + removed.status + ')');
  }
  if (failure) {
    log.info('The realm ' + (s.realm || '(none)') + ' is kept.');
    throw failure;
  }
  log.debug('Leaving guarded().');
}

K.main(guarded, FLOOR);
