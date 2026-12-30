// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_host_metrics.js
//
// ===========================================================================
// AN AGENT HOST'S SESSIONS AND THE AGENT METRICS (#3028, section 17), OVER
// HTTP. A gateway registers its agents over /admin-api with a token of its
// own, as a deployment's does.
//
//  1. A body and a refused secret open no session.
//  2. The host's client authenticates with a secret, with a signed
//     assertion, by the device grant, and with a certificate over mutual
//     TLS (in either mode), and each opens one. Another certificate, or
//     none, opens none.
//  3. Agents registered, at once, by the host: unique and present rise.
//  4. Terminated: present is back where it started, unique is not.
//  5. A known id that authenticates again is not another agent.
//  6. A client id, a person and another workload are not agents.
//  7. A second session counts its own, and the first keeps its figures.
//  8. Ended, a session keeps its figures, the realm its own, and the
//     host's token no longer works.
//  9. Reading the figures changes none and issues nothing, and what was
//     refused before them is refused after.
// 10. In the portal an owner, or a member of an owning group, configures the
//     host; an operator changes nothing; the last owner stays; a stranger
//     finds no host.
//
// `local: true`: the register and the page are ours. The realm is removed.
// ===========================================================================

const assert = require('assert');
const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_host_metrics',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agm' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const API = BASE + '/admin-api';
const ALICE = 'agm-alice-' + STAMP;
const BOB = 'agm-bob-' + STAMP;
const CARA = 'agm-cara-' + STAMP;
const DANA = 'agm-dana-' + STAMP;
const CREW = 'agm-crew-' + STAMP;
const PASSWORD = 'Agent-' + kit.stamp() + '-9a!B';
const GATEWAY = 'agm-gateway-' + STAMP;
const SIGNER = 'agm-signer-' + STAMP;
const DEVICE_APP = 'agm-device-' + STAMP;
const TLS_APP = 'agm-tls-' + STAMP;
const WORKER = 'agm-worker-' + STAMP;
// The application the signer's host moves to, letting go of the signer's.
const ELSEWHERE = 'agm-elsewhere-' + STAMP;
const PLAIN = 'agm-plain-' + STAMP;
const PLAIN_API = 'https://' + PLAIN + '.example.net';
const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ASSERTION = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
// Which scope is not this job's subject: one that every installation has.
const SCOPE = 'openid';
const AT_ONCE = 10;
const HOSTS = '/account-api/agent-hosts';
const OP_ROLES = 'An operator cannot change the roles.';
const LAST_OWNER = 'The last owner cannot be removed.';
// Another process's counts arrive with its change log.
const WAIT_MS = 15000;

const job = kit.counter(log);
const secrets = {};
const world = {};
const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

async function application(identifier, fields, grants) {
  log.debug('Entering application(). ' + identifier);
  secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
  await kit.admin(BASE, '/applications/create', { identifier: identifier,
    kind: 'oauth2-client', name: identifier, protocols: ['oauth2', 'oidc'],
    fields: Object.assign({ oauthClientId: [identifier],
      oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_basic',
      oauthGrantType: grants, oauthAllowedScope: [SCOPE] },
    fields || {}) });
  log.debug('Leaving application().');
}

// The host's own way into /admin-api: the permissions and the roles.
async function administers(client) {
  log.debug('Entering administers(). ' + client);
  for (const scope of ['read', 'write']) {
    await kit.admin(BASE, '/permissions/grant-permission', {
      client: client, permission: 'urn:sts:admin-api:admin:' + scope });
    await kit.admin(BASE, '/roles/add-member', {
      role: 'ADMIN_' + scope.toUpperCase(), kind: 'application',
      member: client });
  }
  log.debug('Leaving administers().');
}

function token(client, form, secret) {
  log.debug('Entering token(). ' + form.grant_type);
  log.debug('Leaving token().');
  return kit.call('POST', BASE + '/oauth2/token', new URLSearchParams(form), {
    Authorization: 'Basic ' + Buffer.from(client + ':' +
      (secret || secrets[client])).toString('base64') });
}

function forAdmin(more) {
  log.debug('Entering forAdmin().');
  log.debug('Leaving forAdmin().');
  return Object.assign({ grant_type: 'client_credentials',
    scope: 'admin:read admin:write', resource: API }, more || {});
}

function issued(r, what) {
  log.debug('Entering issued().');
  assert.ok(r.status === HttpStatus.OK && r.json.access_token,
    what + ': ' + r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving issued().');
  return r.json.access_token;
}

// One /admin-api act with the host's own token.
async function asHost(bearer, path, body) {
  log.debug('Entering asHost(). ' + path);
  const r = await kit.call('POST', API + path, body,
    { Authorization: 'Bearer ' + bearer });
  assert.ok(r.status === HttpStatus.OK && r.json.ok !== false,
    path + ': ' + r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving asHost().');
  return r.json;
}

async function figures() {
  log.debug('Entering figures().');
  const r = await kit.call('GET', API + '/metrics');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.ok(r.json.agents, 'the metrics name the agents');
  log.debug('Leaving figures().');
  return r.json.agents;
}

// The figures once `ready` accepts them, or as they last were.
async function until(ready) {
  log.debug('Entering until().');
  const end = Date.now() + WAIT_MS;
  let seen = await figures();
  while (!ready(seen) && Date.now() < end) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 250);
    });
    seen = await figures();
  }
  log.debug('Leaving until().');
  return seen;
}

function of(seen, host) {
  log.debug('Entering of().');
  log.debug('Leaving of().');
  return seen.hostSessions.rows.filter(function (row) {
    return row.host === host;
  });
}

function equal(got, wanted, what) {
  log.debug('Entering equal().');
  Object.keys(wanted).forEach(function (name) {
    assert.strictEqual(got[name], wanted[name], what + ', ' + name + ': ' +
      JSON.stringify(got));
  });
  log.debug('Leaving equal().');
}

async function hostOf(id) {
  log.debug('Entering hostOf().');
  const r = await kit.call('GET', API + '/agent-hosts?host=' + id);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving hostOf().');
  return r.json.host;
}

async function register(bearer, purpose) {
  log.debug('Entering register().');
  const made = await asHost(bearer, '/agents/create', { owner: ALICE,
    sponsor: BOB, purpose: purpose + ' ' + STAMP });
  log.debug('Leaving register().');
  return made.agent.id;
}

async function unopened() {
  log.debug('Entering unopened().');
  // What a request says about itself, with no evidence of it.
  const said = { agent_host: world.gateway.id, host: world.gateway.id,
    authenticated: 'true', session_id: 'mine', sessionId: 'mine' };
  // Development answers either with a token; neither is an authentication.
  await token(GATEWAY, forAdmin(said), 'not-the-secret');
  await kit.call('POST', BASE + '/oauth2/token',
    new URLSearchParams(forAdmin(Object.assign({ client_id: GATEWAY },
      said))));
  const host = await hostOf(world.gateway.id);
  job.check('1. a request that says the host is authenticated opens no ' +
    'session, with a wrong secret or with a client id alone',
    function () {
      equal(host, { live: 0, unique: 0 }, 'the host');
    });
  log.debug('Leaving unopened().');
}

async function opened() {
  log.debug('Entering opened().');
  world.first = issued(await token(GATEWAY, forAdmin()), 'the gateway');
  const seen = await until(function (now) {
    return of(now, world.gateway.id).length === 1;
  });
  const host = await hostOf(world.gateway.id);
  job.check('2. the host\'s client authenticates with its secret, and a ' +
    'session opens', function () {
    equal(host, { live: 1, unique: 1 }, 'the host');
    const row = of(seen, world.gateway.id)[0];
    equal(row, { live: true, how: 'client_secret_basic', registered: 0 },
      'the session');
    world.session = row.id;
  });
  log.debug('Leaving opened().');
}

async function registered() {
  log.debug('Entering registered().');
  world.before = await figures();
  const jobs = [];
  for (let i = 0; i < AT_ONCE; i += 1) {
    jobs.push(register(world.first, 'one ' + i));
  }
  world.ids = await Promise.all(jobs);
  const before = world.before;
  const seen = await until(function (now) {
    return now.registered === before.registered + AT_ONCE &&
      of(now, world.gateway.id)[0].unique === AT_ONCE;
  });
  world.registered = seen;
  job.check('3. agents registered at once: each is unique and present',
    function () {
      equal(seen, { registered: before.registered + AT_ONCE,
        unique: before.unique + AT_ONCE,
        present: before.present + AT_ONCE }, 'the realm');
      assert.ok(seen.peakPresent >= seen.present, JSON.stringify(seen));
      equal(of(seen, world.gateway.id)[0], { registered: AT_ONCE,
        unique: AT_ONCE, peakPresent: AT_ONCE }, 'the session');
    });
  log.debug('Leaving registered().');
}

async function terminated() {
  log.debug('Entering terminated().');
  await Promise.all(world.ids.map(function (id) {
    return asHost(world.first, '/agents/terminate', { id: id });
  }));
  const before = world.before;
  const seen = await until(function (now) {
    return now.destroyed === before.destroyed + AT_ONCE &&
      of(now, world.gateway.id)[0].destroyed === AT_ONCE;
  });
  job.check('4. terminated: present is back, and unique is up by the new ids',
    function () {
      equal(seen, { present: before.present,
        unique: before.unique + AT_ONCE,
        destroyed: before.destroyed + AT_ONCE }, 'the realm');
      assert.notStrictEqual(seen.present, seen.unique);
      equal(of(seen, world.gateway.id)[0], { destroyed: AT_ONCE,
        unique: AT_ONCE }, 'the session');
    });
  log.debug('Leaving terminated().');
}

async function known() {
  log.debug('Entering known().');
  await application(WORKER, {}, ['client_credentials', EXCHANGE]);
  world.worker = await kit.agent(BASE, ALICE, WORKER, 'worker ' + STAMP);
  await kit.host(BASE, world.alice, WORKER);
  const before = await until(function (now) {
    return now.registered === world.before.registered + AT_ONCE + 1;
  });
  const answers = await Promise.all(Array.from({ length: AT_ONCE },
    function () {
      return token(WORKER, { grant_type: 'client_credentials',
                             scope: SCOPE });
    }));
  answers.forEach(function (one) {
    issued(one, 'the agent\'s own token');
  });
  const seen = await until(function (now) {
    return now.tokensIssued === before.tokensIssued + AT_ONCE &&
      now.authenticated === before.authenticated + AT_ONCE;
  });
  job.check('5. a known agent authenticating again is no other agent, and ' +
    'each token is counted', function () {
    equal(seen, { unique: before.unique, present: before.present,
      registered: before.registered,
      tokensIssued: before.tokensIssued + AT_ONCE,
      authenticated: before.authenticated + AT_ONCE }, 'the realm');
  });
  log.debug('Leaving known().');
}

async function strangers() {
  log.debug('Entering strangers().');
  await application(PLAIN, { oauthAudience: [PLAIN_API] },
    ['client_credentials']);
  const before = await figures();
  issued(await token(PLAIN, { grant_type: 'client_credentials',
    scope: SCOPE }), 'an ordinary client');
  issued(await token(GATEWAY, { grant_type: 'client_credentials',
    scope: SCOPE }), 'the host\'s own token');
  await token(PLAIN, { grant_type: 'client_credentials', scope: SCOPE },
    'wrong');
  world.portal = await portalSignin.signInToThePortal(BASE, ALICE, log,
    { password: PASSWORD });
  const seen = await figures();
  job.check('6. a client id, a person and another workload are not agents',
    function () {
      const strip = function (one) {
        return Object.assign({}, one, { hostSessions: null });
      };
      assert.deepStrictEqual(strip(seen), strip(before));
    });
  log.debug('Leaving strangers().');
}

function assertion() {
  log.debug('Entering assertion().');
  const part = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  const now = Math.floor(Date.now() / 1000);
  const input = part({ alg: 'ES256', typ: 'JWT', kid: 'agm' }) + '.' +
    part({ iss: SIGNER, sub: SIGNER, aud: BASE, iat: now, exp: now + 60,
           jti: crypto.randomUUID() });
  const signature = crypto.sign('sha256', Buffer.from(input),
    { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
  log.debug('Leaving assertion().');
  return input + '.' + signature.toString('base64url');
}

async function mechanisms() {
  log.debug('Entering mechanisms().');
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
    { kid: 'agm', alg: 'ES256', use: 'sig' });
  await application(SIGNER, { oauthClientSecret: undefined,
    oauthTokenEndpointAuthMethod: 'private_key_jwt',
    oauthJwks: JSON.stringify({ keys: [jwk] }) }, ['client_credentials']);
  await administers(SIGNER);
  world.signer = await kit.host(BASE, world.alice, SIGNER);
  world.second = issued(await kit.call('POST', BASE + '/oauth2/token',
    new URLSearchParams(forAdmin({ client_id: SIGNER,
      client_assertion_type: ASSERTION, client_assertion: assertion() }))),
  'the signed assertion');

  await application(DEVICE_APP, { oauthClientSecret: undefined,
    oauthConfidential: 'FALSE', oauthTokenEndpointAuthMethod: 'none' },
  [DEVICE]);
  world.device = await kit.host(BASE, world.alice, DEVICE_APP);
  const post = function (path, form) {
    return kit.call('POST', BASE + path, new URLSearchParams(
      Object.assign({ client_id: DEVICE_APP }, form)));
  };
  const asked = await post('/oauth2/device_authorization',
    { scope: SCOPE });
  assert.strictEqual(asked.status, HttpStatus.OK, asked.text.slice(0, 300));
  const waiting = await post('/oauth2/token', { grant_type: DEVICE,
    device_code: asked.json.device_code });
  const early = await hostOf(world.device.id);
  const approved = await world.portal.act('/portal/device',
    { action: 'approve', user_code: asked.json.user_code });
  assert.strictEqual(approved.status, HttpStatus.OK,
    String(approved.text).slice(0, 300));
  // The wait the endpoint asked for between two polls.
  await new Promise(function (resolve) {
    setTimeout(resolve, (Number(asked.json.interval) || 5) * 1000 + 500);
  });
  issued(await post('/oauth2/token', { grant_type: DEVICE,
    device_code: asked.json.device_code }), 'the device grant');
  const seen = await until(function (now) {
    return of(now, world.signer.id).length === 1 &&
      of(now, world.device.id).length === 1;
  });
  job.check('2. so do a signed assertion and an approved device, and a ' +
    'device nobody approved does not', function () {
    assert.ok(waiting.status >= HttpStatus.BAD_REQUEST);
    equal(early, { live: 0, unique: 0 }, 'before the approval');
    equal(of(seen, world.signer.id)[0], { live: true,
      how: 'private_key_jwt' }, 'the assertion');
    equal(of(seen, world.device.id)[0], { live: true, how: 'device' },
      'the device');
  });
  log.debug('Leaving mechanisms().');
}

// A self-signed certificate and its key, made in a directory that is removed.
function certificate() {
  log.debug('Entering certificate().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agm-'));
  try {
    childProcess.execFileSync('openssl', ['req', '-x509', '-newkey', 'ec',
      '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2',
      '-subj', '/CN=' + TLS_APP, '-keyout', path.join(dir, 'k.pem'),
      '-out', path.join(dir, 'c.pem')], { stdio: 'pipe' });
    log.debug('Leaving certificate().');
    return { cert: fs.readFileSync(path.join(dir, 'c.pem'), 'utf8'),
             key: fs.readFileSync(path.join(dir, 'k.pem'), 'utf8') };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// A token request over a connection of its own, with `tls` or without.
function overTls(tls) {
  log.debug('Entering overTls(). ' + !!tls);
  const url = new URL(BASE + '/oauth2/token');
  const body = new URLSearchParams({ grant_type: 'client_credentials',
    client_id: TLS_APP, scope: SCOPE }).toString();
  log.debug('Leaving overTls().');
  return new Promise(function (resolve, reject) {
    const req = https.request(Object.assign({ method: 'POST',
      hostname: url.hostname, port: url.port || 443, path: url.pathname,
      servername: url.hostname, agent: false,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded',
                 'Content-Length': Buffer.byteLength(body) } }, tls || {}),
    function (res) {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', function (part) {
        text += part;
      });
      res.on('end', function () {
        resolve({ status: res.statusCode, text: text,
                  json: JSON.parse(text) });
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function mutualTls() {
  log.debug('Entering mutualTls().');
  const mine = certificate();
  const x509 = new crypto.X509Certificate(mine.cert);
  const jwk = Object.assign(x509.publicKey.export({ format: 'jwk' }),
    { kid: 'tls', x5c: [x509.raw.toString('base64')] });
  await application(TLS_APP, { oauthClientSecret: undefined,
    oauthTokenEndpointAuthMethod: 'self_signed_tls_client_auth',
    oauthJwks: JSON.stringify({ keys: [jwk] }) }, ['client_credentials']);
  const host = await kit.host(BASE, world.alice, TLS_APP);
  const others = [await overTls(certificate()), await overTls(null)];
  const before = await hostOf(host.id);
  issued(await overTls(mine), 'the certificate');
  const rows = await kit.hostSessions(BASE, host.id, function (seen) {
    return seen.length > 0;
  });
  job.check('2. so does a certificate over mutual TLS, and no other one',
    function () {
      others.forEach(function (one) {
        assert.ok(one.status >= HttpStatus.BAD_REQUEST &&
          !one.json.access_token, one.text.slice(0, 300));
      });
      equal(before, { live: 0, unique: 0 }, 'before the certificate');
      assert.strictEqual(rows.length, 1, JSON.stringify(rows));
      equal(rows[0], { live: true, how: 'self_signed_tls_client_auth' },
        'the session');
    });
  log.debug('Leaving mutualTls().');
}

async function second() {
  log.debug('Entering second().');
  const before = await figures();
  const id = await register(world.second, 'two');
  const agent = 'urn:uuid:' + id;
  await asHost(world.second, '/agents/activate', { id: id });
  const held = await asHost(world.second, '/agent-delegations/grant', {
    delegator: world.alice, delegate: agent, sponsor: world.bob,
    scopes: [SCOPE], heldScopes: [SCOPE],
    operations: ['read'], approval: 'none',
    audiences: [PLAIN_API],
    expiresAt: '2099-01-01T00:00:00Z' });
  await asHost(world.second, '/agent-delegations/revoke',
    { id: held.relationship.id });
  const seen = await until(function (now) {
    return now.delegationsRevoked === before.delegationsRevoked + 1 &&
      of(now, world.signer.id)[0].registered === 1;
  });
  const first = of(seen, world.gateway.id).filter(function (row) {
    return row.id === world.session;
  })[0];
  job.check('7. a second session counts its own agents, and the first keeps ' +
    'its figures', function () {
    equal(of(seen, world.signer.id)[0], { registered: 1, unique: 1,
      delegationsRecorded: 1, delegationsRevoked: 1, destroyed: 0 },
    'the second');
    equal(first, { registered: AT_ONCE, unique: AT_ONCE,
      destroyed: AT_ONCE }, 'the first');
    equal(seen, { unique: before.unique + 1, present: before.present + 1,
      delegationsRecorded: before.delegationsRecorded + 1 }, 'the realm');
  });
  log.debug('Leaving second().');
}

// An execution session, begun and ended, and an access question.
async function acts() {
  log.debug('Entering acts().');
  const agent = 'urn:uuid:' + await register(world.second, 'three');
  await kit.admin(BASE, '/agents/activate', { id: agent.slice(9) });
  const held = await kit.delegate(BASE, world.alice, agent, world.bob, {
    scopes: [SCOPE], heldScopes: [SCOPE],
    operations: ['read'], approval: 'none',
    audiences: [PLAIN_API] });
  // The enforcement point that asks, a client of its own.
  await kit.admin(BASE, '/permissions/grant-permission', { client: PLAIN,
    permission: 'urn:sts:authzen-api:authzen:evaluate' });
  const app = await kit.call('GET', API + '/applications?application=' +
    encodeURIComponent(PLAIN));
  await kit.admin(BASE, '/groups/add-member', { group: 'authzen-peps',
    member: app.json.dn || app.json.application.dn });
  const pep = issued(await token(PLAIN, { grant_type: 'client_credentials',
    scope: 'authzen:evaluate', resource: BASE + '/access/v1' }),
  'the enforcement point');
  const before = await figures();
  const one = await kit.openSession(BASE, agent, held.id, PLAIN_API);
  await kit.admin(BASE, '/agent-sessions/terminate', { id: one.id });
  const asked = await kit.call('POST', BASE + '/access/v1/evaluation', {
    subject: { type: 'agent', id: agent }, action: { name: 'erase' },
    resource: { type: 'record', id: 'agm-1' } },
  { Authorization: 'Bearer ' + pep });
  const seen = await until(function (now) {
    return now.sessionsEnded === before.sessionsEnded + 1 &&
      now.denies === before.denies + 1;
  });
  job.check('7. an execution session begun and ended, and an access ' +
    'question denied, are each counted once', function () {
    assert.strictEqual(asked.json.decision, false, asked.text.slice(0, 300));
    equal(seen, { sessionsStarted: before.sessionsStarted + 1,
      sessionsEnded: before.sessionsEnded + 1, denies: before.denies + 1,
      permits: before.permits, unique: before.unique }, 'the realm');
  });
  log.debug('Leaving acts().');
}

async function ended() {
  log.debug('Entering ended().');
  const before = await figures();
  const answer = await kit.admin(BASE, '/agent-hosts/end-session', {
    host: world.gateway.id, sessionId: world.session });
  const after = await until(function (now) {
    return of(now, world.gateway.id).some(function (row) {
      return row.id === world.session && !row.live;
    });
  });
  const reused = await kit.call('GET', API + '/agents', undefined,
    { Authorization: 'Bearer ' + world.first });
  const again = await kit.call('POST', API + '/agent-hosts/end-session', {
    host: world.gateway.id, sessionId: world.session });
  job.check('8. ended, neither its figures nor the realm\'s are lost',
    function () {
      assert.strictEqual(answer.session.live, false);
      const row = of(after, world.gateway.id).filter(function (one) {
        return one.id === world.session;
      })[0];
      equal(row, { live: false, registered: AT_ONCE, unique: AT_ONCE,
        destroyed: AT_ONCE }, 'the session');
      assert.ok(row.endedAt, JSON.stringify(row));
      equal(after, { unique: before.unique, registered: before.registered,
        destroyed: before.destroyed }, 'the realm');
    });
  job.check('8. and the token it rested on is refused', function () {
    assert.strictEqual(reused.status, HttpStatus.UNAUTHORIZED,
      reused.text.slice(0, 300));
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST);
  });
  log.debug('Leaving ended().');
}

async function powerless() {
  log.debug('Entering powerless().');
  // No delegation from her to the worker, so nothing is ever issued.
  const ask = function () {
    return token(WORKER, { grant_type: EXCHANGE,
      subject_token: world.portal.token || 'none',
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      scope: SCOPE });
  };
  const start = await figures();
  const first = await ask();
  const refused = await until(function (now) {
    return now.tokensRefused === start.tokensRefused + 1;
  });
  const read = await kit.call('GET', API + '/metrics');
  const once = await figures();
  const twice = await figures();
  const later = await ask();
  const page = await kit.call('GET', BASE + '/admin/metrics');
  const anonymous = await kit.call('GET', API + '/metrics', undefined,
    { Authorization: 'none' });
  job.check('9. a refusal is counted as one', function () {
    equal(refused, { tokensRefused: start.tokensRefused + 1,
      tokensIssued: start.tokensIssued }, 'the realm');
  });
  job.check('9. the figures issue nothing, and change no answer',
    function () {
      assert.ok(!/eyJ[\w-]+\.[\w-]+\./.test(read.text));
      assert.ok(!/"(access_token|refresh|refresh_token|grant|tokens)":/
        .test(JSON.stringify(read.json.agents)),
      JSON.stringify(read.json.agents));
      assert.deepStrictEqual(twice, once);
      [first, later].forEach(function (one) {
        assert.ok(one.status >= HttpStatus.BAD_REQUEST &&
          !one.json.access_token, one.text.slice(0, 300));
      });
      assert.strictEqual(later.json.error, first.json.error);
      assert.strictEqual(page.status, HttpStatus.OK);
      assert.notStrictEqual(anonymous.status, HttpStatus.OK);
    });
  log.debug('Leaving powerless().');
}

function portalOf(username) {
  log.debug('Entering portalOf(). ' + username);
  log.debug('Leaving portalOf().');
  return portalSignin.signInToThePortal(BASE, username, log,
    { password: PASSWORD });
}

async function inThePortal() {
  log.debug('Entering inThePortal().');
  const id = world.gateway.id;
  await kit.admin(BASE, '/groups/create', { group: CREW });
  await kit.admin(BASE, '/groups/add-member', { group: CREW, member: CARA });
  await kit.admin(BASE, '/agent-hosts/update', { host: id,
    owners: [ALICE, CREW], operators: [BOB], roles: ['gateway'] });
  const change = function (portal, body) {
    return portal.act('/portal/agent-hosts/host',
      Object.assign({ id: id }, body));
  };
  const bob = await portalOf(BOB);
  const tries = [await change(bob, { roles: ['reader'] }),
    await change(bob, { operators: [DANA] }),
    await change(bob, { owners: [BOB, ALICE] })];
  const kept = await hostOf(id);
  job.check('10. an operator changes neither roles, operators nor owners',
    function () {
      tries.forEach(function (one) {
        assert.strictEqual(one.status, HttpStatus.FORBIDDEN,
          one.text.slice(0, 300));
        assert.ok(one.text.indexOf('STS-') < 0, one.text);
      });
      assert.deepStrictEqual(tries[0].json.errors, [OP_ROLES]);
      assert.deepStrictEqual(kept.roles, ['gateway']);
      assert.strictEqual(kept.operators.length, 1);
      assert.strictEqual(kept.owners.length, 2);
    });
  const cara = await portalOf(CARA);
  const byGroup = await change(cara, { roles: ['reader'] });
  job.check('10. a member of an owning group configures it', function () {
    assert.strictEqual(byGroup.status, HttpStatus.OK,
      byGroup.text.slice(0, 300));
    assert.deepStrictEqual(byGroup.json.view.host.roles, ['reader']);
  });
  const named = await change(world.portal, { operators: [DANA] });
  const nobody = await change(world.portal,
    { operators: ['nobody-' + STAMP] });
  const alone = await change(world.portal, { owners: [ALICE] });
  const none = await change(world.portal, { owners: [] });
  const last = await hostOf(id);
  const changedBy = function (all) {
    return all.filter(function (row) {
      return row.action === 'agent.host.updated';
    }).map(function (row) {
      return row.actor;
    });
  };
  const trail = await kit.auditRows(BASE, 'per=500&q=' +
    encodeURIComponent(id), function (all) {
    return [ALICE, CARA].every(function (who) {
      return changedBy(all).indexOf(who) >= 0;
    });
  });
  job.check('10. each change is in the audit log, under who made it',
    function () {
      const by = changedBy(trail.rows);
      assert.ok(by.indexOf(ALICE) >= 0 && by.indexOf(CARA) >= 0 &&
        by.indexOf(BOB) < 0, JSON.stringify(by));
    });
  job.check('10. an owner names an operator the directory holds, and no ' +
    'other', function () {
    assert.strictEqual(named.status, HttpStatus.OK, named.text.slice(0, 300));
    assert.deepStrictEqual(last.operators.map(function (dn) {
      return dn.toLowerCase();
    }), [world.dana.toLowerCase()]);
    assert.strictEqual(nobody.status, HttpStatus.BAD_REQUEST,
      nobody.text.slice(0, 300));
  });
  job.check('10. and cannot leave it with only themselves, or with nobody',
    function () {
      assert.strictEqual(alone.status, HttpStatus.FORBIDDEN,
        alone.text.slice(0, 300));
      assert.strictEqual(none.status, HttpStatus.FORBIDDEN);
      assert.deepStrictEqual(none.json.errors, [LAST_OWNER]);
      assert.strictEqual(last.owners.length, 2);
    });
  await kit.admin(BASE, '/agent-hosts/update', { host: id,
    operators: [BOB] });
  const dana = await portalOf(DANA);
  const listed = await dana.api('GET', HOSTS);
  const read = await dana.api('GET', HOSTS + '/host?id=' + id);
  const wrote = await change(dana, { roles: ['mine'] });
  job.check('10. a stranger finds no host', function () {
    assert.ok(listed.text.indexOf(id) < 0, listed.text.slice(0, 300));
    assert.strictEqual(read.status, HttpStatus.NOT_FOUND);
    assert.strictEqual(wrote.status, HttpStatus.NOT_FOUND);
  });
  const taken = await kit.call('POST', API + '/agent-hosts/create', {
    displayName: 'another', owners: [ALICE], clientId: GATEWAY });
  job.check('10. a second host cannot take the first one\'s client',
    function () {
      assert.strictEqual(taken.status, HttpStatus.BAD_REQUEST,
        taken.text.slice(0, 300));
    });
  // Let go of in one act and deleted in the next: each is answered, and the
  // client may be named again at once. A host names an application always
  // (#3521), so it lets go of one by naming another.
  await kit.admin(BASE, '/agent-hosts/update', { host: world.signer.id,
    application: await kit.hostApplication(BASE, ELSEWHERE),
    clientId: '' });
  const moved = await kit.host(BASE, world.alice, SIGNER);
  await kit.admin(BASE, '/agent-hosts/delete', { host: moved.id });
  const again = await kit.host(BASE, world.alice, SIGNER);
  job.check('10. and can once that host lets go of it, or is deleted',
    function () {
      assert.ok(again.id && again.id !== moved.id &&
        moved.id !== world.signer.id, JSON.stringify([moved, again]));
    });
  log.debug('Leaving inThePortal().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent host metrics (#3028)',
    overrides: { 'mail.transport': 'off',
      'oauth2.deviceAuthorization': true,
      'authzen.callerAuthentication': 'bearer' } });
  await kit.classify(BASE);
  for (const who of [ALICE, BOB, CARA, DANA]) {
    await registry.ensurePerson(BASE, who, PASSWORD);
  }
  world.alice = await kit.personDn(BASE, ALICE);
  world.bob = await kit.personDn(BASE, BOB);
  world.dana = await kit.personDn(BASE, DANA);
  await application(GATEWAY, {}, ['client_credentials']);
  await administers(GATEWAY);
  world.gateway = await kit.host(BASE, world.alice, GATEWAY);
  await unopened();
  await opened();
  await registered();
  await terminated();
  await known();
  await strangers();
  await mechanisms();
  await mutualTls();
  await second();
  await acts();
  await ended();
  await powerless();
  await inThePortal();
  assert.strictEqual(job.checks, 22, job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
