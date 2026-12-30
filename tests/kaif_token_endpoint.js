// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_token_endpoint.js
//
// ===========================================================================
// KAIF AT THE REAL ENDPOINTS, WHERE ANOTHER PROTOCOL OR ANOTHER MODE MEETS IT
// (#3625). `tests/kaif_exchange.js` has the decision and
// `protocol/sts_kaif_exchange.js` a real SVID, in development mode alone. Here
// the application answers over a socket, and the SVID's proof is given.
//
//   A  a grant with `openid` in it buys no ID Token, and an ID Token that came
//      from an exchange buys no grant
//   B  a Transaction Token from a KAIF token, under a pattern, ends with the
//      grant, as does its replacement
//   C  in product mode, with the client's authentication optional: a request
//      that names no client is answered, its token is active, and one that
//      names a client without its secret is refused
//   D  in product mode the delegation policy decides who may act where
// ===========================================================================

delete process.env.CONFIG_FILE;

const http = require('http');
const helpers = require('../common/helpers');
const config = require('../common/config');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'kaif_token_endpoint',
  level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'urn:ietf:params:oauth:token-type:';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const PATTERN = 'vault:*:*';
const KEY = 'vault:read:key';
const API = 'kaif-api';
const AT = world.RESOURCE;

const now = () => Math.floor(Date.now() / 1000);
const claimsOf = (token) => JSON.parse(Buffer.from(token.split('.')[1],
  'base64url'));

function post(place, path, body) {
  log.debug('Entering post(). ' + path);
  const text = new URLSearchParams(body).toString();
  const out = new Promise(function (resolve, reject) {
    const req = http.request({ host: '127.0.0.1', port: place.port,
      path: '/realm/' + place.realm + path, method: 'POST', headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(text) } }, function (res) {
      let said = '';
      res.on('data', function (part) { said += part; });
      res.on('end', function () {
        let json = {};
        try {
          json = JSON.parse(said);
        } catch (e) {
          log.debug('Caught in post(): ' + e.message);
          json = { raw: said.slice(0, 200) };
        }
        resolve({ status: res.statusCode, json: json });
      });
    });
    req.on('error', reject);
    req.end(text);
  });
  log.debug('Leaving post().');
  return out;
}

function field(k, client, attribute, value, mode) {
  log.debug('Entering field(). ' + attribute);
  world.must(k.applications.updateApplication(client,
    { attribute: attribute, mode: mode || 'add', value: value }), attribute);
  log.debug('Leaving field().');
}

function setting(k, proved, terms) {
  log.debug('Entering setting().');
  const w = world.ready(k, Object.assign({ scopes: [PATTERN, 'openid'] },
    terms || {}));
  const a = w.agent;
  a.spiffe = 'spiffe://kaif.example/agent/' + a.id;
  a.svid = 'svid.' + a.id + '.x';
  a.secret = 's3cret-' + a.id;
  proved[a.svid] = a;
  world.must(k.agents.act('issueCredential', { id: a.id, kind: 'spiffe',
    ref: a.spiffe }, 'the-admin'), 'a SPIFFE ID');
  field(k, a.client, 'oauthClientSecret', a.secret, 'set');
  field(k, a.client, 'oauthTokenEndpointAuthMethod', 'client_secret_post');
  field(k, a.client, 'appAllowedToDelegateTo', API);
  field(k, a.client, 'appDelegationSemantics', 'delegation');
  field(k, a.client, 'oauthGrantType', EXCHANGE);
  ['openid', KEY, PATTERN].forEach(function (one) {
    field(k, a.client, 'oauthAllowedScope', one);
  });
  log.debug('Leaving setting().');
  return w;
}

// The person's sign-on session, begun once.
function signedIn(w) {
  log.debug('Entering signedIn().');
  w.sid = w.sid || require('../authn/authn').startSession(
    { set: function () {}, req: null }, w.owner.name, ['pwd'], '1', 'Test',
    {}).id;
  log.debug('Leaving signedIn().');
  return w.sid;
}

async function idToken(place, w, over) {
  log.debug('Entering idToken().');
  const out = await helpers.signJwtAsOffLoop(Object.assign({
    iss: place.base, sub: helpers.subjectForName(w.owner.name),
    aud: w.agent.client, azp: w.agent.client, iat: now(), exp: now() + 300,
    jti: 'idt-' + Math.random(), sid: signedIn(w) },
  over || {}), 'RS256', undefined,
  { header: { typ: 'JWT' } });
  log.debug('Leaving idToken().');
  return out;
}

const own = (w) => ({ client_id: w.agent.client,
                      client_secret: w.agent.secret });

function provision(place, w, token, scope) {
  log.debug('Entering provision().');
  log.debug('Leaving provision().');
  return post(place, '/provision', Object.assign(own(w), { id_token: token,
    agent_id: w.agent.spiffe, scope: scope, ttl_seconds: 600 }));
}

function exchange(place, w, subject, over) {
  log.debug('Entering exchange().');
  const form = Object.assign(own(w), { grant_type: EXCHANGE,
    subject_token: subject, subject_token_type: TYPE + 'access_token',
    actor_token: w.agent.svid, actor_token_type: TYPE + 'jwt', scope: KEY,
    audience: AT }, over || {});
  Object.keys(form).forEach(function (name) {
    if (form[name] === null) {
      delete form[name];
    }
  });
  log.debug('Leaving exchange().');
  return post(place, '/oauth2/token', form);
}

async function granted(place, w, scope) {
  log.debug('Entering granted().');
  const r = await provision(place, w, await idToken(place, w), scope);
  if (r.status !== 200) {
    throw new Error('fixture: no grant: ' + JSON.stringify(r));
  }
  log.debug('Leaving granted().');
  return r.json.delegation_token;
}

const said = (r) => r.status + ' ' + (r.json.error || 'issued');

async function identity(t, k, place) {
  log.debug('Entering identity().');
  const OWN = place.base + '/resource';
  const w = setting(k, place.proved, { audiences: [AT, OWN],
                                       resources: [AT, OWN] });
  const r = await exchange(place, w, await granted(place, w, KEY +
    ' openid'), { scope: null, audience: OWN });
  t.equal(said(r), '200 issued', 'A. openid is in the grant',
    JSON.stringify(r.json));
  t.check(/openid/.test(r.json.scope) && r.json.id_token === undefined,
    'A. and no ID Token comes with the access token', r.json.scope);
  const from = await idToken(place, w, { sts_origin_clients:
    [{ client_id: 'elsewhere', at: Date.now() }] });
  t.equal(said(await provision(place, w, from, PATTERN)),
    '400 invalid_grant', 'A. an exchanged ID Token is not a sign-in');
  t.equal(said(await provision(place, w, await idToken(place, w,
    { sid: undefined }), PATTERN)), '400 invalid_grant',
  'A. nor one issued on no session');
  log.debug('Leaving identity().');
}

async function transaction(t, k, place) {
  log.debug('Entering transaction().');
  const w = setting(k, place.proved);
  const given = await granted(place, w, PATTERN);
  const at = (await exchange(place, w, given)).json.access_token;
  const TXN = TYPE + 'txn_token';
  const ask = (token, type) => post(place, '/oauth2/token', Object.assign(
    own(w), { grant_type: EXCHANGE, requested_token_type: TXN,
              subject_token: token, subject_token_type: TYPE + type,
              scope: KEY, audience: place.base }));
  const first = await ask(at, 'access_token');
  t.equal(said(first), '200 issued', 'B. a Transaction Token from a KAIF ' +
    'token, under a pattern', JSON.stringify(first.json));
  const txn = first.json.access_token;
  const again = await ask(txn, 'txn_token');
  t.equal(said(again), '200 issued', 'B. which is replaced',
    JSON.stringify(again.json));
  require('../common/admin_stats').revoke(claimsOf(given).jti);
  t.equal(said(await ask(at, 'access_token')), '400 invalid_request',
    'B. the grant revoked, no other is issued');
  t.equal(said(await ask(again.json.access_token || txn, 'txn_token')),
    '400 invalid_request', 'B. and none replaced');
  log.debug('Leaving transaction().');
}

async function product(t, k, place) {
  log.debug('Entering product().');
  // What a person delegates there is what an API declares, a pattern too.
  // A declared permission is an operation, so it has a class.
  const DECLARED = AT + '/';
  field(k, API, 'oauthAudience', DECLARED);
  field(k, API, 'oauthPermissionBaseUri', DECLARED, 'set');
  field(k, API, 'oauthPermission', KEY + '|One key');
  field(k, API, 'oauthPermission', PATTERN + '|Everything in the vault');
  world.must(config.setOverride('agents.operationClasses',
    'read=read,openid=read,' + KEY + '=read,' + PATTERN + '=read'),
  'classes');
  const ONE = DECLARED + 'vault:read:key';
  const w = setting(k, place.proved, { scopes: [DECLARED + PATTERN],
    audiences: [DECLARED], resources: [DECLARED] });
  field(k, w.agent.client, 'oauthDelegatedPermission', ONE);
  const given = await granted(place, w, ONE);
  world.must(config.setOverride('oauth2.kaifClientAuthentication',
    'optional'), 'optional');
  world.must(config.setOverride('global.mode', 'product'), 'product');
  const there = { scope: ONE, audience: DECLARED };
  const none = { client_id: null, client_secret: null, ...there };
  // As product has it, where nothing sets it: a client proves a key, and a
  // request that names none has none to prove.
  const STRICT = 'oauth2.requirePublicKeyClientAuthentication';
  world.must(config.setOverride(STRICT, 'true'), 'public keys');
  const bare = await exchange(place, w, given, none);
  t.equal(said(bare), '200 issued', 'C. no client named, in product',
    JSON.stringify(bare.json));
  const kept = await exchange(place, w, given, there);
  t.equal(kept.json.error, 'invalid_client',
    'C. a client that is named still proves one', said(kept));
  world.must(config.setOverride(STRICT, 'false'), 'secrets');
  const told = bare.json.access_token ? await post(place,
    '/oauth2/introspect', { client_id: API, client_secret: 'api-s3cret',
      token: bare.json.access_token }) : { json: {} };
  t.equal(told.json.active, true, 'C. and the API is told it is active',
    JSON.stringify(told.json));
  t.equal(said(await exchange(place, w, given, { client_secret: 'wrong',
    ...there })),
    '401 invalid_client', 'C. a client named with a wrong secret');
  t.equal(said(await exchange(place, w, given, { client_secret: null,
    ...there })),
    '401 invalid_client', 'C. or with none');
  const named = await exchange(place, w, given, there);
  t.equal(said(named), '200 issued',
    'D. an application that may delegate to the API',
    JSON.stringify(named.json));
  field(k, API, 'oauthRoleGatedPermission', KEY);
  t.equal(said(await exchange(place, w, given, there)),
    '400 invalid_scope', 'D. a permission a role gates is in no pattern');
  const wide = await granted(place, w, DECLARED + PATTERN);
  const all = { scope: DECLARED + PATTERN, audience: DECLARED };
  field(k, w.agent.client, 'oauthDelegatedPermission', all.scope);
  t.equal(said(await exchange(place, w, wide, all)), '400 invalid_scope',
    'D. nor is the pattern good while one inside it is gated');
  field(k, API, 'oauthRoleGatedPermission', KEY, 'remove');
  const open = await exchange(place, w, wide, all);
  t.equal(said(open), '200 issued', 'D. and it is once none is',
    JSON.stringify(open.json));
  const active = async function () {
    return (await post(place, '/oauth2/introspect', { client_id: API,
      client_secret: 'api-s3cret', token: open.json.access_token }))
      .json.active;
  };
  t.equal(await active(), true, 'D. its token is active');
  field(k, API, 'oauthRoleGatedPermission', KEY);
  t.equal(await active(), false, 'D. until one is gated');
  field(k, API, 'oauthRoleGatedPermission', KEY, 'remove');
  const NEVER = 'agents.neverOperations';
  world.must(config.setOverride(NEVER, KEY), 'never');
  t.equal([said(await exchange(place, w, given, there)),
    said(await exchange(place, w, wide, all))].join(),
  '400 invalid_grant,400 invalid_grant',
  'D. one barred by its short name is refused, and so is the pattern');
  world.must(config.setOverride(NEVER, ''), 'none');
  field(k, w.agent.client, 'appAllowedToDelegateTo', API, 'remove');
  t.equal(said(await exchange(place, w, given, there)),
    '400 invalid_target',
    'D. and one that may not');
  config.clearOverride('global.mode');
  world.must(config.setOverride('oauth2.kaifClientAuthentication',
    'required'), 'required');
  log.debug('Leaving product().');
}

async function run(t) {
  log.debug('Entering run().');
  require('../common/protocol_stack');
  const k = world.registers();
  const proof = require('../common/agent_proof');
  const was = { agentOf: proof.agentOf, svidAgent: proof.svidAgent };
  const proved = {};
  const server = http.createServer(require('../common/app'));
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const answer = async function (given) {
    const a = proved[typeof given === 'string' ? given : given.svid];
    return a ? { ok: true, agent: a.urn, host: a.host, hosts: [a.host],
      via: 'jwt-svid', credential: 'c', spiffeId: a.spiffe,
      expiresAt: now() + 3600 }
      : { ok: false, code: 'STS-AGENT-1035', sentence: '', errors: [] };
  };
  proof.agentOf = answer;
  proof.svidAgent = answer;
  try {
    await world.inRealm(k, 'kaift', async function (realm) {
      world.must(config.setOverride('oauth2.kaif', '00'), 'on');
      world.must(k.applications.createApplication({ identifier: API,
        protocols: ['oauth2'], fields: { oauthAudience: [AT],
          oauthClientId: [API], oauthClientSecret: ['api-s3cret'],
          oauthTokenEndpointAuthMethod: ['client_secret_post'] } }), API);
      const port = server.address().port;
      const place = { port: port, realm: realm.id, proved: proved,
        base: 'http://127.0.0.1:' + port + '/realm/' + realm.id };
      for (const part of [identity, transaction, product]) {
        await part(t, k, place);
      }
    });
  } finally {
    Object.assign(proof, was);
    server.close();
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'kaif_token_endpoint',
  describe: 'KAIF at the token endpoint: no ID Token, Transaction Tokens ' +
    'that end with the grant, and product mode',
  run: run
};
