// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_cross_domain_agents.js
//
// ===========================================================================
// AN AGENT'S WORK ACROSS THREE TRUST DOMAINS (#3513), OVER HTTP.
//
// Three realms, each with its own keys, people, clients and policy. The first
// signs a person in and issues identity assertions. The second and the third
// each trust the first's issuer, and redeem them for tokens of their own. No
// realm is told anything about another except its issuer and its keys' address.
//
// 1. The person's agent signs them in, gets an assertion bound to its key that
//    names both, and redeems it. The second realm's token names both.
// 2. Refused: another key, a replay, another audience, an actor with no
//    delegation, an actor that does not verify and an issuer nobody trusts.
// 3. The first realm narrows, the second narrows further, and either alone
//    can refuse.
// 4. The API that was called holds the second realm's token and nothing of the
//    first's. It is attested, and continues to the third realm with the chain
//    whole and nothing wider.
// 5. A sign-in that is too old gets RFC 9470's error, and a new one is enough.
// 6. A revoked delegation stops the next assertion. Ending the work stops the
//    next step.
// 7. The audit rows of both realms join on the assertion's `jti`.
// 8. With the key required, a request without one is refused. With the
//    requirement off it is issued one.
// 9. A client asks whether an issuer would be accepted, about itself only,
//    and a registration that names the ID-JAG profile names its grants.
//
// What a partner's signal ends is `tests/identity_assertion_withdrawal.js`.
//
// `local: true`. The realms are removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const chain = require('./token_exchange_chain_kit.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_cross_domain_agents',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const job = kit.counter(log);
const { TYPE, EXCHANGE, claimsOf } = exchanges;
const ID_JAG = TYPE + 'id-jag';
const CONTINUATION = TYPE + 'identity-continuation';
const TOKEN = '/oauth2/token';
const SERVER = 'apis';
const LINK = 'home';

function refused(error, status) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === (status || HttpStatus.BAD_REQUEST) &&
      r.json.error === error && !r.json.access_token;
  };
}

function scopesOf(claims) {
  log.debug('Entering scopesOf().');
  log.debug('Leaving scopesOf().');
  return String(claims.scope || '').split(' ').filter(Boolean).sort();
}

async function realm(letter, overrides) {
  log.debug('Entering realm(). ' + letter);
  const id = ('cd' + letter + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
  const base = ROOT + '/realm/' + id;
  await kit.admin(ROOT, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'cross-domain agents (#3513)',
    overrides: Object.assign({ 'mail.transport': 'off',
      'oauth2.actorProfile': '00', 'oauth2.identityContinuation': '02' },
    overrides) });
  const world = await exchanges.world(base, ['notes']);
  const about = await kit.call('GET', base +
    '/.well-known/oauth-authorization-server');
  // Given to a partner by hand: a service on a test certificate would not be
  // believed at its address.
  const keys = await kit.call('GET', about.json.jwks_uri);
  log.debug('Leaving realm().');
  return { id: id, base: base, world: world, issuer: about.json.issuer,
           metadata: about.json, keys: { keys: keys.json.keys.filter(
             function (one) {
               return one.use !== 'enc' && one.kty !== 'AKP';
             }) } };
}

// The authorization server of a realm's API, before it trusts anybody.
async function apiServer(at) {
  log.debug('Entering apiServer(). ' + at.id);
  await kit.admin(at.base, '/authorization-servers/create',
    { id: SERVER, label: 'The API\'s server' });
  at.server = { issuer: at.issuer + '/' + SERVER };
  log.debug('Leaving apiServer().');
}

// The API's realm: its own authorization server for that API, which trusts
// the first realm's issuer. The person is known there by a link.
async function resourceSide(at, home, subject, agentName, continuation) {
  log.debug('Entering resourceSide(). ' + at.id);
  const w = at.world;
  at.agent = await w.agent(agentName);
  await kit.admin(at.base, '/federation/create', { id: LINK,
    role: 'service-provider', protocol: 'oidc', peer: home.issuer });
  await kit.admin(at.base, '/agent-platforms/register', { name: 'Home',
    profile: 'id-jag', issuer: home.issuer,
    jwks: JSON.stringify(home.keys), federation: LINK,
    scopes: [w.scope, w.named('notes')], audiences: [w.audience] });
  await kit.admin(at.base, '/users/federation-link', { user: w.username,
    relationship: LINK, subject: subject });
  at.trust = function (policy, more) {
    log.debug('Entering trust().');
    log.debug('Leaving trust().');
    return kit.admin(at.base, '/authorization-servers/set', { id: SERVER,
      member: 'resource_authorization', value: Object.assign({
        issuers: [Object.assign({ issuer: home.issuer, federation: LINK,
                                   actors: 'chained' },
          continuation ? { continuation: continuation } : {})],
        policy: policy, defaultResource: w.audience }, more || {}) });
  };
  await at.trust({ scopes: [w.scope, w.named('notes')] });
  await kit.admin(at.base, '/applications/set', { application: w.tool,
    attribute: 'oauthResourceAuthorizationServer', value: SERVER });
  const about = await kit.call('GET', at.base +
    '/.well-known/oauth-authorization-server/' + SERVER);
  assert.strictEqual(about.status, HttpStatus.OK, about.text.slice(0, 300));
  at.server = about.json;
  log.debug('Leaving resourceSide().');
}

// An API of another realm, as the first realm's catalog has it: a permission
// is held by a person only where an application defines it.
async function known(home, other) {
  log.debug('Entering known(). ' + other.id);
  const w = other.world;
  const api = w.scope.slice(0, -exchanges.SCOPE.length);
  await kit.admin(home.base, '/applications/create', { identifier: w.tool,
    kind: 'oauth2-client', name: w.tool, protocols: ['oauth2'],
    fields: { oauthAudience: [w.audience], oauthPermissionBaseUri: api,
      oauthPermission: [exchanges.SCOPE, 'notes'] } });
  log.debug('Leaving known().');
}

async function setUp() {
  log.debug('Entering setUp().');
  const [a, b, c] = await Promise.all([
    realm('a', { 'oauth2.identityAssertionBinding': 'required' }),
    realm('b'), realm('c')]);
  await known(a, b);
  await known(a, c);
  const s = { a: a, b: b, c: c, key: platforms.issuer('the agent'),
              thief: platforms.issuer('somebody else') };
  s.redirect = 'https://desk-' + STAMP + '.example.com/callback';
  a.agent = await a.world.agent('desk', true);
  for (const one of [['oauthGrantType', 'authorization_code'],
                     ['oauthResponseType', 'code'],
                     ['oauthRedirectUri', s.redirect]]) {
    await kit.admin(a.base, '/applications/add', {
      application: a.agent.client, attribute: one[0], value: one[1] });
  }
  s.signIn = async function () {
    log.debug('Entering signIn().');
    const granted = await chain.authorizationCode(a.base, {
      clientId: a.agent.client, redirectUri: s.redirect,
      username: a.world.username, password: a.world.password,
      scope: 'openid', extra: { resource: s.own } });
    const r = await a.world.token(a.agent.client, {
      grant_type: 'authorization_code', code: granted.code,
      redirect_uri: s.redirect, code_verifier: granted.verifier });
    assert.ok(r.status === HttpStatus.OK && r.json.id_token,
      r.text.slice(0, 300));
    log.debug('Leaving signIn().');
    return r.json;
  };
  s.delegate = function (scopes) {
    log.debug('Entering delegate().');
    log.debug('Leaving delegate().');
    return kit.delegate(a.base, a.world.dn, a.agent.urn, a.world.dn, {
      scopes: ['openid'].concat(scopes),
      heldScopes: ['openid'].concat(scopes), audiences: [s.own,
        b.server.issuer, c.server.issuer], operations: ['read', 'list'] });
  };
  // Without a delegation the person cannot sign in to an agent's client. This
  // one is taken back, so that what comes first is an agent with none.
  await apiServer(b);
  await apiServer(c);
  // The first realm's own resource, which a sign-in's token is for.
  const sts = await kit.call('GET', a.base +
    '/admin-api/applications?application=sts-resource');
  s.own = (/"oauthAudience":\s*\[?\s*(?:\{[^}]*"value":\s*)?"([^"]+)"/
    .exec(sts.text) || [])[1];
  assert.ok(s.own, sts.text.slice(0, 600));
  const before = await s.delegate([b.world.scope]);
  s.first = await s.signIn();
  await kit.admin(a.base, '/agent-delegations/revoke', { id: before.id });
  const subject = claimsOf(s.first.id_token).sub;
  // The API's own client continues, as the first realm's client of it.
  a.gateway = await a.world.client('gateway');
  s.subject = subject;
  await resourceSide(b, a, subject, 'desk', { identities: [
    { client: b.world.tool, iss: a.issuer, sub: a.gateway }] });
  await resourceSide(c, a, subject, 'gateway');
  await kit.admin(b.base, '/applications/add', { application: b.world.tool,
    attribute: 'oauthGrantType', value: EXCHANGE });
  for (const one of [[a.agent.client, b], [a.agent.client, c],
                     [a.gateway, c]]) {
    await kit.admin(a.base, '/applications/add', { application: one[0],
      attribute: 'oauthIdentityAssertionAudience',
      value: one[1].server.issuer });
  }
  s.records = function (more) {
    log.debug('Entering records().');
    const rows = [Object.assign({ issuer: b.server.issuer,
      clients: [{ client: a.agent.client, clientId: b.agent.client }],
      continuation: { actors: [a.gateway], audiences: [c.server.issuer],
        attesters: [{ issuer: b.server.issuer,
                      jwks: b.keys }] } }, more || {}),
    { issuer: c.server.issuer,
      clients: [{ client: a.gateway, clientId: c.agent.client }] }];
    log.debug('Leaving records().');
    return kit.admin(a.base, '/authorization-servers/set', { id: 'default',
      member: 'identity_assertion_targets', value: rows });
  };
  await kit.admin(a.base, '/authorization-servers/create',
    { id: 'default', label: 'The realm\'s own' });
  await s.records();
  log.debug('Leaving setUp().');
  return s;
}

// The agent proves who it is with a token of its own.
async function actorToken(s) {
  log.debug('Entering actorToken().');
  const r = await s.a.world.token(s.a.agent.client,
    { grant_type: 'client_credentials' });
  assert.ok(exchanges.issued(r), r.text.slice(0, 300));
  log.debug('Leaving actorToken().');
  return r.json.access_token;
}

function ask(s, form, key) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return s.a.world.token(s.a.agent.client, Object.assign({
    grant_type: EXCHANGE, requested_token_type: ID_JAG,
    subject_token: s.first.id_token, subject_token_type: TYPE + 'id_token',
    actor_token: s.acting, actor_token_type: TYPE + 'access_token',
    audience: s.b.server.issuer, scope: s.wide }, form || {}), undefined,
  key === null ? {} : { DPoP: (key || s.key).proof(s.a.base + TOKEN) });
}

function redeem(s, at, assertion, key, client) {
  log.debug('Entering redeem(). ' + at.id);
  const path = '/' + SERVER + TOKEN;
  log.debug('Leaving redeem().');
  return at.world.token(client || at.agent.client, {
    grant_type: platforms.DPOP_GRANT, assertion: assertion }, path,
  { DPoP: (key || s.key).proof(at.base + path) });
}

async function assertion(s, form) {
  log.debug('Entering assertion().');
  const r = await ask(s, form);
  assert.ok(exchanges.issued(r), 'no assertion: ' + r.text.slice(0, 400));
  log.debug('Leaving assertion().');
  return r.json.access_token;
}

async function across(s) {
  log.debug('Entering across().');
  const { a, b } = s;
  await kit.refusedAs(a.base, 'STS-AGENT-0941', function () {
    return ask(s);
  }, refused('access_denied'));
  job.check('2. an agent nobody delegated to is issued none', function () {});
  s.delegation = (await s.delegate([b.world.scope, b.world.named('notes'),
                                    s.c.world.scope])).id;
  const got = await ask(s);
  assert.ok(exchanges.issued(got), got.text.slice(0, 400));
  const said = claimsOf(got.json.access_token);
  job.check('1. the assertion names the person, the agent, its key and one ' +
    'server', function () {
    assert.strictEqual(got.json.issued_token_type, ID_JAG);
    assert.strictEqual(got.json.token_type, 'N_A');
    assert.strictEqual(got.json.refresh_token, undefined);
    assert.strictEqual(said.sub, s.subject);
    assert.strictEqual(said.aud, b.server.issuer);
    assert.strictEqual(said.client_id, b.agent.client);
    assert.strictEqual(said.cnf.jkt, s.key.jkt);
    assert.ok(said.act.iss === a.issuer && said.act.act === undefined &&
      said.act.sub.indexOf(a.agent.client) >= 0, JSON.stringify(said.act));
  });
  await kit.refusedAs(b.base, 'STS-AGENT-0946', function () {
    return redeem(s, b, got.json.access_token, s.thief);
  }, refused('invalid_grant'));
  job.check('2. another key redeems nothing', function () {});
  // The API's realm has its own record of the agent, and is told which of the
  // first realm's it is. Without that the actor is a stranger.
  const stranger = await redeem(s, b, got.json.access_token);
  job.check('2. an actor the second realm does not know redeems nothing',
    function () {
      assert.ok(refused('invalid_grant')(stranger), stranger.text);
    });
  await kit.admin(b.base, '/agents/issueCredential', { id: b.agent.id,
    kind: 'workload', issuer: said.act.iss, subject: said.act.sub });
  s.jti = said.jti;
  const token = await redeem(s, b, got.json.access_token);
  assert.ok(exchanges.issued(token), token.text.slice(0, 400));
  s.token = token.json.access_token;
  const held = claimsOf(s.token);
  job.check('1. the second realm\'s token is its own, for its API, and ' +
    'names both', function () {
    assert.strictEqual(held.iss, b.server.issuer);
    assert.strictEqual([].concat(held.aud)[0], b.world.audience);
    assert.deepStrictEqual(held.act, said.act);
    assert.strictEqual(held.cnf.jkt, s.key.jkt);
    assert.strictEqual(held.sts_origin.sub, s.subject);
  });
  const seen = await b.world.introspect(s.token);
  job.check('1. and introspection says the same', function () {
    assert.ok(seen.active === true && seen.cnf.jkt === s.key.jkt,
      JSON.stringify(seen).slice(0, 400));
    assert.deepStrictEqual(seen.act, said.act);
  });
  const twice = await redeem(s, b, got.json.access_token);
  job.check('2. an assertion is redeemed once', function () {
    assert.ok(refused('invalid_grant')(twice), twice.text.slice(0, 300));
  });
  log.debug('Leaving across().');
}

async function refusals(s) {
  log.debug('Entering refusals().');
  const { a, b, c } = s;
  const elsewhere = await assertion(s);
  await kit.refusedAs(c.base, 'STS-AGENT-0615', function () {
    return redeem(s, c, elsewhere);
  }, refused('invalid_grant'));
  job.check('2. an assertion for the second realm is none in the third',
    function () {});
  await kit.refusedAs(a.base, 'STS-AGENT-0950', function () {
    return ask(s, { actor_token: s.first.access_token });
  }, refused('invalid_request'));
  job.check('2. a token about the person does not say who the agent is',
    function () {});
  const stranger = platforms.issuer('https://login-' + STAMP +
    '.example.com');
  const unknown = await redeem(s, b, stranger.sign({
    aud: b.server.issuer, sub: s.subject, client_id: b.agent.client,
    cnf: { jkt: s.key.jkt } }, { typ: platforms.ID_JAG }));
  job.check('2. an issuer nobody trusts is refused', function () {
    assert.ok(refused('invalid_grant')(unknown), unknown.text.slice(0, 300));
  });
  await kit.refusedAs(a.base, 'STS-AGENT-0908', function () {
    return ask(s, { audience: 'https://other-' + STAMP + '.example.com' });
  }, refused('invalid_target'));
  job.check('2. nor is one issued for a server nobody listed',
    function () {});
  log.debug('Leaving refusals().');
}

async function narrowing(s) {
  log.debug('Entering narrowing().');
  const { b } = s;
  const wide = await assertion(s);
  job.check('3. the first realm keeps what the person delegated',
    function () {
      assert.deepStrictEqual(scopesOf(claimsOf(wide)),
        [b.world.scope, b.world.named('notes')].sort());
    });
  await b.trust({ scopes: [b.world.scope] });
  const kept = await redeem(s, b, wide);
  job.check('3. the second narrows further', function () {
    assert.ok(exchanges.issued(kept), kept.text.slice(0, 300));
    // An access token names a permission without the API's own address.
    assert.deepStrictEqual(scopesOf(claimsOf(kept.json.access_token)),
                           [exchanges.SCOPE]);
  });
  await b.trust({ deny: true });
  const allowed = await assertion(s);
  await kit.refusedAs(b.base, 'STS-AGENT-0904', function () {
    return redeem(s, b, allowed);
  }, refused('access_denied'));
  job.check('3. what the first allows the second can refuse', function () {});
  await b.trust({ scopes: [b.world.scope, b.world.named('notes')] },
    { defaultResource: undefined, requireResource: true });
  const bare = await assertion(s);
  await kit.refusedAs(b.base, 'STS-AGENT-1000', function () {
    return redeem(s, b, bare);
  }, refused('invalid_grant'));
  job.check('3. and it can require the assertion to name its resource',
    function () {});
  await b.trust({ scopes: [b.world.scope, b.world.named('notes')] });
  log.debug('Leaving narrowing().');
}

// The API, which was called with the second realm's token and holds nothing
// of the first's.
async function onward(s) {
  log.debug('Entering onward().');
  const { a, b, c } = s;
  const key = platforms.issuer('the gateway');
  const path = '/' + SERVER + TOKEN;
  const attest = function (token) {
    log.debug('Entering attest().');
    log.debug('Leaving attest().');
    return b.world.token(b.world.tool, { grant_type: EXCHANGE,
      requested_token_type: CONTINUATION, subject_token: token,
      subject_token_type: TYPE + 'access_token' }, path,
    { DPoP: key.proof(b.base + path) });
  };
  const next = function (word, scope) {
    log.debug('Entering next().');
    log.debug('Leaving next().');
    return a.world.token(a.gateway, { grant_type: EXCHANGE,
      requested_token_type: ID_JAG, subject_token: word,
      subject_token_type: CONTINUATION, audience: c.server.issuer,
      scope: scope }, undefined, { DPoP: key.proof(a.base + TOKEN) });
  };
  const assertionToC = await assertion(s, {
    scope: b.world.scope + ' ' + c.world.scope });
  const called = await redeem(s, b, assertionToC);
  assert.ok(exchanges.issued(called), called.text.slice(0, 400));
  const word = await attest(called.json.access_token);
  job.check('4. the second realm attests that it accepted the assertion',
    function () {
      assert.ok(exchanges.issued(word), word.text.slice(0, 400));
      assert.strictEqual(word.json.issued_token_type, CONTINUATION);
      assert.strictEqual(claimsOf(word.json.access_token).sub, undefined);
    });
  const on = await next(word.json.access_token, c.world.scope);
  assert.ok(exchanges.issued(on), on.text.slice(0, 400));
  const said = claimsOf(on.json.access_token);
  job.check('4. the first realm issues the next assertion, with both agents',
    function () {
      assert.strictEqual(said.sub, s.subject);
      assert.strictEqual(said.aud, c.server.issuer);
      assert.strictEqual(said.cnf.jkt, key.jkt);
      assert.strictEqual(said.act.sub, a.gateway);
      assert.ok(said.act.act.sub.indexOf(a.agent.client) >= 0,
        JSON.stringify(said.act));
      assert.deepStrictEqual(scopesOf(said), [c.world.scope]);
    });
  await kit.admin(c.base, '/agents/issueCredential', { id: c.agent.id,
    kind: 'workload', issuer: said.act.iss, subject: said.act.sub });
  const there = await redeem(s, c, on.json.access_token, key);
  job.check('4. the third realm\'s token carries the whole chain',
    function () {
      assert.ok(exchanges.issued(there), there.text.slice(0, 400));
      assert.deepStrictEqual(claimsOf(there.json.access_token).act, said.act);
    });
  const wider = await attest(called.json.access_token);
  const more = await kit.refusedAs(a.base, 'STS-AGENT-1004', function () {
    return next(wider.json.access_token,
      c.world.scope + ' ' + c.world.named('notes'));
  }, refused('unauthorized_client'));
  job.check('4. nothing is widened on the way', function () {
    assert.ok(!more.json.access_token || scopesOf(claimsOf(
      more.json.access_token)).indexOf(c.world.named('notes')) < 0,
    more.text.slice(0, 300));
  });
  const listed = await kit.call('GET', a.base +
    '/admin-api/agent-sessions/continuations');
  const rows = [].concat(listed.json.rows || listed.json.continuations || []);
  job.check('6. the first realm lists the work, with no handle', function () {
    assert.ok(listed.status === HttpStatus.OK && rows.length > 0,
      listed.text.slice(0, 400));
    assert.ok(listed.text.indexOf(
      claimsOf(assertionToC).identity_continuation_handle) < 0);
  });
  // Every piece of work the one sign-in began, whichever this was.
  for (const row of rows) {
    await kit.admin(a.base, '/agent-sessions/continuations/end',
                    { id: row.id });
  }
  const late = await attest(called.json.access_token);
  const stopped = await next(late.json.access_token || '', c.world.scope);
  job.check('6. work that was ended goes no further', function () {
    assert.ok(stopped.status === HttpStatus.BAD_REQUEST &&
      !stopped.json.access_token, stopped.text.slice(0, 300));
  });
  const again = await redeem(s, b, await assertion(s));
  const step = claimsOf((await next((await attest(
    again.json.access_token)).json.access_token, c.world.scope))
    .json.access_token || 'e30.e30.');
  job.check('6. and new work begins again', function () {
    assert.strictEqual(step.aud, c.server.issuer, JSON.stringify(step));
  });
  const second = await kit.call('GET', a.base +
    '/admin-api/agent-sessions/continuations');
  const live = [].concat(second.json.rows || second.json.continuations || [])
    .filter(function (row) {
      return rows.every(function (one) {
        return one.id !== row.id;
      });
    });
  assert.ok(live.length > 0, second.text.slice(0, 400));
  await kit.admin(a.base, '/agent-sessions/continuations/revoke',
                  { id: (live[0].hops || live[0].steps)[0].id });
  const word2 = await attest(again.json.access_token);
  const after = await next(word2.json.access_token || '', c.world.scope);
  job.check('6. a step that was revoked is followed by none', function () {
    assert.ok(!after.json.access_token, after.text.slice(0, 300));
  });
  // Steps still open when the person takes the delegation back.
  const open = await attest((await redeem(s, b, await assertion(s)))
    .json.access_token);
  assert.ok(exchanges.issued(open), open.text.slice(0, 300));
  s.carryOn = function () {
    log.debug('Entering carryOn().');
    log.debug('Leaving carryOn().');
    return next(open.json.access_token, c.world.scope);
  };
  log.debug('Leaving onward().');
}

async function freshness(s) {
  log.debug('Entering freshness().');
  const { a } = s;
  await s.records({ maxAge: 1 });
  await new Promise(function (resolve) {
    setTimeout(resolve, 2100);
  });
  const old = await ask(s);
  job.check('5. a sign-in that is too old is told how recent it must be',
    function () {
      assert.ok(refused('insufficient_user_authentication')(old) &&
        Number(old.json.max_age) === 1, old.text.slice(0, 300));
    });
  await s.records({ maxAge: 600 });
  s.first = await s.signIn();
  const fresh = await ask(s);
  job.check('5. a new one is enough', function () {
    assert.ok(exchanges.issued(fresh), fresh.text.slice(0, 300));
  });
  await s.records();
  await kit.refusedAs(a.base, 'STS-AGENT-0940', function () {
    return ask(s, {}, null);
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.json.access_token;
  });
  job.check('8. where a key is required, a request without one is refused',
    function () {});
  await kit.admin(a.base, '/config/set', {
    key: 'oauth2.identityAssertionBinding', value: 'optional' });
  const plain = await ask(s, {}, null);
  job.check('8. and issued one once that is turned off', function () {
    assert.ok(exchanges.issued(plain), plain.text.slice(0, 300));
    assert.strictEqual(claimsOf(plain.json.access_token).cnf, undefined);
  });
  log.debug('Leaving freshness().');
}

async function joined(s) {
  log.debug('Entering joined().');
  const row = async function (at, action) {
    log.debug('Entering row(). ' + action);
    const r = await kit.auditRows(at.base, 'action=' + action,
      function (rows) {
        return rows.some(function (one) {
          return JSON.stringify(one).indexOf(s.jti) >= 0;
        });
      });
    log.debug('Leaving row().');
    return r.rows.filter(function (one) {
      return JSON.stringify(one).indexOf(s.jti) >= 0;
    });
  };
  const out = await row(s.a, 'agent.identity-assertion.issued');
  const back = await row(s.b, 'agent.identity-assertion.accepted');
  job.check('7. one jti is in both realms\' audit logs, with who and what ' +
    'for', function () {
    assert.ok(out.length === 1 && back.length === 1, out.length + ' and ' +
      back.length);
    const text = JSON.stringify(out[0]);
    assert.ok(text.indexOf(s.b.server.issuer) >= 0 &&
      text.indexOf(s.a.agent.client) >= 0, text.slice(0, 600));
    assert.ok(JSON.stringify(back[0]).indexOf(s.a.issuer) >= 0,
      JSON.stringify(back[0]).slice(0, 600));
  });
  log.debug('Leaving joined().');
}

async function asking(s) {
  log.debug('Entering asking().');
  const { a, b } = s;
  const about = async function (issuer, headers) {
    log.debug('Entering about().');
    const form = { issuer: issuer };
    const path = '/' + SERVER + '/oauth2/identity-assertion-issuer';
    const r = headers ? await kit.call('POST', b.base + path,
      new URLSearchParams(form)) : await b.world.token(b.agent.client, form,
      path);
    log.debug('Leaving about().');
    return r;
  };
  const yes = await about(a.issuer);
  const no = await about('https://nobody-' + STAMP + '.example.com');
  job.check('9. a client is told which issuer would be accepted from it',
    function () {
      assert.ok(yes.status === HttpStatus.OK && yes.json.accepted === true,
        yes.text.slice(0, 300));
      assert.strictEqual(yes.json.client_id, b.agent.client);
      assert.ok(no.status === HttpStatus.OK && no.json.accepted === false,
        no.text.slice(0, 300));
    });
  await kit.refusedAs(b.base, 'STS-AGENT-0996', function () {
    return about(a.issuer, true);
  }, refused('invalid_client', HttpStatus.UNAUTHORIZED));
  job.check('9. and nobody else is told', function () {});
  await kit.admin(a.base, '/agent-delegations/revoke', { id: s.delegation });
  await kit.refusedAs(a.base, 'STS-AGENT-0941', function () {
    return ask(s);
  }, refused('access_denied'));
  job.check('6. a revoked delegation stops the next assertion',
    function () {});
  await kit.refusedAs(a.base, 'STS-AGENT-1004', s.carryOn,
                      refused('unauthorized_client'));
  job.check('6. and work already under way in the other realms',
    function () {});
  log.debug('Leaving asking().');
}

async function main() {
  log.debug('Entering main().');
  const s = await setUp();
  s.acting = await actorToken(s);
  s.wide = s.b.world.scope + ' ' + s.b.world.named('notes');
  await across(s);
  await refusals(s);
  await narrowing(s);
  await onward(s);
  await freshness(s);
  await joined(s);
  await asking(s);
  assert.ok(job.checks >= 27, 'only ' + job.checks + ' checks ran');
  for (const one of [s.a, s.b, s.c]) {
    await kit.admin(ROOT, '/realms/remove', { id: one.id });
  }
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
