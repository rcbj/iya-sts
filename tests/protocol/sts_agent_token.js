// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_token.js
//
// ===========================================================================
// AN AGENT'S TOKEN EXCHANGE (#3028, section 9), OVER HTTP.
//
// A person signs in to a web application. Two agents exchange that token
// (RFC 8693), each authenticating as its own OAuth client with no
// actor_token. Everything is read back by introspection.
//
// 1. No delegation, no token: the client credential confers no authority.
// 2. With one, the token is the overlap and names the relationship. A
//    second audience is refused, and so is the other agent.
// 3. Introspection tells the four situations apart: the person's own token,
//    the agent for the person, for itself, and for another agent.
// 4. An approval the delegation requires is asked for whatever token type
//    is requested, the workload grant and the identity assertion included.
// 5. A refresh token stops when the delegation is revoked.
// 6. More than 256 exchanges, and the last is still issued.
// 7. A suspended credential authenticates nowhere, and a suspended agent
//    is issued nothing.
// 8. A request names its session. A subject token used in one session, at
//    one audience, by one agent is refused in another of each. Terminating
//    a session ends its tokens and leaves the other session's.
// 9. The person's own token is not active for the tool.
// 10. A DN under another OU called "agents" is not an agent, and an agent
//    named by its `urn:uuid:` is.
// 11. A hold on Alice's agents at a host stops what acts for her there: the
//    exchange and the refresh. The same agent for Bob is still served, and
//    so is an agent of Alice's at another host.
// 12. The person signs in to an agent's own client. Without a delegation
//    they are stopped before they are asked, by code, PAR, device code and
//    CIBA, and what they approved gets nothing once it is revoked. With one
//    each token is what an exchange would issue, and introspects as
//    inactive once the delegation is revoked. The authorization endpoint
//    issues no token itself. An agent's own token is no subject token.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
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

const log = require('bunyan').createLogger({ name: 'sts_agent_token',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agx' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const ALICE = 'agx-alice-' + STAMP;
const BOB = 'agx-bob-' + STAMP;
const PASSWORD = 'Agent-' + kit.stamp() + '-9a!B';
const WEB = 'agx-web-' + STAMP;
const TOOL = 'agx-tool-' + STAMP;
const OTHER = 'agx-other-' + STAMP;
const AUDIENCE = 'https://' + TOOL + '.example.com';
const ELSEWHERE = 'https://' + OTHER + '.example.com';
const REDIRECT = 'https://' + WEB + '.example.com/callback';
const READ = 'agx.read';
const WRITE = 'agx.write';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const CIBA = 'urn:openid:params:grant-type:ciba';
const MANY = 260;

const job = kit.counter(log);
const secrets = {};
const world = {};

async function application(identifier, fields) {
  log.debug('Entering application(). ' + identifier);
  secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
  await kit.admin(BASE, '/applications/create', { identifier: identifier,
    kind: 'oauth2-client', name: identifier,
    protocols: ['oauth2', 'oidc'],
    fields: Object.assign({ oauthClientId: [identifier],
      oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthAllowedScope: [READ, WRITE] }, fields) });
  log.debug('Leaving application().');
}

async function agentClient(name, fields) {
  log.debug('Entering agentClient(). ' + name);
  const client = 'agx-' + name + '-' + STAMP;
  await application(client, Object.assign({
    oauthAudience: ['https://' + client + '.example.com'],
    oauthGrantType: [EXCHANGE, 'client_credentials', 'refresh_token'],
    appDelegationSemantics: ['delegation', 'impersonation'],
    appAllowedToDelegateTo: [TOOL, OTHER] }, fields));
  const made = await kit.agent(BASE, ALICE, client, name + ' ' + STAMP);
  log.debug('Leaving agentClient().');
  return made;
}

function token(client, form) {
  log.debug('Entering token(). ' + form.grant_type);
  log.debug('Leaving token().');
  return kit.call('POST', BASE + '/oauth2/token', new URLSearchParams(
    Object.assign({ client_id: client, client_secret: secrets[client] },
      form)));
}

function exchange(client, subject, extra) {
  log.debug('Entering exchange(). ' + client);
  log.debug('Leaving exchange().');
  return token(client, Object.assign({ grant_type: EXCHANGE,
    subject_token: subject, subject_token_type: TYPE + 'access_token',
    resource: AUDIENCE, scope: READ + ' ' + WRITE }, extra || {}));
}

async function introspect(value) {
  log.debug('Entering introspect().');
  const r = await kit.call('POST', BASE + '/oauth2/introspect',
    new URLSearchParams({ token: value, client_id: TOOL,
      client_secret: secrets[TOOL] }));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.strictEqual(r.json.active, true, r.text.slice(0, 300));
  log.debug('Leaving introspect().');
  return r.json;
}

function refusal(status, error) {
  log.debug('Entering refusal().');
  log.debug('Leaving refusal().');
  return function (r) {
    return r.status === status && r.json.error === error &&
      !r.json.access_token;
  };
}

function issued(r, what) {
  log.debug('Entering issued().');
  assert.ok(r.status === HttpStatus.OK && r.json.access_token,
    what + ': ' + r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving issued().');
  return r.json.access_token;
}

// A new token of the person's. Each agent is given its own: one that an
// agent has exchanged is refused to another.
async function signIn(who) {
  log.debug('Entering signIn().');
  const granted = await chain.authorizationCode(BASE, { clientId: WEB,
    redirectUri: REDIRECT, username: who || ALICE, password: PASSWORD,
    scope: READ + ' ' + WRITE, extra: { resource: AUDIENCE } });
  const r = await token(WEB, { grant_type: 'authorization_code',
    code: granted.code, redirect_uri: REDIRECT,
    code_verifier: granted.verifier });
  issued(r, 'the web application\'s code');
  if (!who) {
    world.refresh = r.json.refresh_token || world.refresh;
  }
  log.debug('Leaving signIn().');
  return r.json.access_token;
}

async function withoutDelegation() {
  log.debug('Entering withoutDelegation().');
  await kit.refusedAs(BASE, 'STS-AGENT-0105', function () {
    return exchange(world.a.client, world.person);
  }, refusal(HttpStatus.BAD_REQUEST, 'invalid_request'));
  job.check('1. an agent with no delegation is issued nothing',
    function () {});
  log.debug('Leaving withoutDelegation().');
}

async function overlap() {
  log.debug('Entering overlap().');
  await kit.host(BASE, world.alice, world.a.client);
  await kit.host(BASE, world.alice, world.b.client);
  world.first = await kit.delegate(BASE, world.alice, world.a.urn,
    world.alice, { scopes: [READ], heldScopes: [READ, WRITE],
      audiences: [AUDIENCE], depth: 2, delegates: [world.b.urn] });
  const r = await exchange(world.a.client, world.person);
  world.forPerson = issued(r, 'the agent\'s exchange');
  const seen = await introspect(world.forPerson);
  job.check('2. the token is the overlap and names the relationship',
    function () {
      assert.strictEqual(seen.scope, READ);
      assert.deepStrictEqual([].concat(seen.aud), [AUDIENCE]);
      assert.strictEqual(seen.relationshipId, world.first.id);
    });
  const away = await exchange(world.a.client, world.person,
    { resource: ELSEWHERE });
  const other = await exchange(world.b.client, world.person);
  const hidden = await exchange(world.a.client, world.person,
    { exchange_semantics: 'impersonation' });
  job.check('2. an impersonation, which would not name the agent, is ' +
    'refused', function () {
    assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(hidden),
      hidden.text.slice(0, 300));
  });
  job.check('2. another audience, and another agent, are refused',
    function () {
      [away, other].forEach(function (one) {
        assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(one),
          one.text.slice(0, 300));
      });
    });
  log.debug('Leaving overlap().');
}

async function situations() {
  log.debug('Entering situations().');
  const onward = await kit.delegate(BASE, world.a.urn, world.b.urn,
    world.alice, {
    parent: world.first.id, scopes: [READ], heldScopes: [READ],
    audiences: [AUDIENCE], depth: 1 });
  const own = issued(await token(world.a.client, {
    grant_type: 'client_credentials', scope: READ, resource: AUDIENCE }),
  'the agent\'s own token');
  const nested = issued(await exchange(world.b.client, world.forPerson),
    'the second agent\'s exchange');
  const seen = { person: await introspect(world.person),
    forPerson: await introspect(world.forPerson),
    own: await introspect(own), forAgent: await introspect(nested) };
  log.info('situations: ' + JSON.stringify(seen));
  job.check('3. introspection tells the four situations apart',
    function () {
      const told = Object.keys(seen).map(function (key) {
        return JSON.stringify([seen[key].situation || '',
          seen[key].sub === seen.person.sub]);
      });
      assert.strictEqual(new Set(told).size, 4, told.join(' '));
      assert.ok(!seen.person.situation, seen.person.situation);
      assert.strictEqual(seen.forPerson.situation, 'agent-for-person');
      assert.strictEqual(seen.forAgent.situation, 'agent-for-agent');
    });
  job.check('3. on the delegation between the two agents', function () {
    assert.strictEqual(seen.forAgent.relationshipId, onward.id);
    assert.strictEqual(seen.forAgent.scope, READ);
  });
  const chained = JSON.stringify(seen.forAgent.act || {});
  job.check('3. the second agent\'s token carries both actors',
    function () {
      assert.ok(chained.indexOf(world.a.client) >= 0 &&
        chained.indexOf(world.b.client) >= 0, chained);
    });
  log.debug('Leaving situations().');
}

async function approvals() {
  log.debug('Entering approvals().');
  const asking = await agentClient('asking');
  await kit.host(BASE, world.alice, asking.client);
  await kit.delegate(BASE, world.alice, asking.urn, world.alice, {
    scopes: [READ], heldScopes: [READ], audiences: [AUDIENCE],
    approval: 'ciba' });
  const person = await signIn();
  for (const asked of ['access_token', 'wag', 'id-jag']) {
    const r = await exchange(asking.client, person,
      { requested_token_type: TYPE + asked });
    job.check('4. a required approval is asked for a ' + asked,
      function () {
        assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(r),
          r.text.slice(0, 300));
      });
  }
  log.debug('Leaving approvals().');
}

async function renewal() {
  log.debug('Entering renewal().');
  const agent = await agentClient('renew');
  await kit.host(BASE, world.alice, agent.client);
  const relationship = await kit.delegate(BASE, world.alice, agent.urn,
    world.alice, { scopes: [READ], heldScopes: [READ],
      audiences: [AUDIENCE] });
  const first = await exchange(agent.client, await signIn(),
    { requested_token_type: TYPE + 'refresh_token' });
  issued(first, 'the renewable exchange');
  const second = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: first.json.refresh_token });
  const seen = await introspect(issued(second, 'the refresh'));
  job.check('5. a refreshed token still names its relationship',
    function () {
      assert.strictEqual(seen.relationshipId, relationship.id);
      assert.strictEqual(seen.situation, 'agent-for-person');
      assert.strictEqual(seen.scope, READ);
    });
  await kit.admin(BASE, '/agent-delegations/revoke',
    { id: relationship.id });
  const gone = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: second.json.refresh_token || first.json.refresh_token });
  job.check('5. and is not refreshed once it is revoked', function () {
    assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_grant')(gone),
      gone.text.slice(0, 300));
  });
  log.debug('Leaving renewal().');
}

async function whoami(value, client) {
  log.debug('Entering whoami(). ' + client);
  const r = await kit.call('POST', BASE + '/oauth2/introspect',
    new URLSearchParams({ token: value, client_id: client,
      client_secret: secrets[client] }));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving whoami().');
  return r.json;
}

async function sessions() {
  log.debug('Entering sessions().');
  const agent = await agentClient('sessions');
  const rival = await agentClient('rival');
  await kit.host(BASE, world.alice, agent.client);
  await kit.host(BASE, world.alice, rival.client);
  const terms = { scopes: [READ], heldScopes: [READ],
    audiences: [AUDIENCE, ELSEWHERE] };
  const held = await kit.delegate(BASE, world.alice, agent.urn,
    world.alice, terms);
  const theirs = await kit.delegate(BASE, world.alice, rival.urn,
    world.alice, terms);
  const one = await kit.openSession(BASE, agent.urn, held.id, AUDIENCE);
  const two = await kit.openSession(BASE, agent.urn, held.id, AUDIENCE);
  const foreign = await kit.openSession(BASE, rival.urn, theirs.id,
    AUDIENCE);
  const p1 = await signIn();
  const p2 = await signIn();
  const inOne = issued(await exchange(agent.client, p1,
    { agent_session: one.id }), 'the first session');
  const inTwo = issued(await exchange(agent.client, p2,
    { agent_session: two.id }), 'the second session');
  const seen = [await introspect(inOne), await introspect(inTwo)];
  job.check('8. two live sessions, and each token names its own',
    function () {
      assert.strictEqual(seen[0].sessionId, one.id);
      assert.strictEqual(seen[1].sessionId, two.id);
    });
  const invalid = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  const wrong = [
    ['another session', agent.client, p1, { agent_session: two.id }],
    ['another audience', agent.client, p1, { resource: ELSEWHERE }],
    ['another agent', rival.client, p1, {}],
    ['another agent\'s session', agent.client, p2,
      { agent_session: foreign.id }],
    ['a session that does not exist', agent.client, p2,
      { agent_session: 'no-such-session' }]
  ];
  for (const each of wrong) {
    const r = await exchange(each[1], each[2], each[3]);
    job.check('8. refused: ' + each[0], function () {
      assert.ok(invalid(r), r.status + ' ' + r.text.slice(0, 300));
    });
  }
  const again = await introspect(issued(await exchange(agent.client, p1),
    'the first session again'));
  job.check('8. a token used in a session stays in it unasked',
    function () {
      assert.strictEqual(again.sessionId, one.id);
    });
  const about = await kit.session(BASE, one.id);
  job.check('8. the session correlates the person, the chain and the token',
    function () {
      assert.strictEqual(about.correlation.person, world.alice);
      assert.deepStrictEqual(about.correlation.chain, [held.id]);
      const refs = about.correlation.events.map(function (event) {
        return event.kind + ':' + event.ref;
      });
      assert.ok(refs.indexOf('issuance:' + seen[0].jti) >= 0,
        refs.join(' '));
      assert.ok(refs.some(function (ref) {
        return ref.indexOf('risk:') === 0;
      }), refs.join(' '));
    });
  const log1 = await kit.call('GET', BASE + '/admin-api/audit?session=' +
    encodeURIComponent(one.id));
  job.check('8. and the audit log finds it by the same id', function () {
    assert.ok((log1.json.events || []).length > 0,
      log1.text.slice(0, 300));
  });
  await kit.admin(BASE, '/agent-sessions/terminate', { id: one.id });
  const dead = await whoami(inOne, TOOL);
  const alive = await whoami(inTwo, TOOL);
  const late = await exchange(agent.client, p1);
  job.check('8. a terminated session ends its tokens, not the other\'s',
    function () {
      assert.strictEqual(dead.active, false, JSON.stringify(dead));
      assert.strictEqual(alive.active, true, JSON.stringify(alive));
      assert.ok(invalid(late), late.text.slice(0, 300));
    });
  const nested = await exchange(rival.client, inOne);
  job.check('8. and its token is exchanged by nobody', function () {
    assert.ok(invalid(nested), nested.text.slice(0, 300));
  });
  await kit.admin(BASE, '/agent-delegations/revoke', { id: held.id });
  const revoked = await whoami(inTwo, TOOL);
  job.check('8. a revoked delegation ends the rest', function () {
    assert.strictEqual(revoked.active, false, JSON.stringify(revoked));
  });
  log.debug('Leaving sessions().');
}

// The answer the tool is given once it has authenticated, which is what
// `whoami()`'s JSON request does not make it do in development (RFC 9701).
async function told(value, client) {
  log.debug('Entering told(). ' + client);
  const r = await fetch(BASE + '/oauth2/introspect', { method: 'POST',
    headers: { Accept: 'application/token-introspection+jwt' },
    body: new URLSearchParams({ token: value, client_id: client,
      client_secret: secrets[client] }) });
  const text = await r.text();
  assert.strictEqual(r.status, HttpStatus.OK, text.slice(0, 300));
  const claims = JSON.parse(Buffer.from(text.split('.')[1], 'base64url'));
  assert.strictEqual(claims.aud, client);
  log.debug('Leaving told().');
  return claims.token_introspection;
}

// 13. Introspection reads the register again, so a token stops being active
//     the moment what stands behind it does.
async function readAgain() {
  log.debug('Entering readAgain().');
  const above = await agentClient('above');
  const below = await agentClient('below');
  await kit.host(BASE, world.alice, above.client);
  await kit.host(BASE, world.alice, below.client);
  const terms = { scopes: [READ], heldScopes: [READ],
    audiences: [AUDIENCE] };
  const issue = async function (extra) {
    const row = await kit.delegate(BASE, world.alice, above.urn,
      world.alice, Object.assign({ depth: 2, delegates: [below.urn] },
        terms, extra || {}));
    const value = issued(await exchange(above.client, await signIn(ALICE)),
      'the token to read again');
    const seen = await introspect(value);
    return { row: row, value: value, seen: seen };
  };
  const nested = async function () {
    const made = await issue();
    await kit.delegate(BASE, above.urn, below.urn, world.alice,
      Object.assign({ parent: made.row.id, depth: 1 }, terms));
    made.value = issued(await exchange(below.client, made.value),
      'the second agent\'s token');
    await introspect(made.value);
    return made;
  };
  const revoke = function (made) {
    return kit.admin(BASE, '/agent-delegations/revoke', { id: made.row.id });
  };
  const causes = {
    'a revoked delegation': [issue, revoke],
    'a revoked delegation above it': [nested, revoke],
    'an expired delegation': [function () {
      return issue({ expiresAt: new Date(Date.now() + 8000)
        .toISOString() });
    }, function (made) {
      return new Promise(function (resolve) {
        setTimeout(resolve, Math.max(0,
          Date.parse(made.row.expiresAt) - Date.now()) + 1100);
      });
    }],
    'an ended session': [issue, function (made) {
      return kit.admin(BASE, '/agent-sessions/terminate',
        { id: made.seen.sessionId });
    }],
    'a suspended agent': [issue, function () {
      return kit.admin(BASE, '/agents/suspend', { id: above.id });
    }]
  };
  for (const name of Object.keys(causes)) {
    const made = await causes[name][0]();
    await causes[name][1](made);
    const after = await whoami(made.value, TOOL);
    job.check('13. not active: ' + name, function () {
      assert.deepStrictEqual(after, { active: false });
    });
    if (name !== 'a suspended agent') {
      await revoke(made).catch(function (e) {
        // One this row already ended.
        log.debug('Caught in readAgain(): ' + e.message);
      });
    }
  }
  log.debug('Leaving readAgain().');
}

async function atTheTool() {
  log.debug('Entering atTheTool().');
  // The person's own token, for the web application and not for the tool.
  const granted = await chain.authorizationCode(BASE, { clientId: WEB,
    redirectUri: REDIRECT, username: ALICE, password: PASSWORD,
    scope: READ, extra: { resource: ELSEWHERE } });
  const own = issued(await token(WEB, { grant_type: 'authorization_code',
    code: granted.code, redirect_uri: REDIRECT,
    code_verifier: granted.verifier }), 'the person\'s own token');
  const there = await told(own, TOOL);
  const here = await told(own, OTHER);
  job.check('9. the person\'s token is not active for the tool',
    function () {
      assert.strictEqual(there.active, false, JSON.stringify(there));
      assert.strictEqual(here.active, true, JSON.stringify(here));
    });
  log.debug('Leaving atTheTool().');
}

async function whoIsAnAgent() {
  log.debug('Entering whoIsAnAgent().');
  const base = world.alice.replace(/^[^,]+,ou=[^,]+,/i, '');
  const impostor = 'cn=' + world.a.id + ',ou=agents,ou=staff,' + base;
  const r = await kit.call('POST', BASE +
    '/admin-api/agent-delegations/grant', { delegator: world.alice,
    delegate: impostor, sponsor: world.alice,
    expiresAt: '2099-01-01T00:00:00Z', scopes: [READ], heldScopes: [READ],
    audiences: [AUDIENCE], resources: [AUDIENCE] });
  job.check('10. a DN under another OU called agents is not an agent',
    function () {
      assert.strictEqual(r.status, HttpStatus.BAD_REQUEST,
        r.text.slice(0, 300));
      assert.strictEqual(r.text.indexOf('STS-'), -1, r.text);
    });
  const direct = await token(world.a.client, { grant_type: EXCHANGE,
    subject_token: world.forPerson, subject_token_type: TYPE +
      'access_token', resource: ELSEWHERE, scope: READ });
  job.check('10. an agent named by its urn is held to its relationship',
    function () {
      assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(direct),
        direct.text.slice(0, 300));
    });
  log.debug('Leaving whoIsAnAgent().');
}

async function held() {
  log.debug('Entering held().');
  const shared = await agentClient('shared');
  const away = await agentClient('away');
  const here = await kit.host(BASE, world.alice, shared.client);
  await kit.host(BASE, world.alice, away.client);
  const terms = { scopes: [READ], heldScopes: [READ],
    audiences: [AUDIENCE] };
  await kit.delegate(BASE, world.alice, shared.urn, world.alice, terms);
  await kit.delegate(BASE, world.bob, shared.urn, world.bob, terms);
  await kit.delegate(BASE, world.alice, away.urn, world.alice, terms);
  const renewable = { requested_token_type: TYPE + 'refresh_token' };
  const hers = await exchange(shared.client, await signIn(ALICE), renewable);
  const his = await exchange(shared.client, await signIn(BOB), renewable);
  issued(hers, 'the agent for Alice');
  issued(his, 'the agent for Bob');
  const renew = function (r) {
    return token(shared.client, { grant_type: 'refresh_token',
      refresh_token: r.json.refresh_token });
  };
  const hold = await kit.hold(BASE, world.alice, here.id);
  const stopped = await exchange(shared.client, await signIn(ALICE));
  const served = await exchange(shared.client, await signIn(BOB));
  const elsewhere = await exchange(away.client, await signIn(ALICE));
  const notRenewed = await renew(hers);
  const renewed = await renew(his);
  job.check('11. a hold on Alice stops the agent for her', function () {
    assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(stopped),
      stopped.text.slice(0, 300));
    assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_grant')(notRenewed),
      notRenewed.text.slice(0, 300));
  });
  job.check('11. and not for Bob, nor hers at another host', function () {
    issued(served, 'the agent for Bob, during the hold');
    issued(renewed, 'the refresh for Bob, during the hold');
    issued(elsewhere, 'Alice\'s agent at another host');
  });
  await kit.admin(BASE, '/agent-holds/restore', { holdId: hold });
  const freed = await exchange(shared.client, await signIn(ALICE));
  job.check('11. restored, it acts for Alice again', function () {
    issued(freed, 'the agent for Alice, restored');
  });
  log.debug('Leaving held().');
}

// What the person approved at an agent's own client, redeemed by `form()`.
async function approvedBy(portal, client, redirectUri) {
  log.debug('Entering approvedBy().');
  const scope = 'openid ' + READ + ' ' + WRITE;
  const own = { client_id: client, client_secret: secrets[client] };
  const post = function (path, form) {
    return kit.call('POST', BASE + path,
      new URLSearchParams(Object.assign({ scope: scope }, own, form)));
  };
  const granted = await chain.authorizationCode(BASE, { clientId: client,
    redirectUri: redirectUri, username: ALICE, password: PASSWORD,
    scope: scope, extra: { resource: AUDIENCE } });
  const device = await post('/oauth2/device_authorization',
    { resource: AUDIENCE });
  const asked = await post('/oauth2/bc-authorize', { login_hint: ALICE });
  const answers = [await portal.act('/portal/device',
    { action: 'approve', user_code: device.json.user_code }),
  await portal.act('/portal/ciba',
    { action: 'approve', id: asked.json.auth_req_id })];
  answers.forEach(function (one) {
    assert.strictEqual(one.status, HttpStatus.OK, String(one.text)
      .slice(0, 300));
  });
  log.debug('Leaving approvedBy().');
  return {
    'authorization code': { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirectUri,
      code_verifier: granted.verifier },
    'device code': { grant_type: DEVICE,
      device_code: device.json.device_code },
    'CIBA request': { grant_type: CIBA,
      auth_req_id: asked.json.auth_req_id }
  };
}

async function ownClient() {
  log.debug('Entering ownClient().');
  for (const key of ['oauth2.deviceAuthorization', 'oauth2.ciba']) {
    await kit.admin(BASE, '/config/set', { key: key, value: true });
  }
  const redirectUri = 'https://agx-own-' + STAMP + '.example.com/callback';
  const agent = await agentClient('own', { oauthRedirectUri: [redirectUri],
    oauthResponseType: ['code'], oauthBackchannelTokenDeliveryMode: 'poll',
    oauthGrantType: ['authorization_code', 'refresh_token', DEVICE, CIBA,
      EXCHANGE, 'client_credentials'] });
  await kit.host(BASE, world.alice, agent.client);
  const portal = await portalSignin.signInToThePortal(BASE, ALICE, null,
    { password: PASSWORD });
  const invalid = refusal(HttpStatus.BAD_REQUEST, 'invalid_grant');
  const own = { client_id: agent.client, client_secret:
    secrets[agent.client], scope: 'openid ' + READ };
  const post = function (path, form) {
    return kit.call('POST', BASE + path,
      new URLSearchParams(Object.assign({}, own, form)));
  };
  const refusedAt = async function (extra) {
    let said = '';
    try {
      await chain.authorizationCode(BASE, { clientId: agent.client,
        redirectUri: redirectUri, username: ALICE, password: PASSWORD,
        scope: own.scope, extra: extra });
    } catch (e) {
      log.debug('Caught in refusedAt(): ' + e.message);
      said = e.message;
    }
    return { status: HttpStatus.FORBIDDEN, json: {}, text: said };
  };
  const pair = registry.pkce();
  const par = await post('/oauth2/par', { response_type: 'code',
    redirect_uri: redirectUri, state: 's', code_challenge: pair.challenge,
    code_challenge_method: pair.method });
  const shown = await post('/oauth2/device_authorization', {});
  const stops = {
    'a code': function () {
      return refusedAt({});
    },
    'a pushed request': function () {
      return refusedAt({ request_uri: par.json.request_uri });
    },
    'the device page': function () {
      return portal.page('/portal/device',
        { user_code: shown.json.user_code });
    },
    'a device approval': function () {
      return portal.act('/portal/device',
        { action: 'approve', user_code: shown.json.user_code });
    },
    'a CIBA request': function () {
      return post('/oauth2/bc-authorize', { login_hint: ALICE });
    }
  };
  for (const name of Object.keys(stops)) {
    await kit.refusedAs(BASE, 'STS-AGENT-0398', async function () {
      const r = await stops[name]();
      return { status: r.status, json: r.json || {},
               text: String(r.text || JSON.stringify(r.json)) };
    }, function (r) {
      return r.status === HttpStatus.FORBIDDEN &&
        (/^\{/.test(r.text) || /access_denied/.test(r.text));
    });
    job.check('12. stopped with no delegation: ' + name, function () {});
  }
  const passing = await kit.delegate(BASE, world.alice, agent.urn,
    world.alice, { scopes: [READ], heldScopes: [READ],
      audiences: [AUDIENCE] });
  const before = await approvedBy(portal, agent.client, redirectUri);
  await kit.admin(BASE, '/agent-delegations/revoke', { id: passing.id });
  for (const name of Object.keys(before)) {
    const r = await token(agent.client, before[name]);
    job.check('12. approved, and refused once it is revoked: the ' + name,
      function () {
        assert.ok(invalid(r), r.status + ' ' + r.text.slice(0, 300));
      });
  }
  const held = await kit.delegate(BASE, world.alice, agent.urn, world.alice,
    { scopes: [READ], heldScopes: [READ], audiences: [AUDIENCE] });
  const said = function (seen) {
    return JSON.stringify([seen.sub, seen.scope, seen.aud, seen.situation,
      seen.relationshipId, seen.subject, seen.actor, (seen.act || {}).sub]);
  };
  const model = await introspect(issued(await exchange(agent.client,
    await signIn(ALICE)), 'the exchange to compare with'));
  const after = await approvedBy(portal, agent.client, redirectUri);
  let last = '';
  for (const name of Object.keys(after)) {
    last = issued(await token(agent.client, after[name]), 'the ' + name);
    const seen = await introspect(last);
    job.check('12. with one, the token an exchange issues: the ' + name,
      function () {
        assert.strictEqual(seen.relationshipId, held.id);
        assert.strictEqual(said(seen), said(model));
      });
  }
  await kit.admin(BASE, '/agent-delegations/revoke', { id: held.id });
  const gone = await whoami(last, TOOL);
  job.check('12. and it is inactive once the delegation is revoked',
    function () {
      assert.strictEqual(gone.active, false, JSON.stringify(gone));
    });
  const front = await fetch(BASE + '/oauth2/authorize?' +
    new URLSearchParams({ client_id: agent.client, response_type: 'token',
      redirect_uri: redirectUri, scope: READ, state: 's' }),
  { redirect: 'manual' });
  job.check('12. the authorization endpoint issues it no token',
    function () {
      assert.ok(/error=unauthorized_client/.test(
        front.headers.get('location') || ''), front.status + ' ' +
        front.headers.get('location'));
    });
  const self = issued(await token(world.a.client, {
    grant_type: 'client_credentials', scope: READ, resource: AUDIENCE }),
  'the agent\'s own token');
  const reused = [await exchange(world.a.client, self),
    await exchange(world.b.client, self)];
  job.check('12. an agent\'s own token is nobody\'s subject token',
    function () {
      reused.forEach(function (r) {
        assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(r),
          r.status + ' ' + r.text.slice(0, 300));
      });
    });
  log.debug('Leaving ownClient().');
}

async function many() {
  log.debug('Entering many().');
  let last = null;
  let refresh = world.refresh;
  for (let i = 0; i < MANY; i += 1) {
    // Another subject token, so another exchange to remember.
    const fresh = await token(WEB, { grant_type: 'refresh_token',
      refresh_token: refresh });
    const person = issued(fresh, 'refresh ' + (i + 1));
    refresh = fresh.json.refresh_token || refresh;
    last = await exchange(world.a.client, person);
    if (last.status !== HttpStatus.OK) {
      assert.fail('exchange ' + (i + 1) + ' of ' + MANY + ': ' +
        last.text.slice(0, 300));
    }
  }
  job.check('6. exchange ' + MANY + ' is issued like the first',
    function () {
      issued(last, 'the last exchange');
    });
  log.debug('Leaving many().');
}

async function stopped() {
  log.debug('Entering stopped().');
  const denied = refusal(HttpStatus.UNAUTHORIZED, 'invalid_client');
  await kit.admin(BASE, '/agents/suspendCredential', { id: world.b.id,
    credential: world.b.credential });
  await kit.refusedAs(BASE, 'STS-AGENT-0161', function () {
    return token(world.b.client, { grant_type: 'client_credentials',
      scope: READ });
  }, denied);
  await kit.refusedAs(BASE, 'STS-AGENT-0161', function () {
    return kit.call('POST', BASE + '/oauth2/introspect',
      new URLSearchParams({ token: world.person, client_id: world.b.client,
        client_secret: secrets[world.b.client] }),
      { Accept: 'application/token-introspection+jwt' });
  }, denied);
  await kit.admin(BASE, '/agents/suspend', { id: world.a.id });
  const r = await exchange(world.a.client, world.person);
  job.check('7. neither a suspended credential nor a suspended agent is ' +
    'served', function () {
    assert.ok(denied(r), r.text.slice(0, 300));
  });
  log.debug('Leaving stopped().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent tokens (#3028)',
    overrides: { 'mail.transport': 'off' } });
  await registry.ensurePerson(BASE, ALICE, PASSWORD);
  await registry.ensurePerson(BASE, BOB, PASSWORD);
  await application(WEB, { oauthRedirectUri: [REDIRECT],
    oauthGrantType: ['authorization_code', 'refresh_token'],
    oauthResponseType: ['code'] });
  await application(TOOL, { oauthAudience: [AUDIENCE] });
  await application(OTHER, { oauthAudience: [ELSEWHERE] });
  world.alice = await kit.personDn(BASE, ALICE);
  world.bob = await kit.personDn(BASE, BOB);
  world.a = await agentClient('a');
  world.b = await agentClient('b');
  world.person = await signIn();
  await withoutDelegation();
  await overlap();
  await situations();
  await approvals();
  await renewal();
  await sessions();
  await atTheTool();
  await whoIsAnAgent();
  await held();
  await ownClient();
  await readAgain();
  await many();
  await stopped();
  assert.ok(job.checks >= 49, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
