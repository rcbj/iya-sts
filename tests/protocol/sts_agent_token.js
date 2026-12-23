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
// 8. What the person may use themselves bounds what the agent is issued: a
//    scope and an audience that each need a role are issued while the person
//    has it, and not once it is taken away, by an exchange or by a refresh.
// 9. The second agent's token names both agents in `act`. A third agent that
//    presents that token, chain and all, is issued nothing.
// 10. Revoking the first delegation refuses the second agent as well, and
//    ends the execution session of each.
// 11. A delegation past its expiry is refused.
// 12. Exchanges on one delegation at once, with its revocation among them:
//    each is issued on it or refused, and none is issued afterwards.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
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
const PASSWORD = 'Agent-' + kit.stamp() + '-9a!B';
const WEB = 'agx-web-' + STAMP;
const TOOL = 'agx-tool-' + STAMP;
const OTHER = 'agx-other-' + STAMP;
const AUDIENCE = 'https://' + TOOL + '.example.com/';
const ELSEWHERE = 'https://' + OTHER + '.example.com';
const REDIRECT = 'https://' + WEB + '.example.com/callback';
const READ = 'agx.read';
const WRITE = 'agx.write';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const MANY = 260;
// What needs a role: a permission of the tool's API, and another API.
const PAY = AUDIENCE + 'pay';
const VAULT = 'agx-vault-' + STAMP;
const VAULT_API = 'https://' + VAULT + '.example.com';
const PAYER = 'agx-payer-' + STAMP;
const KEEPER = 'agx-keeper-' + STAMP;
const AT_ONCE = 12;
const EXPIRES_MS = 4000;

const job = kit.counter(log);
const secrets = {};
const world = {};

async function application(identifier, fields) {
  log.debug('Entering application(). ' + identifier);
  secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
  await kit.admin(BASE, '/applications/create', { identifier: identifier,
    kind: 'oauth2-client', name: identifier, protocols: ['oauth2'],
    fields: Object.assign({ oauthClientId: [identifier],
      oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthAllowedScope: [READ, WRITE, PAY] }, fields) });
  log.debug('Leaving application().');
}

async function agentClient(name) {
  log.debug('Entering agentClient(). ' + name);
  const client = 'agx-' + name + '-' + STAMP;
  await application(client, {
    oauthAudience: ['https://' + client + '.example.com'],
    oauthGrantType: [EXCHANGE, 'client_credentials', 'refresh_token'],
    appDelegationSemantics: ['delegation', 'impersonation'],
    appAllowedToDelegateTo: [TOOL, OTHER, VAULT] });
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
async function signIn(scope) {
  log.debug('Entering signIn().');
  const granted = await chain.authorizationCode(BASE, { clientId: WEB,
    redirectUri: REDIRECT, username: ALICE, password: PASSWORD,
    scope: scope || READ + ' ' + WRITE, extra: { resource: AUDIENCE } });
  const r = await token(WEB, { grant_type: 'authorization_code',
    code: granted.code, redirect_uri: REDIRECT,
    code_verifier: granted.verifier });
  issued(r, 'the web application\'s code');
  world.refresh = r.json.refresh_token || world.refresh;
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
  const wider = await exchange(world.a.client, world.person,
    { scope: WRITE });
  job.check('2. a scope the delegation does not name is refused',
    function () {
      assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(wider),
        wider.text.slice(0, 300));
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
  // Read off the token itself, and not only what introspection says.
  const acting = payload(nested).act;
  job.check('9. the second agent\'s token nests both actors', function () {
    const told = JSON.stringify(acting);
    assert.ok(acting && acting.sub === world.b.urn, told);
    assert.ok(acting.act && acting.act.sub === world.a.urn, told);
    assert.strictEqual(acting.act.act, undefined, told);
    assert.strictEqual(seen.forAgent.act.sub, world.b.urn);
  });
  const third = await agentClient('third');
  await kit.host(BASE, world.alice, third.client);
  await kit.refusedAs(BASE, 'STS-AGENT-0105', function () {
    return exchange(third.client, nested);
  }, refusal(HttpStatus.BAD_REQUEST, 'invalid_request'));
  job.check('9. a presented chain gives a third agent nothing',
    function () {});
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

function payload(value) {
  log.debug('Entering payload().');
  const out = JSON.parse(Buffer.from(value.split('.')[1], 'base64url')
    .toString('utf8'));
  log.debug('Leaving payload().');
  return out;
}

function member(on, role) {
  log.debug('Entering member(). ' + role + ' ' + on);
  const out = kit.admin(BASE, '/roles/' + (on ? 'add' : 'remove') +
    '-member', { role: role, kind: 'user', member: ALICE });
  log.debug('Leaving member().');
  return out;
}

// The tool's permission and the vault, each behind a role of its own.
async function gatedApis() {
  log.debug('Entering gatedApis().');
  await kit.admin(BASE, '/applications/add', { application: TOOL,
    attribute: 'oauthRoleGatedPermission', value: 'pay' });
  await application(VAULT, { oauthAudience: [VAULT_API],
    appRequiredRole: [KEEPER],
    appAllowedToActOnBehalfOf: [WEB, TOOL] });
  for (const role of [PAYER, KEEPER]) {
    await kit.admin(BASE, '/roles/create-role', { role: role });
  }
  await kit.admin(BASE, '/roles/add-permission', { role: PAYER,
    permission: PAY });
  log.debug('Leaving gatedApis().');
}

async function heldNow() {
  log.debug('Entering heldNow().');
  await gatedApis();
  const agent = await agentClient('held');
  await kit.host(BASE, world.alice, agent.client);
  const bad = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  const grant = { delegator: world.alice, delegate: agent.urn,
    sponsor: world.alice, expiresAt: '2099-01-01T00:00:00Z',
    scopes: [READ, PAY], audiences: [AUDIENCE, VAULT_API],
    resources: [AUDIENCE, VAULT_API] };
  await kit.refusedAs(BASE, 'STS-AGENT-0416', function () {
    return kit.call('POST', BASE + '/admin-api/agent-delegations/grant',
      Object.assign({}, grant, { scopes: [READ] }));
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.ok === false;
  });
  await member(true, KEEPER);
  await member(true, PAYER);
  const row = (await kit.admin(BASE, '/agent-delegations/grant', grant))
    .relationship;
  job.check('8. an audience that needs a role is delegated only with it',
    function () {
      assert.deepStrictEqual(row.audiences, grant.audiences);
    });
  // `delegation`, so that the exchange policy judges the person by the
  // application the token came from, and not by the vault.
  const ask = async function (scope, resource, more) {
    return exchange(agent.client, await signIn(READ + ' ' + WRITE + ' ' +
      PAY), Object.assign({ scope: scope, resource: resource,
      exchange_semantics: 'delegation' }, more || {}));
  };
  // THE AGENT'S OWN CLIENT IS A BOUND TOO. The person holds the permission
  // and delegated it, and the client was never granted it.
  const early = await ask(READ + ' ' + PAY, AUDIENCE);
  job.check('8. a permission the agent\'s client was not granted is left out',
    function () {
      assert.strictEqual(payload(issued(early, 'the first')).scope, READ);
    });
  await kit.admin(BASE, '/applications/add', { application: agent.client,
    attribute: 'oauthDelegatedPermission', value: PAY });
  const renewable = { requested_token_type: TYPE + 'refresh_token' };
  const paid = await ask(READ + ' ' + PAY, AUDIENCE, renewable);
  const vault = await ask(READ, VAULT_API, renewable);
  job.check('8. with the roles, both are issued', function () {
    // On a token for its one API a permission is its bare name.
    assert.strictEqual(payload(issued(paid, 'payroll')).scope,
      READ + ' pay');
    assert.deepStrictEqual([].concat(payload(issued(vault, 'vault')).aud),
      [VAULT_API]);
  });
  const renewed = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: vault.json.refresh_token });
  issued(renewed, 'the vault\'s refresh');
  issued(await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: paid.json.refresh_token }), 'the payment\'s refresh');
  await member(false, PAYER);
  await member(false, KEEPER);
  const unpaid = await ask(PAY, AUDIENCE);
  const less = await ask(READ + ' ' + PAY, AUDIENCE);
  const shut = await ask(READ, VAULT_API);
  const stale = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: renewed.json.refresh_token ||
      vault.json.refresh_token });
  const read = await kit.call('GET', BASE +
    '/admin-api/agent-delegations?relationship=' + row.id);
  job.check('8. without its role the scope is not issued', function () {
    assert.ok(!unpaid.json.access_token, unpaid.text.slice(0, 300));
    assert.strictEqual(payload(issued(less, 'the rest')).scope, READ);
  });
  job.check('8. nor the audience, by an exchange or a refresh',
    function () {
      assert.ok(bad(shut), shut.text.slice(0, 300));
      assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_grant')(stale),
        stale.text.slice(0, 300));
    });
  job.check('8. and the delegation\'s own page says what is left',
    function () {
      assert.deepStrictEqual(read.json.relationship.audiences,
        grant.audiences);
      assert.deepStrictEqual(read.json.passesOn, { scopes: [READ],
        operations: [], audiences: [AUDIENCE], resources: [AUDIENCE] });
    });
  await member(true, KEEPER);
  const back = await ask(READ, VAULT_API);
  job.check('8. the role back, the audience is issued again', function () {
    issued(back, 'the vault again');
  });
  log.debug('Leaving heldNow().');
}

// Which of these agents has an execution session that is still live.
async function liveSessions(agents) {
  log.debug('Entering liveSessions().');
  const r = await kit.call('GET', BASE + '/admin-api/agent-sessions');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  const out = agents.map(function (agent) {
    return (r.json.sessions || []).some(function (one) {
      return one.live === true &&
        String(one.agentId).toLowerCase().indexOf(agent.id) >= 0;
    });
  });
  log.debug('Leaving liveSessions().');
  return out;
}

async function parentRevoked() {
  log.debug('Entering parentRevoked().');
  const pair = [await agentClient('above'), await agentClient('below')];
  for (const one of pair) {
    await kit.host(BASE, world.alice, one.client);
  }
  const terms = { scopes: [READ], audiences: [AUDIENCE] };
  const top = await kit.delegate(BASE, world.alice, pair[0].urn,
    world.alice, Object.assign({ depth: 2, delegates: [pair[1].urn] },
      terms));
  const child = await kit.delegate(BASE, pair[0].urn, pair[1].urn,
    world.alice, Object.assign({ parent: top.id, depth: 1 }, terms));
  // An exchange opens no session, so each agent's is opened here.
  for (const one of [[pair[0], top], [pair[1], child]]) {
    await kit.admin(BASE, '/agent-sessions/open', { agentId: one[0].urn,
      delegationId: one[1].id, audience: AUDIENCE });
  }
  const first = issued(await exchange(pair[0].client, await signIn()),
    'the parent agent');
  issued(await exchange(pair[1].client, first), 'the child agent');
  const before = await liveSessions(pair);
  // A token the child has not exchanged, bought before the revoke.
  const unused = issued(await exchange(pair[0].client, await signIn()),
    'the parent agent again');
  await kit.admin(BASE, '/agent-delegations/revoke', { id: top.id });
  const bad = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  const above = await exchange(pair[0].client, await signIn());
  const below = await exchange(pair[1].client, unused);
  const after = await liveSessions(pair);
  job.check('10. revoking the first delegation refuses both agents',
    function () {
      assert.ok(bad(above), above.text.slice(0, 300));
      assert.ok(bad(below), below.text.slice(0, 300));
    });
  job.check('10. and ends the session of each', function () {
    assert.deepStrictEqual(before, [true, true]);
    assert.deepStrictEqual(after, [false, false]);
  });
  log.debug('Leaving parentRevoked().');
}

async function expired() {
  log.debug('Entering expired().');
  const agent = await agentClient('brief');
  await kit.host(BASE, world.alice, agent.client);
  const people = [await signIn(), await signIn()];
  const until = Date.now() + EXPIRES_MS;
  await kit.delegate(BASE, world.alice, agent.urn, world.alice, {
    scopes: [READ], audiences: [AUDIENCE],
    expiresAt: new Date(until).toISOString() });
  const within = await exchange(agent.client, people[0]);
  await new Promise(function (resolve) {
    setTimeout(resolve, Math.max(0, until - Date.now()) + 1000);
  });
  const past = await exchange(agent.client, people[1]);
  job.check('11. a delegation is used before its expiry and not after',
    function () {
      issued(within, 'before the expiry');
      assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(past),
        past.text.slice(0, 300));
    });
  log.debug('Leaving expired().');
}

async function atOnce() {
  log.debug('Entering atOnce().');
  const agent = await agentClient('race');
  await kit.host(BASE, world.alice, agent.client);
  const row = await kit.delegate(BASE, world.alice, agent.urn, world.alice,
    { scopes: [READ], audiences: [AUDIENCE] });
  const people = [];
  for (let i = 0; i < 2 * AT_ONCE + 1; i += 1) {
    people.push(await signIn());
  }
  const together = await Promise.all(people.slice(0, AT_ONCE)
    .map(function (one) {
      return exchange(agent.client, one);
    }));
  job.check('12. ' + AT_ONCE + ' exchanges at once are each issued on it',
    function () {
      together.forEach(function (r, i) {
        const seen = payload(issued(r, 'exchange ' + i));
        assert.strictEqual(seen.relationshipId, row.id);
        assert.strictEqual(seen.scope, READ);
      });
    });
  const racing = people.slice(AT_ONCE, 2 * AT_ONCE).map(function (one) {
    return exchange(agent.client, one);
  });
  const revoking = kit.admin(BASE, '/agent-delegations/revoke',
    { id: row.id });
  const raced = await Promise.all(racing);
  await revoking;
  const late = await exchange(agent.client, people[2 * AT_ONCE]);
  const bad = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  job.check('12. with a revoke among them each is issued or refused, and ' +
    'none after it', function () {
    raced.forEach(function (r) {
      assert.ok(bad(r) || payload(issued(r, 'a race')).relationshipId ===
        row.id, r.text.slice(0, 300));
    });
    assert.ok(bad(late), late.text.slice(0, 300));
  });
  log.debug('Leaving atOnce().');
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
  await application(WEB, { oauthRedirectUri: [REDIRECT],
    oauthGrantType: ['authorization_code', 'refresh_token'],
    oauthResponseType: ['code'] });
  await application(TOOL, { oauthAudience: [AUDIENCE],
    oauthPermissionBaseUri: AUDIENCE, oauthPermission: ['pay'] });
  await application(OTHER, { oauthAudience: [ELSEWHERE] });
  world.alice = await kit.personDn(BASE, ALICE);
  world.a = await agentClient('a');
  world.b = await agentClient('b');
  world.person = await signIn();
  await withoutDelegation();
  await overlap();
  await situations();
  await approvals();
  await renewal();
  await heldNow();
  await parentRevoked();
  await expired();
  await atOnce();
  await many();
  await stopped();
  assert.ok(job.checks >= 24, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
