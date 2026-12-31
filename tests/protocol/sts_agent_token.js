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
// 13. Introspection reads the register again for every such cause.
// 14. What the person may use themselves bounds what the agent is issued: a
//    scope and an audience that each need a role are issued while the person
//    has it, and not once it is taken away, by an exchange or by a refresh.
// 15. The second agent's token names both agents in `act`. A third agent that
//    presents that token, chain and all, is issued nothing.
// 16. Revoking the first delegation refuses the second agent as well, and
//    ends the execution session of each.
// 17. A delegation past its expiry is refused.
// 18. Exchanges on one delegation at once, with its revocation among them:
//    each is issued on it or refused, and none is issued afterwards.
// 19. A plain assertion that names an agent of this realm is refused, with
//    the person's delegation and naming that person too. An agent from
//    outside is known by a workload authorization grant
//    (`sts_agent_platform.js`).
// 20. A client that held tokens for a person and for itself is recorded on an
//    agent. From then on none of them is active, refreshed, exchanged or
//    answered by UserInfo, and a code from before is not redeemed.
// 21. A person and an application of one name are two parties: the
//    delegation of one is not used for a token about the other, and the
//    application's own token is served on its own delegation.
//
// 22. A Kerberos ticket exchanged for in a session is on that session's record.
//
// SET UP AS AN INSTALLATION IS, so it runs in product mode as well: the tool
// defines what is delegated as permissions of its API, the person's token is
// for the web application, which delegates to the APIs, and each API accepts
// the agents' clients (`agent_exchange_kit.js` argues it). A scope is asked
// for and delegated by its identifier (`READ`), and a token for the tool
// carries its name (`READ_NAME`). An agent hands its work on with a token for
// the next agent's client (`handedTo()`), which is the application that then
// exchanges it.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const portalSignin = require('./portal_signin.js');
const registry = require('./sts_applications.js');
const facts = require('./service_facts.js');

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
const AUDIENCE = 'https://' + TOOL + '.example.com/';
const ELSEWHERE = 'https://' + OTHER + '.example.com';
const SITE = 'https://' + WEB + '.example.com/';
const REDIRECT = SITE + 'callback';
const READ_NAME = 'agx.read';
const WRITE_NAME = 'agx.write';
const READ = AUDIENCE + READ_NAME;
const WRITE = AUDIENCE + WRITE_NAME;
const KERBEROS = 'http://docs.oasis-open.org/wss/' +
  'oasis-wss-kerberos-token-profile-1.1#GSS_Kerberosv5_AP_REQ';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const TYPE = 'urn:ietf:params:oauth:token-type:';
const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const CIBA = 'urn:openid:params:grant-type:ciba';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ISSUER = 'https://agx-issuer-' + STAMP + '.example.com';
const MANY = 260;
// What needs a role: a permission of the tool's API, and another API.
const PAY = AUDIENCE + 'pay';
const VAULT = 'agx-vault-' + STAMP;
const VAULT_API = 'https://' + VAULT + '.example.com';
const PAYER = 'agx-payer-' + STAMP;
const KEEPER = 'agx-keeper-' + STAMP;
const READER = 'agx-reader-' + STAMP;
const AT_ONCE = 12;
const EXPIRES_MS = 4000;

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
      oauthAllowedScope: [READ, WRITE, PAY, 'openid'],
      oauthDelegatedPermission: [READ, WRITE] }, fields) });
  log.debug('Leaving application().');
}

async function agentClient(name, fields) {
  log.debug('Entering agentClient(). ' + name);
  const client = 'agx-' + name + '-' + STAMP;
  await application(client, Object.assign({
    oauthAudience: ['https://' + client + '.example.com'],
    oauthGrantType: [EXCHANGE, 'client_credentials', 'refresh_token'],
    appDelegationSemantics: ['delegation', 'impersonation'],
    appAllowedToDelegateTo: [TOOL, OTHER, VAULT] }, fields));
  for (const api of [TOOL, OTHER]) {
    await kit.admin(BASE, '/applications/add', { application: api,
      attribute: 'appAllowedToActOnBehalfOf', value: client });
  }
  const made = await kit.agent(BASE, ALICE, client, name + ' ' + STAMP);
  log.debug('Leaving agentClient().');
  return made;
}

function audienceOf(agent) {
  log.debug('Entering audienceOf().');
  log.debug('Leaving audienceOf().');
  return 'https://' + agent.client + '.example.com';
}

// `from`, holding a token for the application `source`, may be issued one
// for the client of `to`.
async function hands(source, from, to) {
  log.debug('Entering hands().');
  await kit.admin(BASE, '/applications/add', { application: source,
    attribute: 'appAllowedToDelegateTo', value: to.client });
  await kit.admin(BASE, '/applications/add', { application: to.client,
    attribute: 'appAllowedToActOnBehalfOf', value: from.client });
  log.debug('Leaving hands().');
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

async function introspect(value, ended, as) {
  log.debug('Entering introspect().');
  const client = as || TOOL;
  const r = await kit.call('POST', BASE + '/oauth2/introspect',
    new URLSearchParams({ token: value, client_id: client,
      client_secret: secrets[client] }));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.strictEqual(r.json.active, !ended, r.text.slice(0, 300));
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

// The token `from` is issued for the next agent, from `subject`.
async function handedTo(from, to, subject) {
  log.debug('Entering handedTo().');
  const r = await exchange(from.client, subject,
    { resource: audienceOf(to), scope: 'openid' });
  log.debug('Leaving handedTo().');
  return issued(r, 'a token for the next agent');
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
    scope: 'openid', extra: { resource: SITE } });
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
    world.alice, { scopes: [READ, 'openid'],
      heldScopes: [READ, WRITE, 'openid'],
      audiences: [AUDIENCE, audienceOf(world.b), audienceOf(world.c)],
      depth: 2, delegates: [world.b.urn] });
  const r = await exchange(world.a.client, world.person);
  world.forPerson = issued(r, 'the agent\'s exchange');
  const seen = await introspect(world.forPerson);
  job.check('2. the token is the overlap and names the relationship',
    function () {
      assert.strictEqual(seen.scope, READ_NAME);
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
    { resource: ELSEWHERE, scope: 'openid' });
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
    parent: world.first.id, scopes: [READ, 'openid'],
    heldScopes: [READ, 'openid'],
    audiences: [AUDIENCE, audienceOf(world.c)], depth: 1 });
  const own = issued(await token(world.a.client, {
    grant_type: 'client_credentials', scope: 'openid', resource: AUDIENCE }),
  'the agent\'s own token');
  const nested = issued(await exchange(world.b.client,
    await handedTo(world.a, world.b, await signIn())),
    'the second agent\'s exchange');
  const seen = { person: await introspect(world.person, false, WEB),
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
    assert.deepStrictEqual(seen.forAgent.relationshipAncestors,
                           [world.first.id]);
    assert.strictEqual(seen.forPerson.relationshipAncestors, undefined);
    assert.strictEqual(seen.forAgent.scope, READ_NAME);
  });
  // Read off the token itself, and not only what introspection says.
  const acting = payload(nested).act;
  job.check('15. the second agent\'s token nests both actors, and beneath ' +
    'them the web application Alice signed in to', function () {
    const told = JSON.stringify(acting);
    assert.ok(acting && acting.sub === world.b.urn, told);
    assert.ok(acting.act && acting.act.sub === world.a.urn, told);
    // rcbj, 2026-12-30: the chain goes back to the client the person signed
    // in to, named as a client is in the realm's mode.
    assert.ok(acting.act.act && String(acting.act.act.sub)
      .replace(/^urn:sts:client:/, '') === WEB, told);
    assert.strictEqual(acting.act.act.act, undefined, told);
    assert.strictEqual(seen.forAgent.act.sub, world.b.urn);
  });
  await kit.host(BASE, world.alice, world.c.client);
  const presented = await handedTo(world.b, world.c,
    await handedTo(world.a, world.b, await signIn()));
  await kit.refusedAs(BASE, 'STS-AGENT-0105', function () {
    return exchange(world.c.client, presented);
  }, refusal(HttpStatus.BAD_REQUEST, 'invalid_request'));
  job.check('15. a presented chain gives a third agent nothing',
    function () {});
  log.debug('Leaving situations().');
}

// An RFC 7523 assertion about the agent, `act` naming the person.
async function aboutAnAgent() {
  log.debug('Entering aboutAnAgent().');
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
    { kid: 'agx-' + STAMP, alg: 'RS256', use: 'sig' });
  await application('agx-issuer-' + STAMP, {
    oauthAssertionIssuer: [ISSUER],
    oauthAssertionJwks: JSON.stringify({ keys: [jwk] }) });
  const agent = await agentClient('sponsored', {
    oauthGrantType: [EXCHANGE, JWT_BEARER] });
  await kit.host(BASE, world.alice, agent.client);
  const present = function (claims) {
    const now = Math.floor(Date.now() / 1000);
    const input = [{ alg: 'RS256', typ: 'JWT', kid: jwk.kid },
      Object.assign({ iss: ISSUER, sub: agent.urn,
        aud: BASE + '/oauth2/token', iat: now, exp: now + 120,
        jti: crypto.randomUUID() }, claims)].map(function (part) {
      return Buffer.from(JSON.stringify(part)).toString('base64url');
    }).join('.');
    return token(agent.client, { grant_type: JWT_BEARER, resource: AUDIENCE,
      scope: READ + ' ' + WRITE, assertion: input + '.' +
        crypto.sign('sha256', Buffer.from(input), pair.privateKey)
          .toString('base64url') });
  };
  const named = { act: { sub: ALICE } };
  await kit.delegate(BASE, world.alice, agent.urn, world.alice,
    { scopes: [READ], heldScopes: [READ], audiences: [AUDIENCE] });
  for (const claims of [named, {}]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0601', function () {
      return present(claims);
    }, refusal(HttpStatus.BAD_REQUEST, 'invalid_grant'));
  }
  job.check('19. a plain assertion that names an agent is refused',
    function () {});
  log.debug('Leaving aboutAnAgent().');
}

async function approvals() {
  log.debug('Entering approvals().');
  const asking = await agentClient('asking');
  await kit.host(BASE, world.alice, asking.client);
  await kit.delegate(BASE, world.alice, asking.urn, world.alice, {
    scopes: [READ], heldScopes: [READ], audiences: [AUDIENCE],
    approval: 'ciba' });
  const person = await signIn();
  const unapproved = await exchange(asking.client, person);
  job.check('4. a token is refused without a required approval',
    function () {
      assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_request')(
        unapproved), unapproved.text.slice(0, 300));
    });
  // It would be for a server elsewhere, and nobody listed one (#3517).
  await kit.refusedAs(BASE, 'STS-AGENT-0972', function () {
    return exchange(asking.client, person,
      { requested_token_type: TYPE + 'wag', audience: AUDIENCE });
  }, refusal(HttpStatus.BAD_REQUEST, 'invalid_target'));
  job.check('4. an exchange issues no workload grant for the API itself',
    function () {});
  await kit.refusedAs(BASE, 'STS-AGENT-0902', function () {
    return exchange(asking.client, person,
      { requested_token_type: TYPE + 'id-jag' });
  }, refusal(HttpStatus.BAD_REQUEST, 'invalid_request'));
  job.check('4. an access token is not an identity assertion',
    function () {});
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
      assert.strictEqual(seen.scope, READ_NAME);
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
  const terms = { scopes: [READ, 'openid'], heldScopes: [READ, 'openid'],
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
    ['another audience', agent.client, p1,
      { resource: ELSEWHERE, scope: 'openid' }],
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
  const log1 = await kit.auditRows(BASE, 'session=' +
    encodeURIComponent(one.id), function (all) {
    return all.length > 0;
  });
  job.check('8. and the audit log finds it by the same id', function () {
    assert.ok(log1.rows.length > 0, log1.text.slice(0, 300));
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
  const above = await agentClient('upper');
  const below = await agentClient('lower');
  await kit.host(BASE, world.alice, above.client);
  await kit.host(BASE, world.alice, below.client);
  await hands(WEB, above, below);
  const terms = { scopes: [READ, 'openid'], heldScopes: [READ, 'openid'],
    audiences: [AUDIENCE, audienceOf(below)] };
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
    made.value = issued(await exchange(below.client,
      await handedTo(above, below, await signIn(ALICE))),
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

// A ticket carries no session claim, so its session's record is the only
// place that says which one it was issued in.
async function asTicket() {
  log.debug('Entering asTicket().');
  const agent = await agentClient('ticket');
  await kit.host(BASE, world.alice, agent.client);
  const spn = 'HTTP/ticket-' + STAMP + '.example.com';
  const service = 'https://ticket-' + STAMP + '.example.com';
  await kit.admin(BASE, '/kerberos/principals/create-service', { spn: spn });
  const listed = await kit.call('GET', BASE + '/admin-api/applications?q=' +
    encodeURIComponent('ticket-' + STAMP + '.example.com'));
  const id = (listed.text.match(new RegExp('HTTP/ticket-' + STAMP +
    '\\.example\\.com@[A-Za-z0-9.-]+')) || [])[0];
  assert.ok(id, 'the service\'s entry: ' + listed.text.slice(0, 400));
  await kit.admin(BASE, '/applications/add', { application: id,
    attribute: 'oauthAudience', value: service });
  for (const from of [agent.client, WEB]) {
    await kit.admin(BASE, '/applications/add', { application: from,
      attribute: 'appAllowedToDelegateTo', value: id });
  }
  await kit.admin(BASE, '/applications/add', { application: id,
    attribute: 'appAllowedToActOnBehalfOf', value: agent.client });
  const held = await kit.delegate(BASE, world.alice, agent.urn, world.alice,
    { scopes: [READ], heldScopes: [READ], audiences: [service] });
  const session = await kit.openSession(BASE, agent.urn, held.id, service);
  await kit.admin(BASE, '/config/set', {
    key: 'oauth2.tokenExchangeKerberosOutput', value: true });
  const r = await exchange(agent.client, await signIn(), {
    resource: service, scope: READ, requested_token_type: KERBEROS,
    agent_session: session.id });
  await kit.admin(BASE, '/config/reset', {
    key: 'oauth2.tokenExchangeKerberosOutput' });
  const about = await kit.session(BASE, session.id);
  job.check('22. a Kerberos ticket an agent exchanged for is an issuance ' +
    'of its session', function () {
    assert.strictEqual(r.json.issued_token_type, KERBEROS,
      r.text.slice(0, 400));
    const ref = crypto.createHash('sha1').update(Buffer.from(
      r.json.access_token, 'base64url')).digest('base64');
    assert.deepStrictEqual(about.correlation.events.filter(function (one) {
      return one.kind === 'issuance';
    }).map(function (one) {
      return one.ref;
    }), [ref], JSON.stringify(about.correlation.events));
  });
  log.debug('Leaving asTicket().');
}

async function atTheTool() {
  log.debug('Entering atTheTool().');
  // The person's own token, for the web application and not for the tool.
  const granted = await chain.authorizationCode(BASE, { clientId: WEB,
    redirectUri: REDIRECT, username: ALICE, password: PASSWORD,
    scope: 'openid', extra: { resource: ELSEWHERE } });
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
  // An agent nobody delegated to, so that only the name can be refused.
  const fresh = await agentClient('named');
  const impostor = 'cn=' + fresh.id + ',ou=secret-agents,' + base;
  await kit.refusedAs(BASE, 'STS-AGENT-0081', function () {
    return kit.call('POST', BASE + '/admin-api/agent-delegations/grant', {
      delegator: world.alice, delegate: impostor, sponsor: world.alice,
      expiresAt: '2099-01-01T00:00:00Z', scopes: [READ],
      heldScopes: [READ], audiences: [AUDIENCE], resources: [AUDIENCE],
      operations: ['read'] });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.ok === false;
  });
  job.check('10. a DN under another OU is not an agent', function () {});
  const direct = await token(world.a.client, { grant_type: EXCHANGE,
    subject_token: await signIn(), subject_token_type: TYPE +
      'access_token', resource: ELSEWHERE, scope: 'openid' });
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
  // Sent back to the client in development. In product a person who has not
  // signed in is sent nowhere by a refusal (RFC 9700 section 4.11.2).
  await kit.refusedAs(BASE, 'STS-AGENT-0399', async function () {
    const front = await fetch(BASE + '/oauth2/authorize?' +
      new URLSearchParams({ client_id: agent.client, response_type: 'token',
        redirect_uri: redirectUri, scope: READ, state: 's' }),
    { redirect: 'manual' });
    return { status: front.status, json: {},
             text: String(front.headers.get('location') || '') };
  }, function (r) {
    return r.text ? /error=unauthorized_client/.test(r.text)
      : r.status === HttpStatus.BAD_REQUEST;
  });
  job.check('12. the authorization endpoint issues it no token',
    function () {});
  // For no API, so that nothing but whose it is can refuse it.
  const self = issued(await token(world.a.client, {
    grant_type: 'client_credentials', scope: 'openid' }),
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

async function namesakes() {
  log.debug('Entering namesakes().');
  const itself = 'https://' + ALICE + '.example.com';
  await application(ALICE, { oauthAudience: [itself],
    appAllowedToDelegateTo: [TOOL],
    oauthGrantType: ['client_credentials'] });
  const dn = 'cn=' + ALICE + ',ou=applications,' +
    world.alice.replace(/^[^,]+,[^,]+,/, '');
  const terms = { scopes: [READ], heldScopes: [READ],
    audiences: [AUDIENCE] };
  // An application holds an API's permission through a role. A person holds
  // this one without.
  await kit.admin(BASE, '/roles/create-role', { role: READER });
  await kit.admin(BASE, '/roles/add-permission', { role: READER,
    permission: READ });
  await kit.admin(BASE, '/roles/add-member', { role: READER,
    kind: 'application', member: ALICE });
  const hers = await agentClient('hers');
  const its = await agentClient('its');
  await kit.host(BASE, world.alice, hers.client);
  await kit.host(BASE, world.alice, its.client);
  await kit.delegate(BASE, world.alice, hers.urn, world.alice, terms);
  const own = await kit.delegate(BASE, dn, its.urn, world.alice, terms);
  const about = async function () {
    return issued(await token(ALICE, { grant_type: 'client_credentials',
      scope: 'openid', resource: itself }), 'the application\'s own token');
  };
  const refused = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  const person = await signIn();
  const service = await about();
  await kit.refusedAs(BASE, 'STS-AGENT-0105', function () {
    return exchange(hers.client, service);
  }, refused);
  await kit.refusedAs(BASE, 'STS-AGENT-0105', function () {
    return exchange(its.client, person);
  }, refused);
  job.check('21. a delegation is not used for its maker\'s namesake',
    function () {});
  issued(await exchange(hers.client, person), 'the person\'s own');
  const seen = await introspect(issued(await exchange(its.client, service),
    'the application\'s own'));
  job.check('21. and each is served on its own', function () {
    assert.strictEqual(seen.relationshipId, own.id);
  });
  log.debug('Leaving namesakes().');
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
async function gatedApis(agent) {
  log.debug('Entering gatedApis().');
  await kit.admin(BASE, '/applications/add', { application: TOOL,
    attribute: 'oauthRoleGatedPermission', value: 'pay' });
  await application(VAULT, { oauthAudience: [VAULT_API],
    appRequiredRole: [KEEPER],
    appAllowedToActOnBehalfOf: [WEB, TOOL, agent.client] });
  for (const role of [PAYER, KEEPER]) {
    await kit.admin(BASE, '/roles/create-role', { role: role });
  }
  await kit.admin(BASE, '/roles/add-permission', { role: PAYER,
    permission: PAY });
  log.debug('Leaving gatedApis().');
}

async function heldNow() {
  log.debug('Entering heldNow().');
  const agent = await agentClient('held');
  await gatedApis(agent);
  await kit.host(BASE, world.alice, agent.client);
  const bad = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  const grant = { delegator: world.alice, delegate: agent.urn,
    sponsor: world.alice, expiresAt: '2099-01-01T00:00:00Z',
    scopes: [READ, PAY, 'openid'], audiences: [AUDIENCE, VAULT_API],
    resources: [AUDIENCE, VAULT_API], operations: ['read'] };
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
  job.check('14. an audience that needs a role is delegated only with it',
    function () {
      assert.deepStrictEqual(row.audiences, grant.audiences);
    });
  // `delegation`, so that the exchange policy judges the person by the
  // application the token came from, and not by the vault.
  const ask = async function (scope, resource, more) {
    return exchange(agent.client, await signIn(), Object.assign({
      scope: scope, resource: resource,
      exchange_semantics: 'delegation' }, more || {}));
  };
  // THE AGENT'S OWN CLIENT IS A BOUND TOO. The person holds the permission
  // and delegated it, and the client was never granted it.
  const early = await ask(READ + ' ' + PAY, AUDIENCE);
  job.check('14. a permission the agent\'s client was not granted is left out',
    function () {
      assert.strictEqual(payload(issued(early, 'the first')).scope,
        READ_NAME);
    });
  await kit.admin(BASE, '/applications/add', { application: agent.client,
    attribute: 'oauthDelegatedPermission', value: PAY });
  const renewable = { requested_token_type: TYPE + 'refresh_token' };
  const paid = await ask(READ + ' ' + PAY, AUDIENCE, renewable);
  const vault = await ask('openid', VAULT_API, renewable);
  job.check('14. with the roles, both are issued', function () {
    // On a token for its one API a permission is its bare name.
    assert.strictEqual(payload(issued(paid, 'payroll')).scope,
      READ_NAME + ' pay');
    assert.deepStrictEqual([].concat(payload(issued(vault, 'vault')).aud),
      [VAULT_API]);
  });
  const renewed = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: vault.json.refresh_token });
  issued(renewed, 'the vault\'s refresh');
  // Product mode revokes what a person was issued when a role of theirs is
  // taken away. Development narrows it to the scopes still held.
  const product = await facts.isProduct(BASE + '/admin-api');
  const again = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: paid.json.refresh_token });
  issued(again, 'the payment\'s refresh');
  // Product mode replaces a refresh token when it is used.
  const refresh = again.json.refresh_token || paid.json.refresh_token;
  const payOnly = issued(await ask(PAY, AUDIENCE), 'the payment alone');
  const full = await introspect(paid.json.access_token);
  // Its own client asks about a refresh token: no API is told of one.
  const renews = await introspect(refresh, false,
                                  agent.client);
  await member(false, PAYER);
  const narrowed = await introspect(paid.json.access_token, product);
  const renewsLess = await introspect(refresh, product,
                                      agent.client);
  const emptied = await introspect(payOnly, true);
  await member(false, KEEPER);
  const shutOut = await introspect(renewed.json.access_token, true);
  job.check('14. a token has the scopes the person still holds, and is ' +
    'not active with none', function () {
    assert.strictEqual(full.scope, READ_NAME + ' pay');
    assert.strictEqual(narrowed.active, !product, JSON.stringify(narrowed));
    assert.strictEqual(narrowed.scope, product ? undefined : READ_NAME);
    assert.strictEqual(renews.scope.split(' ').length, 2, renews.scope);
    // A refresh token is for no API, so it has what was granted.
    assert.strictEqual(renewsLess.scope, product ? undefined : READ);
    assert.strictEqual(emptied.active, false, JSON.stringify(emptied));
  });
  job.check('14. nor for an API the person may no longer use', function () {
    assert.strictEqual(shutOut.active, false, JSON.stringify(shutOut));
  });
  const unpaid = await ask(PAY, AUDIENCE);
  const less = await ask(READ + ' ' + PAY, AUDIENCE);
  const shut = await ask('openid', VAULT_API);
  const stale = await token(agent.client, { grant_type: 'refresh_token',
    refresh_token: renewed.json.refresh_token ||
      vault.json.refresh_token });
  const read = await kit.call('GET', BASE +
    '/admin-api/agent-delegations?relationship=' + row.id);
  job.check('14. without its role the scope is not issued', function () {
    assert.ok(!unpaid.json.access_token, unpaid.text.slice(0, 300));
    assert.strictEqual(payload(issued(less, 'the rest')).scope,
      READ_NAME);
  });
  job.check('14. nor the audience, by an exchange or a refresh',
    function () {
      assert.ok(bad(shut), shut.text.slice(0, 300));
      assert.ok(refusal(HttpStatus.BAD_REQUEST, 'invalid_grant')(stale),
        stale.text.slice(0, 300));
    });
  job.check('14. and the delegation\'s own page says what is left',
    function () {
      assert.deepStrictEqual(read.json.relationship.audiences,
        grant.audiences);
      assert.deepStrictEqual(read.json.passesOn, {
        scopes: [READ, 'openid'], operations: ['read'], audiences: [AUDIENCE],
        resources: [AUDIENCE] });
    });
  await member(true, KEEPER);
  const back = await ask('openid', VAULT_API);
  job.check('14. the role back, the audience is issued again', function () {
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
  await hands(WEB, pair[0], pair[1]);
  const terms = { scopes: [READ, 'openid'],
    audiences: [AUDIENCE, audienceOf(pair[1])] };
  const top = await kit.delegate(BASE, world.alice, pair[0].urn,
    world.alice, Object.assign({ depth: 2, delegates: [pair[1].urn] },
      terms));
  await kit.delegate(BASE, pair[0].urn, pair[1].urn,
    world.alice, Object.assign({ parent: top.id, depth: 1 }, terms));
  // Each exchange opens the session it runs in.
  const first = await handedTo(pair[0], pair[1], await signIn());
  issued(await exchange(pair[1].client, first), 'the child agent');
  const before = await liveSessions(pair);
  // A token the child has not exchanged, bought before the revoke.
  const unused = await handedTo(pair[0], pair[1], await signIn());
  await kit.admin(BASE, '/agent-delegations/revoke', { id: top.id });
  const bad = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  const above = await exchange(pair[0].client, await signIn());
  const below = await exchange(pair[1].client, unused);
  const after = await liveSessions(pair);
  job.check('16. revoking the first delegation refuses both agents',
    function () {
      assert.ok(bad(above), above.text.slice(0, 300));
      assert.ok(bad(below), below.text.slice(0, 300));
    });
  job.check('16. and ends the session of each', function () {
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
  job.check('17. a delegation is used before its expiry and not after',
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
  for (let i = 0; i < 3 * AT_ONCE + 1; i += 1) {
    people.push(await signIn());
  }
  const together = await Promise.all(people.slice(0, AT_ONCE)
    .map(function (one) {
      return exchange(agent.client, one);
    }));
  job.check('18. ' + AT_ONCE + ' exchanges at once are each issued on it',
    function () {
      together.forEach(function (r, i) {
        const seen = payload(issued(r, 'exchange ' + i));
        assert.strictEqual(seen.relationshipId, row.id);
        assert.strictEqual(seen.scope, READ_NAME);
      });
    });
  const read = function (answers) {
    log.debug('Entering read().');
    log.debug('Leaving read().');
    return answers.map(function (r) {
      return payload(issued(r, 'an exchange at once'));
    });
  };
  // What the records of the sessions these tokens name say was issued.
  const recorded = async function (tokens) {
    log.debug('Entering recorded().');
    const out = [];
    for (const id of new Set(tokens.map(function (one) {
      return one.sessionId;
    }))) {
      const kept = await kit.session(BASE, id);
      kept.correlation.events.forEach(function (event) {
        if (event.kind === 'issuance') {
          out.push(id + ' ' + event.ref);
        }
      });
    }
    log.debug('Leaving recorded(). ' + out.length);
    return out.sort();
  };
  const named = function (tokens) {
    log.debug('Entering named().');
    log.debug('Leaving named().');
    return tokens.map(function (one) {
      return one.sessionId + ' ' + one.jti;
    }).sort();
  };
  // The first exchanges find no session. Each process that answers one opens
  // its own, and every token is in the record of the session it names.
  const first = read(together);
  const opened = await recorded(first);
  job.check('18. in a session whose record names it', function () {
    assert.deepStrictEqual(opened, named(first));
  });
  // The next find one, and each request writes to its record. None may be
  // rolled back over another, and none may leave its token out of it.
  const next = read(await Promise.all(people.slice(2 * AT_ONCE, 3 * AT_ONCE)
    .map(function (one) {
      return exchange(agent.client, one);
    })));
  const kept = await recorded(next);
  job.check('18. the next are in one session, whose record names them all',
    function () {
      assert.strictEqual(new Set(next.map(function (one) {
        return one.sessionId;
      })).size, 1);
      assert.deepStrictEqual(kept, named(next.concat(first.filter(
        function (one) {
          return one.sessionId === next[0].sessionId;
        }))));
    });
  const racing = people.slice(AT_ONCE, 2 * AT_ONCE).map(function (one) {
    return exchange(agent.client, one);
  });
  const revoking = kit.admin(BASE, '/agent-delegations/revoke',
    { id: row.id });
  const raced = await Promise.all(racing);
  await revoking;
  const late = await exchange(agent.client, people[3 * AT_ONCE]);
  const bad = refusal(HttpStatus.BAD_REQUEST, 'invalid_request');
  job.check('18. with a revoke among them each is issued or refused, and ' +
    'none after it', function () {
    raced.forEach(function (r) {
      assert.ok(bad(r) || payload(issued(r, 'a race')).relationshipId ===
        row.id, r.text.slice(0, 300));
    });
    assert.ok(bad(late), late.text.slice(0, 300));
  });
  log.debug('Leaving atOnce().');
}

// A client with every kind of token it can hold, and then an agent's.
async function formerly() {
  log.debug('Entering formerly().');
  const client = 'agx-former-' + STAMP;
  const redirectUri = 'https://' + client + '.example.com/callback';
  await application(client, { oauthRedirectUri: [redirectUri],
    oauthResponseType: ['code'], oauthAudience: ['https://' + client +
      '.example.com'], appAllowedToDelegateTo: [TOOL],
    appDelegationSemantics: ['delegation', 'impersonation'],
    oauthGrantType: ['authorization_code', 'refresh_token', EXCHANGE,
      'client_credentials'] });
  const authorize = function (scope, extra) {
    return chain.authorizationCode(BASE, { clientId: client,
      redirectUri: redirectUri, username: ALICE, password: PASSWORD,
      scope: scope, extra: extra });
  };
  const redeem = function (granted) {
    return token(client, { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirectUri,
      code_verifier: granted.verifier });
  };
  await kit.admin(BASE, '/roles/add-member', { role: READER,
    kind: 'application', member: client });
  const read = 'openid ' + READ;
  const signedIn = await redeem(await authorize(read,
    { resource: AUDIENCE }));
  const held = { 'the person\'s access token':
    issued(signedIn, 'the code of an ordinary client'),
  'the person\'s token for UserInfo': issued(await redeem(
    await authorize('openid', {})), 'a second code'),
  'the refresh token': signedIn.json.refresh_token,
  'the client\'s own token': issued(await token(client, {
    grant_type: 'client_credentials', scope: READ, resource: AUDIENCE }),
  'its own token') };
  const unspent = await authorize(read, { resource: AUDIENCE });
  const userinfo = function () {
    return kit.call('GET', BASE + '/oauth2/userinfo', undefined, {
      Authorization: 'Bearer ' +
        held['the person\'s token for UserInfo'] });
  };
  for (const what of Object.keys(held)) {
    // Its own client asks: no API is told of a token that is not for it.
    await introspect(held[what], false, client);
  }
  assert.strictEqual((await userinfo()).status, HttpStatus.OK);
  await kit.agent(BASE, ALICE, client, 'former ' + STAMP);
  for (const what of Object.keys(held)) {
    await introspect(held[what], true, client);
    job.check('20. ' + what + ' is inactive once its client is an agent\'s',
      function () {});
  }
  const answers = {
    'UserInfo': [await userinfo(), HttpStatus.UNAUTHORIZED],
    'a refresh': [await token(client, { grant_type: 'refresh_token',
      refresh_token: held['the refresh token'] }), HttpStatus.BAD_REQUEST],
    'a code from before': [await redeem(unspent), HttpStatus.BAD_REQUEST],
    'an exchange': [await exchange(client,
      held['the person\'s access token']), HttpStatus.BAD_REQUEST],
    'another client\'s exchange': [await exchange(world.a.client,
      held['the client\'s own token']), HttpStatus.BAD_REQUEST]
  };
  Object.keys(answers).forEach(function (what) {
    job.check('20. ' + what + ' is refused', function () {
      const r = answers[what][0];
      assert.ok(r.status === answers[what][1] &&
        !(r.json && r.json.access_token), r.status + ' ' +
        r.text.slice(0, 300));
    });
  });
  const counts = function (all, text) {
    return /\b5 token\(s\) revoked/.test(text);
  };
  const audited = await kit.auditRows(BASE, 'per=500&' +
    'action=oauth2.authorization-change-revoked', counts);
  job.check('20. the audit log counts them and names none', function () {
    assert.ok(counts(audited.rows, audited.text),
      audited.text.slice(0, 600));
    ['the person\'s access token', 'the client\'s own token'].forEach(
      function (what) {
        assert.ok(audited.text.indexOf(payload(held[what]).jti) < 0, what);
      });
  });
  log.debug('Leaving formerly().');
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
    // A KDC of its own, or there is no key to make a ticket with.
    overrides: { 'mail.transport': 'off', 'krb5.enabled': true,
                 'krb5.realm': REALM.toUpperCase() + '.TEST' } });
  // Section 14 is about the role that gates `pay`, and not an approval of it.
  await kit.classify(BASE, kit.CLASSES + ',pay=read');
  await registry.ensurePerson(BASE, ALICE, PASSWORD);
  await registry.ensurePerson(BASE, BOB, PASSWORD);
  // First: a permission is defined before it is granted.
  await application(TOOL, { oauthAudience: [AUDIENCE],
    oauthPermissionBaseUri: AUDIENCE,
    oauthPermission: [READ_NAME, WRITE_NAME, 'pay'],
    oauthDelegatedPermission: [], appAllowedToDelegateTo: [OTHER] });
  await application(OTHER, { oauthAudience: [ELSEWHERE] });
  await application(WEB, { oauthRedirectUri: [REDIRECT],
    oauthAudience: [SITE], appAllowedToDelegateTo: [TOOL, OTHER, VAULT],
    oauthGrantType: ['authorization_code', 'refresh_token'],
    oauthResponseType: ['code'] });
  world.alice = await kit.personDn(BASE, ALICE);
  world.bob = await kit.personDn(BASE, BOB);
  world.a = await agentClient('a');
  world.b = await agentClient('b');
  world.c = await agentClient('c');
  await hands(WEB, world.a, world.b);
  await hands(world.b.client, world.b, world.c);
  world.person = await signIn();
  await withoutDelegation();
  await overlap();
  await situations();
  await aboutAnAgent();
  await approvals();
  await renewal();
  await sessions();
  await asTicket();
  await atTheTool();
  await whoIsAnAgent();
  await held();
  await ownClient();
  await namesakes();
  await readAgain();
  await heldNow();
  await parentRevoked();
  await expired();
  await atOnce();
  await many();
  await formerly();
  await stopped();
  assert.ok(job.checks >= 81, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
