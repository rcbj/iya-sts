// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_idjag.js
//
// ===========================================================================
// A PERSON WHO SIGNED IN ELSEWHERE, AND THE AGENT WORKING FOR THEM (#3028,
// section 20), OVER HTTP.
//
// Another organisation's identity provider signs an Identity Assertion
// Authorization Grant with its own key. Each thing wrong with one is its own
// refusal, and every other fact stays right.
//
// 1. The person is the one whose account is linked to that subject at that
//    issuer. A name in the assertion is nobody.
// 2. The client is the assertion's own, it authenticated, and it is an
//    agent's. An `act` names that agent or the assertion is refused.
// 3. The person delegated to the agent: a scope they did not, or no
//    delegation at all, is refused, and none is made.
// 4. What is issued is the person's, by the agent, bound to its key, for no
//    longer than the assertion, and has no refresh token.
// 5. The agent exchanges it: who it began with at the other issuer is still
//    on it, it lives no longer, and it still has no refresh token.
// 6. A Transaction Token of it, and every replacement, says the same and
//    lives no longer. The realm's policy may name the issuers it is for.
// 7. Where that issuer has several tenants, all three name the tenant.
// 8. This realm's own authorization server issues an identity assertion
//    from an ID Token or a refresh token, and not from an access token.
//
// `local: true`. The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const facts = require('./service_facts.js');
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

const log = require('bunyan').createLogger({ name: 'sts_agent_idjag',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const job = kit.counter(log);

function refused(error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  return function (r) {
    return r.status === HttpStatus.BAD_REQUEST && r.json.error === error &&
      !r.json.access_token;
  };
}

const REALM = ('agj' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const TARGET = BASE + '/oauth2/token';
const LOGIN = 'login-' + STAMP;
const SUBJECT = 'person-' + STAMP;
const TXN_POLICY = 'transaction-token-issuance';
const state = {};

async function setUp() {
  log.debug('Entering setUp().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'identity assertions (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const world = await exchanges.world(BASE);
  const about = await kit.call('GET', BASE +
    '/.well-known/oauth-authorization-server');
  state.world = world;
  state.issuer = about.json.issuer;
  state.outside = platforms.issuer('https://login-' + STAMP +
    '.example.com');
  state.holder = platforms.issuer('holder');
  // Also for its own address: the token it exchanges again is for itself,
  // in the one session that was opened for that address.
  state.agent = await world.agent('desk', true);
  state.own = 'https://' + state.agent.client + '.example.com';
  state.agent.delegation = (await kit.delegate(BASE, world.dn,
    state.agent.urn, world.dn, { scopes: [world.scope, 'openid'],
      heldScopes: [world.scope, 'openid'],
      audiences: [world.audience, state.own],
      operations: ['read', 'list'] })).id;
  // A scope the client may ask for and the person did not delegate.
  await kit.admin(BASE, '/applications/add', {
    application: state.agent.client, attribute: 'oauthAllowedScope',
    value: 'email' });
  state.other = await world.agent('other');
  await kit.admin(BASE, '/federation/create', { id: LOGIN,
    role: 'service-provider', protocol: 'oidc',
    peer: state.outside.issuer });
  await kit.admin(BASE, '/agent-platforms/register', {
    name: 'Partner sign-in', profile: 'id-jag',
    issuer: state.outside.issuer,
    jwks: JSON.stringify(state.outside.jwks), federation: LOGIN,
    scopes: [world.scope, 'openid', 'email'],
    audiences: [world.audience, state.own] });
  log.debug('Leaving setUp().');
}

function grant(claims, header) {
  log.debug('Entering grant().');
  log.debug('Leaving grant().');
  // Bound to the agent's key, which product mode requires (#3513).
  return state.outside.sign(Object.assign({ aud: state.issuer,
    sub: SUBJECT, client_id: state.agent.client,
    cnf: { jkt: state.holder.jkt } }, claims),
  Object.assign({ typ: platforms.ID_JAG }, header));
}

// One grant from the agent's client, its key proven; `form` goes over it.
function redeem(claims, form, client) {
  log.debug('Entering redeem().');
  log.debug('Leaving redeem().');
  return state.world.token(client || state.agent.client, Object.assign({
    grant_type: platforms.DPOP_GRANT, scope: state.world.scope,
    resource: state.world.audience, assertion: grant(claims) }, form),
  undefined, { DPoP: state.holder.proof(TARGET) });
}

async function refusals() {
  log.debug('Entering refusals().');
  await kit.refusedAs(BASE, 'STS-AGENT-0622', function () {
    return redeem({ sub: state.world.username });
  }, refused('access_denied'));
  job.check('1. a subject that is a local person\'s name is nobody',
    function () {});
  await kit.refusedAs(BASE, 'STS-AGENT-0622', function () {
    return redeem({});
  }, refused('access_denied'));
  job.check('1. a subject nobody is linked to is nobody', function () {});
  await kit.admin(BASE, '/users/federation-link', {
    user: state.world.username, relationship: LOGIN, subject: SUBJECT });
  // Product refuses a client that did not authenticate before it reads a
  // grant, and development at the grant.
  const product = await facts.isProduct(BASE + '/admin-api');
  await kit.refusedAs(BASE, product ? 'STS-OAUTH-0019' : 'STS-AGENT-0621',
    function () {
      return redeem({}, { client_secret: '' });
    }, function (r) {
      // Either way invalid_client (ID-JAG section 4.4, #3682).
      return !r.json.access_token &&
        r.status === HttpStatus.UNAUTHORIZED &&
        r.json.error === 'invalid_client';
    });
  job.check('2. a grant whose client did not authenticate is refused',
    function () {});
  const cases = [
    ['STS-AGENT-0621', 'from another agent\'s client', {}, {},
      state.other.client],
    ['STS-AGENT-0623', 'naming another actor',
      { act: { sub: state.other.client } }],
    ['STS-AGENT-0623', 'naming the agent by its local identifier',
      { act: { sub: state.agent.urn } }],
    ['STS-AGENT-0946', 'bound to another key',
      { cnf: { jkt: 'B'.repeat(43) } }]
  ];
  for (const one of cases) {
    await kit.refusedAs(BASE, one[0], function () {
      return redeem(one[2], one[3], one[4]);
    }, refused('invalid_grant'));
    job.check('2. a grant ' + one[1] + ' is refused', function () {});
  }
  await kit.refusedAs(BASE, 'STS-AGENT-0106', function () {
    return redeem({}, { scope: 'email' });
  }, refused('invalid_scope'));
  job.check('3. a scope the person did not delegate is refused',
    function () {});
  const alone = await state.world.agent('alone', true);
  await kit.refusedAs(BASE, 'STS-AGENT-0398', function () {
    return redeem({ client_id: alone.client }, {}, alone.client);
  }, refused('access_denied'));
  const lone = await state.world.agent('empty', true);
  const bare = await state.world.empty(lone, function () {
    return redeem({ client_id: lone.client }, {}, lone.client);
  });
  job.check('3. nor does one whose delegation would list no operations',
    function () {
      assert.ok(bare.status === HttpStatus.BAD_REQUEST &&
        bare.json.error === 'access_denied', bare.text.slice(0, 300));
    });
  // Had the first one made a delegation, the second would be issued on it.
  await kit.refusedAs(BASE, 'STS-AGENT-0398', function () {
    return redeem({ client_id: alone.client }, {}, alone.client);
  }, refused('access_denied'));
  job.check('3. and an agent nobody delegated to gets nothing, the second ' +
    'time too', function () {});
  log.debug('Leaving refusals().');
}

async function issued() {
  log.debug('Entering issued().');
  const got = await redeem({});
  const claims = exchanges.issued(got)
    ? exchanges.claimsOf(got.json.access_token) : null;
  job.check('4. a good one is issued the person\'s token, by the agent, ' +
    'for no longer than the assertion', function () {
    assert.ok(claims && claims.username === state.world.username &&
      claims.sub !== SUBJECT && claims.act.sub === state.agent.urn &&
      claims.situation === 'agent-for-person' &&
      claims.relationshipId === state.agent.delegation &&
      claims.cnf.jkt && claims.exp - claims.iat <= 121 &&
      got.json.refresh_token === undefined,
    got.text.slice(0, 300) + ' ' + JSON.stringify(claims));
  });
  const origin = { iss: state.outside.issuer, sub: SUBJECT };
  job.check('4. and says who that is at the other issuer', function () {
    assert.deepStrictEqual(claims.sts_origin, origin);
  });
  const mine = await redeem({}, { resource: state.own, scope: 'openid' });
  assert.ok(exchanges.issued(mine), mine.text.slice(0, 300));
  const first = exchanges.claimsOf(mine.json.access_token);
  const later = await state.world.token(state.agent.client, {
    grant_type: exchanges.EXCHANGE, subject_token: mine.json.access_token,
    subject_token_type: exchanges.TYPE + 'access_token',
    requested_token_type: exchanges.TYPE + 'refresh_token',
    resource: state.own, scope: 'openid' },
  undefined, { DPoP: state.holder.proof(TARGET) });
  const after = exchanges.issued(later)
    ? exchanges.claimsOf(later.json.access_token) : null;
  job.check('5. an exchange of it keeps that, and does not outlive it',
    function () {
      assert.ok(after && after.jti !== first.jti &&
        after.exp <= first.exp + 1 &&
        later.json.refresh_token === undefined,
      later.text.slice(0, 300) + ' ' + JSON.stringify(after));
      assert.deepStrictEqual(after.sts_origin, origin);
    });
  log.debug('Leaving issued().');
  return { token: got.json.access_token, claims: claims, origin: origin };
}

// Writes the realm's Transaction Token policy: this client, and work that
// began at `issuers`.
async function txnPolicy(issuers) {
  log.debug('Entering txnPolicy(). ' + issuers);
  await kit.admin(BASE, '/xacml/create-from-template', { template: TXN_POLICY,
    name: TXN_POLICY, p_clients: state.agent.client,
    p_outsideIssuers: issuers });
  log.debug('Leaving txnPolicy().');
}

// A Transaction Token for the agent's client, from one of its tokens.
function swap(token, type, extra) {
  log.debug('Entering swap(). ' + type);
  log.debug('Leaving swap().');
  return state.world.token(state.agent.client, Object.assign({
    grant_type: exchanges.EXCHANGE, subject_token: token,
    subject_token_type: exchanges.TYPE + type,
    requested_token_type: exchanges.TYPE + 'txn_token',
    audience: state.issuer, scope: state.world.scope }, extra || {}));
}

function read(r) {
  log.debug('Entering read().');
  assert.ok(exchanges.issued(r), r.status + ' ' + r.text.slice(0, 300));
  log.debug('Leaving read().');
  return exchanges.claimsOf(r.json.access_token);
}

// A Transaction Token (section 22) of that work, and its replacements.
async function transactions(held) {
  log.debug('Entering transactions().');
  await txnPolicy('any');
  const mine = JSON.stringify({ sts_origin: {
    iss: 'https://elsewhere.example', sub: 'somebody' } });
  const got = await swap(held.token, 'access_token',
    { request_details: mine, request_context: mine, sts_origin: mine });
  const first = read(got);
  job.check('6. a Transaction Token of it says so too, whatever the caller ' +
    'adds', function () {
    assert.deepStrictEqual(first.sts_origin, held.origin);
  });
  job.check('6. and does not outlive it', function () {
    assert.ok(first.exp <= held.claims.exp,
              first.exp + ' ' + held.claims.exp);
  });
  const next = await swap(got.json.access_token, 'txn_token');
  const second = read(next);
  const third = read(await swap(next.json.access_token, 'txn_token'));
  job.check('6. and so does each replacement', function () {
    assert.strictEqual(third.replacements, 2);
    [second, third].forEach(function (one) {
      assert.deepStrictEqual(one.sts_origin, held.origin);
      assert.ok(one.exp <= first.exp, one.exp + ' ' + first.exp);
    });
  });
  await txnPolicy('https://another.example');
  for (const one of [[held.token, 'access_token', 'issued'],
    [got.json.access_token, 'txn_token', 'replaced']]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0663', function () {
      return swap(one[0], one[1]);
    }, refused('invalid_request'));
    job.check('6. none is ' + one[2] + ' where the policy names another ' +
      'issuer', function () {});
  }
  await txnPolicy(state.outside.issuer);
  const named = read(await swap(held.token, 'access_token'));
  job.check('6. and one is where it names that issuer', function () {
    assert.deepStrictEqual(named.sts_origin, held.origin);
  });
  log.debug('Leaving transactions().');
}

// An issuer with several tenants: the subject is somebody else in each, so
// every token says which.
async function tenants() {
  log.debug('Entering tenants().');
  const shared = platforms.issuer('https://shared-' + STAMP +
    '.example.com');
  const link = 'north-' + STAMP;
  await kit.admin(BASE, '/federation/create', { id: link,
    role: 'service-provider', protocol: 'oidc', peer: shared.issuer });
  await kit.admin(BASE, '/agent-platforms/register', {
    name: 'North', profile: 'id-jag', issuer: shared.issuer,
    tenantClaim: 'org', tenantValue: 'north',
    jwks: JSON.stringify(shared.jwks), federation: link,
    scopes: [state.world.scope], audiences: [state.world.audience] });
  await kit.admin(BASE, '/users/federation-link', {
    user: state.world.username, relationship: link, subject: SUBJECT });
  const from = function (org) {
    return redeem({}, { assertion: shared.sign({ aud: state.issuer,
      sub: SUBJECT, client_id: state.agent.client, org: org,
      cnf: { jkt: state.holder.jkt } }, { typ: platforms.ID_JAG }) });
  };
  const origin = { iss: shared.issuer, sub: SUBJECT, tenant: 'north' };
  const got = await from('north');
  job.check('7. a token of work that began in one tenant names it',
    function () {
      assert.deepStrictEqual(read(got).sts_origin, origin);
    });
  await txnPolicy('any');
  const first = await swap(got.json.access_token, 'access_token');
  const second = await swap(first.json.access_token, 'txn_token');
  job.check('7. and so do its Transaction Token and the replacement',
    function () {
      assert.deepStrictEqual(read(first).sts_origin, origin);
      assert.deepStrictEqual(read(second).sts_origin, origin);
      assert.strictEqual(read(second).replacements, 1);
    });
  const south = await from('south');
  job.check('7. another tenant of that issuer is not this one', function () {
    assert.ok(refused('invalid_grant')(south) ||
      refused('access_denied')(south), south.text.slice(0, 300));
  });
  log.debug('Leaving tenants().');
}

// This realm issues an identity assertion from an ID Token or a refresh
// token. An access token is not one. It is issued only for an
// authorization server the client's application lists.
async function fromHere() {
  log.debug('Entering fromHere().');
  const web = state.world.web;
  await kit.admin(BASE, '/applications/add', { application: web,
    attribute: 'oauthGrantType', value: exchanges.EXCHANGE });
  const signed = await state.world.signIn({ whole: true, scope: 'openid' });
  // An outside authorization server, declared by the client's application
  // listing it. One it does not list is refused, and signs nothing.
  const audience = 'https://resource-' + STAMP + '.example.com';
  await kit.admin(BASE, '/applications/add', { application: web,
    attribute: 'oauthIdentityAssertionAudience', value: audience });
  const ask = function (token, type, to) {
    log.debug('Entering ask(). ' + type);
    log.debug('Leaving ask().');
    return state.world.token(web, { grant_type: exchanges.EXCHANGE,
      requested_token_type: exchanges.TYPE + 'id-jag',
      subject_token: token, subject_token_type: exchanges.TYPE + type,
      audience: to || audience }, undefined,
    { DPoP: state.holder.proof(TARGET) });
  };
  await kit.refusedAs(BASE, 'STS-AGENT-0908', function () {
    return ask(signed.refresh_token, 'refresh_token',
      'https://other-' + STAMP + '.example.com');
  }, refused('invalid_target'));
  job.check('8. an authorization server the client\'s application does ' +
    'not list is not issued an identity assertion', function () {});
  // A list is more than one audience value: invalid_request (ID-JAG
  // section 4.3.3, #3682).
  await kit.refusedAs(BASE, 'STS-AGENT-0906', function () {
    return ask(signed.refresh_token, 'refresh_token',
      audience + ',https://other-' + STAMP + '.example.com');
  }, refused('invalid_request'));
  job.check('8. nor is a list in one audience value', function () {});
  const fromRefresh = await ask(signed.refresh_token, 'refresh_token');
  job.check('8. a refresh token is issued an identity assertion',
    function () {
      assert.ok(fromRefresh.status === HttpStatus.OK &&
        fromRefresh.json.token_type === 'N_A' &&
        fromRefresh.json.issued_token_type ===
          exchanges.TYPE + 'id-jag' &&
        fromRefresh.json.refresh_token === undefined &&
        !!fromRefresh.json.access_token, fromRefresh.text.slice(0, 300));
    });
  job.check('8. and that assertion names this client and the audience',
    function () {
      const header = JSON.parse(Buffer.from(
        fromRefresh.json.access_token.split('.')[0], 'base64url')
        .toString());
      const claims = exchanges.claimsOf(fromRefresh.json.access_token);
      assert.strictEqual(header.typ, 'oauth-id-jag+jwt');
      assert.strictEqual(claims.aud, audience);
      assert.strictEqual(claims.client_id, web);
      assert.strictEqual(typeof claims.sub, 'string');
      assert.ok(claims.sub);
    });
  const fromId = await ask(signed.id_token, 'id_token');
  job.check('8. an ID Token is issued one too', function () {
    assert.ok(fromId.status === HttpStatus.OK &&
      fromId.json.issued_token_type === exchanges.TYPE + 'id-jag' &&
      fromId.json.refresh_token === undefined, fromId.text.slice(0, 300));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0902', function () {
    return ask(signed.access_token, 'access_token');
  }, refused('invalid_request'));
  job.check('8. an access token is not an identity assertion',
    function () {});
  log.debug('Leaving fromHere().');
}

async function main() {
  log.debug('Entering main().');
  await setUp();
  await refusals();
  await transactions(await issued());
  await tenants();
  await fromHere();
  assert.ok(job.checks >= 25, 'only ' + job.checks + ' checks ran');
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
