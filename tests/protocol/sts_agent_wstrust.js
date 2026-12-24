// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_wstrust.js
//
// ===========================================================================
// AN AGENT'S WS-TRUST REQUEST (#3028, section 9), OVER SOAP.
//
// A person gets a JWT for the web application of `wstrust_chain_kit.js`'s
// cast with a UsernameToken. That application is an agent's client here, and
// it presents the token in ActAs or OnBehalfOf with its own client secret.
//
// 1. No delegation from the person, no token, in either element.
// 2. With one, ActAs is answered, and the JWT names the relationship.
// 3. OnBehalfOf is an impersonation, which this delegation does not grant,
//    so it is refused though the application's own semantics allow it. A
//    revoked delegation, and one that requires an approval, are refused.
// 4. A suspended credential is issued nothing, for itself either.
// 5. With two live sessions ActAs is still answered. `wst:AgentSession`
//    names one, and the delegated token is then held to it. Terminating it
//    makes the issued token invalid to Validate, and it acts for nobody.
// 6. A hold on the person's agents at the host stops ActAs for that person,
//    and not for another person.
// 7. A person is named by a `urn:uuid:` of the same form as an agent's. Only
//    the register tells them apart, so ActAs about a person named that way
//    is answered, for an ordinary client and for an agent's. A name under
//    another OU whose name contains "agents" is refused as nobody's, and
//    not as an agent's.
//    Development only: product takes no assertion this service did not sign,
//    and one it signed names a person by their username.
// 8. ActAs opens a session of the host's where the mode checks the
//    requester's credential: in a product realm, once, and with a wrong
//    secret not at all. In development, where a name is only a name, none.
//
// `local: true`. The chain's entries stay, as its own jobs leave theirs; the
// agent is terminated.
// ===========================================================================

const assert = require('assert');
const crypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./wstrust_chain_kit.js');
const modes = require('./token_exchange_chain_kit.js');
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

const log = require('bunyan').createLogger({ name: 'sts_agent_wstrust',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const TAG = 'wsagt' + kit.stamp();
const BASE = chain.serviceBase();
const READ = 'chain.read';
const job = kit.counter(log);

// One RST by the agent's client, answered or not.
async function ask(cast, element, inner, session, more) {
  log.debug('Entering ask(). ' + element);
  const tier = cast.webapp;
  const target = element ? chain.tierNamed(cast, tier.next) : tier;
  const other = more || {};
  const response = await fetch((other.base || BASE) + '/sts', {
    method: 'POST',
    headers: { 'Content-Type': 'application/soap+xml',
               Accept: 'application/soap+xml' },
    body: chain.rstWith(chain.usernameToken(tier.identifier,
      other.secret || tier.secret),
      cast.tokenType, target.appliesTo, element, inner || '')
      .replace('</wst:RequestSecurityToken>', (session
        ? '<wst:AgentSession>' + session + '</wst:AgentSession>' : '') +
        '</wst:RequestSecurityToken>') });
  const text = await response.text();
  const token = (/<wsse:BinarySecurityToken[^>]*>([^<]+)</.exec(text) ||
    [])[1] || '';
  log.debug('Leaving ask(). ' + response.status);
  return { status: response.status, text: text, token: token };
}

function fault(r) {
  log.debug('Entering fault().');
  log.debug('Leaving fault().');
  return r.status >= HttpStatus.BAD_REQUEST && !r.token &&
    /Fault>/.test(r.text);
}

function claimsOf(r, what) {
  log.debug('Entering claimsOf().');
  assert.ok(r.status === HttpStatus.OK && r.token, what + ': ' + r.status +
    ' ' + r.text.replace(/\s+/g, ' ').slice(0, 500));
  log.debug('Leaving claimsOf().');
  return JSON.parse(Buffer.from(r.token.split('.')[1], 'base64url')
    .toString());
}

// What Validate says of a token.
async function valid(cast, token) {
  log.debug('Entering valid().');
  const tier = cast.webapp;
  const body = chain.rstWith(chain.usernameToken(tier.identifier,
    tier.secret), cast.tokenType, tier.appliesTo, '', '')
    .replace('/Issue</wst:RequestType>', '/Validate</wst:RequestType>')
    .replace('</wst:RequestSecurityToken>', '<wst:ValidateTarget>' +
      '<wsse:BinarySecurityToken ValueType="' + cast.tokenType + '">' +
      token + '</wsse:BinarySecurityToken></wst:ValidateTarget>' +
      '</wst:RequestSecurityToken>');
  const response = await fetch(BASE + '/sts', { method: 'POST',
    headers: { 'Content-Type': 'application/soap+xml',
               Accept: 'application/soap+xml' }, body: body });
  const text = await response.text();
  assert.strictEqual(response.status, HttpStatus.OK, text.slice(0, 400));
  assert.strictEqual(text.indexOf('STS-'), -1, text);
  log.debug('Leaving valid().');
  return /status\/valid</.test(text);
}

// A SAML assertion that names its subject as `name` is written.
function naming(name) {
  log.debug('Entering naming().');
  log.debug('Leaving naming().');
  return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
    'assertion" Version="2.0" ID="_' + crypto.randomUUID() +
    '" IssueInstant="' + new Date().toISOString() + '"><saml:Issuer>' +
    'https://' + TAG + '.example.com</saml:Issuer><saml:Subject>' +
    '<saml:NameID>' + name + '</saml:NameID></saml:Subject>' +
    '</saml:Assertion>';
}

async function sessions(cast, agent, relationship, audience) {
  log.debug('Entering sessions().');
  const one = await kit.openSession(BASE, agent.urn, relationship.id,
    audience);
  const two = await kit.openSession(BASE, agent.urn, relationship.id,
    audience);
  const inner = (await chain.signIn(BASE, cast)).inner;
  const named = await ask(cast, 'ActAs', inner, one.id);
  const claims = claimsOf(named, 'ActAs in a session');
  const other = await ask(cast, 'ActAs', inner, two.id);
  const unknown = await ask(cast, 'ActAs', inner, 'no-such-session');
  job.check('5. ActAs names its session, and only that one', function () {
    assert.strictEqual(claims.sessionId, one.id);
    assert.ok(fault(other), other.text.slice(0, 500));
    assert.ok(fault(unknown), unknown.text.slice(0, 500));
  });
  const before = await valid(cast, named.token);
  await kit.admin(BASE, '/agent-sessions/terminate', { id: one.id });
  const after = await valid(cast, named.token);
  const late = await ask(cast, 'ActAs', inner);
  job.check('5. a terminated session ends the token and what follows it',
    function () {
      assert.strictEqual(before, true);
      assert.strictEqual(after, false);
      assert.ok(fault(late), late.text.slice(0, 500));
    });
  log.debug('Leaving sessions().');
}

async function held(cast, agent, person, hostId, terms) {
  log.debug('Entering held().');
  const second = Object.assign({}, cast, { user: 'other-' + TAG });
  await registry.ensurePerson(BASE, second.user, cast.password);
  const his = (await chain.signIn(BASE, second)).inner;
  const other = await kit.personDn(BASE, second.user);
  await kit.delegate(BASE, other, agent.urn, other, terms);
  const hers = (await chain.signIn(BASE, cast)).inner;
  const hold = await kit.hold(BASE, person, hostId);
  const stopped = await ask(cast, 'ActAs', hers);
  const served = await ask(cast, 'ActAs', his);
  job.check('6. a hold stops ActAs for that person only', function () {
    assert.ok(fault(stopped), stopped.text.slice(0, 500));
    claimsOf(served, 'ActAs for another person');
  });
  await kit.admin(BASE, '/agent-holds/restore', { holdId: hold });
  log.debug('Leaving held().');
}

// The host's own session, in a realm of `mode`.
async function hostSession(mode) {
  log.debug('Entering hostSession(). ' + mode);
  const id = (TAG + mode[0]).replace(/[^a-z0-9]/g, '').slice(0, 30);
  await kit.admin(BASE, '/realms/create', { id: id,
    domain: id + '.example.net', name: 'agent WS-Trust (#3028)',
    overrides: { 'mail.transport': 'off', 'global.mode': mode,
      // Product asks everybody for a second factor, which a UsernameToken
      // cannot carry; nothing here is about that.
      'authn.passwordAloneDoors': 'wstrust',
      // This client is automated, which risk scoring is right to say.
      'risk.assessSignIns': false,
      // The kits call the marked operations bare.
      'transactions.enforce': 'warn' } });
  const base = BASE + '/realm/' + id;
  const cast = chain.castFor(TAG + mode[0], 'jwt');
  const tier = cast.webapp;
  await chain.provisionCast(base, cast, 'delegation',
    { applicationSecrets: true });
  // In product a person holds what an application defines, and no other
  // scope, so the target defines one and both ends may carry it.
  const target = chain.tierNamed(cast, tier.next);
  const right = target.appliesTo + '/read';
  await kit.admin(base, '/applications/set', { application:
    target.identifier, attribute: 'oauthPermissionBaseUri',
  value: target.appliesTo + '/' });
  await kit.admin(base, '/applications/add', { application:
    target.identifier, attribute: 'oauthPermission', value: 'read' });
  for (const one of [tier, target]) {
    for (const attribute of ['oauthAllowedScope', 'wstrustJwtScope']) {
      await kit.admin(base, '/applications/add', { application:
        one.identifier, attribute: attribute, value: right });
    }
  }
  const inner = (await chain.signIn(base, cast)).inner;
  const person = await kit.personDn(base, cast.user);
  const agent = await kit.agent(base, cast.user, tier.identifier,
    'wstrust host ' + TAG);
  const host = await kit.host(base, person, tier.identifier);
  await kit.delegate(base, person, agent.urn, person, { scopes: [right],
    heldScopes: [right], audiences: [target.appliesTo] });
  const wrong = await ask(cast, 'ActAs', inner, '', { base: base,
    secret: 'not-the-secret' });
  const none = await kit.hostSessions(base, host.id);
  claimsOf(await ask(cast, 'ActAs', inner, '', { base: base }),
    'ActAs in a ' + mode + ' realm');
  claimsOf(await ask(cast, 'ActAs', inner, '', { base: base }),
    'ActAs again');
  const rows = await kit.hostSessions(base, host.id, function (seen) {
    return mode !== 'product' || seen.length > 0;
  });
  job.check('8. in ' + mode + ' ActAs opens ' + (mode === 'product'
    ? 'one session of its host\'s, and a wrong secret none' : 'none'),
  function () {
    assert.strictEqual(none.length, 0, JSON.stringify(none));
    if (mode === 'product') {
      assert.ok(fault(wrong), wrong.text.slice(0, 500));
      assert.strictEqual(rows.length, 1, JSON.stringify(rows));
      assert.strictEqual(rows[0].how, 'wstrust');
      assert.strictEqual(rows[0].live, true);
    } else {
      assert.strictEqual(rows.length, 0, JSON.stringify(rows));
    }
  });
  await kit.admin(BASE, '/realms/remove', { id: id });
  log.debug('Leaving hostSession().');
}

async function test() {
  log.debug('Entering test().');
  await kit.classify(BASE);
  const cast = chain.castFor(TAG, 'jwt');
  const tier = cast.webapp;
  await chain.provisionCast(BASE, cast, 'delegation',
    { applicationSecrets: true });
  // Both semantics, so that only the relationship can refuse OnBehalfOf.
  await kit.admin(BASE, '/applications/add', { application: tier.identifier,
    attribute: 'appDelegationSemantics', value: 'impersonation' });
  const person = await kit.personDn(BASE, cast.user);
  const product = await modes.isProduct(BASE);
  // The person as their tokens name them.
  const urn = JSON.parse(Buffer.from((await chain.signIn(BASE, cast)).jwt
    .split('.')[1], 'base64url')).sub;
  assert.ok(/^urn:uuid:/.test(urn), urn);
  if (!product) {
    const ordinary = await ask(cast, 'ActAs', naming(urn));
    job.check('7. an ordinary client acts for a person named by urn',
      function () {
        const claims = claimsOf(ordinary, 'ActAs about a person\'s urn');
        assert.strictEqual(claims.relationshipId, undefined);
      });
    await kit.refusedAs(BASE, 'STS-WSTRUST-0017', function () {
      return ask(cast, 'ActAs', naming('cn=' + TAG + ',ou=secret-agents,' +
        person.replace(/^[^,]+,[^,]+,/, '')));
    }, fault);
    job.check('7. a name under another OU is not an agent\'s',
      function () {});
  }
  const agent = await kit.agent(BASE, cast.user, tier.identifier,
    'wstrust ' + TAG);
  const audience = chain.tierNamed(cast, tier.next).appliesTo;
  const inner = (await chain.signIn(BASE, cast)).inner;

  for (const element of ['ActAs', 'OnBehalfOf']) {
    const r = await ask(cast, element, inner);
    job.check('1. ' + element + ': an agent with no delegation is refused',
      function () {
        assert.ok(fault(r), r.status + ' ' + r.text.slice(0, 500));
        assert.strictEqual(r.text.indexOf('STS-'), -1, r.text);
      });
  }

  const host = await kit.host(BASE, person, tier.identifier);
  const terms = { scopes: [READ], heldScopes: [READ],
    audiences: [audience] };
  const plain = await kit.delegate(BASE, person, agent.urn, person, terms);
  const acted = claimsOf(await ask(cast, 'ActAs', inner), 'ActAs');
  log.info('ActAs: ' + JSON.stringify(acted));
  job.check('2. ActAs is answered, and names the relationship',
    function () {
      assert.strictEqual(acted.relationshipId, plain.id);
      assert.strictEqual(acted.scope, READ);
      assert.strictEqual(acted.situation, 'agent-for-person');
      assert.ok(acted.sessionId, JSON.stringify(acted));
    });
  if (!product) {
    const byUrn = await ask(cast, 'ActAs', naming(urn));
    job.check('7. and so does an agent\'s, on that person\'s delegation',
      function () {
        const claims = claimsOf(byUrn, 'ActAs about a person\'s urn');
        assert.strictEqual(claims.relationshipId, plain.id);
        assert.strictEqual(claims.situation, 'agent-for-person');
      });
  }
  await sessions(cast, agent, plain, audience);
  await held(cast, agent, person, host.id, terms);
  const refused = await ask(cast, 'OnBehalfOf', inner);
  job.check('3. OnBehalfOf is refused where impersonation was not ' +
    'delegated', function () {
    assert.ok(fault(refused), refused.text.slice(0, 500));
  });
  await kit.admin(BASE, '/agent-delegations/revoke', { id: plain.id });
  const revoked = await ask(cast, 'ActAs', inner);
  job.check('3. nothing is issued on a revoked delegation', function () {
    assert.ok(fault(revoked), revoked.text.slice(0, 500));
  });
  const asking = await kit.delegate(BASE, person, agent.urn, person,
    Object.assign({ approval: 'ciba' }, terms));
  await kit.admin(BASE, '/agent-sessions/open', { agentId: agent.urn,
    delegationId: asking.id, audience: audience });
  // A new token of the person's: one already used in another execution
  // session is refused for that.
  const fresh = (await chain.signIn(BASE, cast)).inner;
  await kit.refusedAs(BASE, 'STS-AGENT-0353', function () {
    return ask(cast, 'ActAs', fresh);
  }, fault);
  job.check('3. an RST cannot stand in for a required approval',
    function () {});
  claimsOf(await ask(cast, '', ''), 'the client\'s own token');
  await kit.admin(BASE, '/agents/suspendCredential', { id: agent.id,
    credential: agent.credential });
  await kit.refusedAs(BASE, 'STS-AGENT-0161', function () {
    return ask(cast, '', '');
  }, fault);
  const last = await ask(cast, 'ActAs', inner);
  job.check('4. a suspended credential is issued nothing', function () {
    assert.ok(fault(last), last.text.slice(0, 500));
  });
  await kit.admin(BASE, '/agents/terminate', { id: agent.id });
  await hostSession('product');
  if (!product) {
    await hostSession('development');
  }
  assert.ok(job.checks >= (product ? 11 : 15),
    'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

kit.classified(BASE, test).catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
