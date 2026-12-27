// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_policy.js
//
// ===========================================================================
// EVERY DOOR ASKS THE SAME POLICIES ABOUT AN AGENT (#3028), OVER HTTP.
//
// What an agent may be issued, renew and use is decided by the embedded
// PDP. One fact is changed, or only the realm's policy is, and each door
// that an agent has must answer the same way. A door that does not ask
// shows here as the one that goes on issuing.
//
// 1. The doors are open to begin with: an exchange, a refresh, client
//    credentials, introspection, UserInfo and WS-Trust.
// 2. ONLY THE POLICY CHANGES. Each refuses, and each works again once the
//    policy is put back.
// 3. A restriction hold stops a live token while it is in force, and the
//    same token is good again once it is lifted.
// 4. A hold at any host of the agent stops it, and not only at the host of
//    the client that asks.
// 5. The token says which operations it is good for, and an operation the
//    policy denies is not among them.
// 6. An ordinary client is asked nothing: it is served while the policy
//    denies every agent.
// 7. A delegation that lists no operation is issued no token, by an exchange
//    or by WS-Trust, though everything else about it is in order.
//
// `local: true`. The realm is left standing; its agents are terminated.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const worlds = require('./agent_exchange_kit.js');
const registry = require('./sts_applications.js');
const chain = require('./token_exchange_chain_kit.js');
const soap = require('./wstrust_chain_kit.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_policy',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const REALM = ('agy' + kit.stamp()).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const POLICY = 'agent-authorization';
const DENIED = 'STS-AGENT-0122';
const HELD = 'STS-AGENT-0223';
const NO_OPERATIONS = 'STS-AGENT-0420';
const BOTH = worlds.SCOPE + ' openid';
// What UserInfo answers for: a token for another API is refused there.
const OWN = BASE + '/resource';
const RESOURCE = 'sts-resource';

const job = kit.counter(log);

// Writes the realm's agent policy from its template again.
function policy(params) {
  log.debug('Entering policy().');
  const body = { template: POLICY, name: POLICY };
  Object.keys(params || {}).forEach(function (name) {
    body['p_' + name] = params[name];
  });
  log.debug('Leaving policy().');
  return kit.admin(BASE, '/xacml/create-from-template', body);
}

// The doors of one agent that has a token and a refresh token, each as
// `[name, () => whether it answered]`.
function doorsOf(w, agent, held, trust) {
  log.debug('Entering doorsOf().');
  const out = [
    ['an exchange', async function () {
      return worlds.issued(await w.exchange(agent.client,
                                            await w.signIn()));
    }],
    ['client credentials', async function () {
      return worlds.issued(await w.token(agent.client,
        { grant_type: 'client_credentials' }));
    }],
    ['introspection', async function () {
      return (await w.introspect(held.access)).active;
    }],
    ['a refresh', async function () {
      const r = await w.token(agent.client, { grant_type: 'refresh_token',
        refresh_token: held.refresh });
      held.refresh = r.json.refresh_token || held.refresh;
      return worlds.issued(r);
    }],
    ['UserInfo', async function () {
      const r = await kit.call('GET', BASE + '/oauth2/userinfo', undefined,
        { Authorization: 'Bearer ' + held.own });
      return r.status === HttpStatus.OK && !!r.json.sub;
    }],
    ['WS-Trust', trust]];
  log.debug('Leaving doorsOf().');
  return out;
}

async function every(doors, open, what) {
  log.debug('Entering every(). ' + what);
  const wrong = [];
  for (const door of doors) {
    if (await door[1]() !== open) {
      wrong.push(door[0]);
    }
  }
  job.check(what, function () {
    assert.deepStrictEqual(wrong, [], (open ? 'refused at: '
      : 'answered at: ') + wrong.join(', '));
  });
  log.debug('Leaving every().');
}

async function policyDecides(w, agent, doors) {
  log.debug('Entering policyDecides().');
  // An agent with no risk recorded is LOW, so this denies every agent.
  await policy({ refuseRisk: 'LOW' });
  try {
    await every(doors, false, '2. a policy that denies stops every door');
    const plain = await w.client('plain');
    const served = await w.exchange(plain, await w.signIn());
    const itself = await w.token(plain, { grant_type: 'client_credentials' });
    const seen = await w.introspect(served.json.access_token || 'none');
    job.check('6. and an ordinary client is served meanwhile', function () {
      assert.ok(worlds.issued(served), served.text.slice(0, 400));
      assert.ok(worlds.issued(itself), itself.text.slice(0, 400));
      assert.strictEqual(seen.active, true, JSON.stringify(seen));
    });
    await kit.refusedAs(BASE, DENIED, async function () {
      return w.exchange(agent.client, await w.signIn());
    }, function (r) {
      return !worlds.issued(r);
    });
    job.check('2. and the denial is recorded as the policy\'s',
      function () {});
  } finally {
    await policy();
  }
  await every(doors, true, '2. put back, every door is open again');
  log.debug('Leaving policyDecides().');
}

async function holds(w, agent, all) {
  log.debug('Entering holds().');
  // The WS-Trust agent is another person's; `sts_agent_wstrust.js` holds it.
  const doors = all.filter((one) => one[0] !== 'WS-Trust');
  const first = await kit.hold(BASE, w.dn, agent.host);
  await every(doors, false, '3. a hold stops every door, a live token\'s ' +
    'use among them');
  await kit.admin(BASE, '/agent-holds/restore', { holdId: first });
  await every(doors, true, '3. lifted, the same token is good again');
  // The agent has a second client, on a host of its own.
  const other = await w.client('second');
  await kit.admin(BASE, '/agents/issueCredential', { id: agent.id,
    kind: 'oauth-client', ref: other });
  const host = await kit.host(BASE, w.dn, other);
  const second = await kit.hold(BASE, w.dn, host.id);
  await every(doors, false, '4. so does one at another host of the agent');
  await kit.refusedAs(BASE, HELD, async function () {
    return w.exchange(agent.client, await w.signIn());
  }, function (r) {
    return !worlds.issued(r);
  });
  job.check('4. and it is recorded as a hold', function () {});
  await kit.admin(BASE, '/agent-holds/restore', { holdId: second });
  await every(doors, true, '4. until it is lifted');
  log.debug('Leaving holds().');
}

async function operations(w, agent) {
  log.debug('Entering operations().');
  const read = async function () {
    const r = await w.exchange(agent.client, await w.signIn());
    assert.ok(worlds.issued(r), r.text.slice(0, 400));
    return JSON.parse(Buffer.from(r.json.access_token.split('.')[1],
                                  'base64url').toString('utf8'));
  };
  const all = await read();
  job.check('5. the token names the operations it is good for', function () {
    assert.deepStrictEqual([].concat(all.operations || []).sort(),
                           ['list', 'read']);
  });
  await policy({ deniedOperations: 'list' });
  const one = await read();
  await policy();
  job.check('5. and not one the policy denies', function () {
    assert.deepStrictEqual(one.operations, ['read']);
  });
  log.debug('Leaving operations().');
}

// The WS-Trust chain's web application, as another client of the agent's:
// a function that asks for its user in ActAs, and says whether it got one.
async function trusted(w) {
  log.debug('Entering trusted().');
  const cast = soap.castFor('agy' + w.stamp, 'jwt');
  await soap.provisionCast(BASE, cast, 'delegation',
                           { applicationSecrets: true });
  const tier = cast.webapp;
  const target = soap.tierNamed(cast, tier.next);
  await registry.ensurePerson(BASE, cast.user, cast.password);
  const person = await kit.personDn(BASE, cast.user);
  const agent = await kit.agent(BASE, cast.user, tier.identifier,
                                'soap ' + w.stamp);
  agent.host = (await kit.host(BASE, person, tier.identifier)).id;
  const inner = (await soap.signIn(BASE, cast)).inner;
  const ask = async function () {
    const r = await fetch(BASE + '/sts', { method: 'POST',
      headers: { 'Content-Type': 'application/soap+xml',
                 Accept: 'application/soap+xml' },
      body: soap.rstWith(soap.usernameToken(tier.identifier, tier.secret),
        cast.tokenType, target.appliesTo, 'ActAs', inner) });
    const text = await r.text();
    return { status: r.status, json: {}, text: text,
             given: /<wsse:BinarySecurityToken[^>]*>[^<]+</.test(text) };
  };
  const right = await kit.soapPermission(BASE, tier, target, 'chain.read');
  const terms = { scopes: [right], heldScopes: [right],
                  audiences: [target.appliesTo] };
  log.debug('Leaving trusted().');
  return { ask: ask, agent: agent, person: person, terms: terms };
}

async function noOperations(w, agent, doors, soapy) {
  log.debug('Entering noOperations().');
  await kit.admin(BASE, '/agent-delegations/revoke',
                  { id: soapy.delegation });
  const bare = await w.agent('bare', true);
  const none = { operations: [] };
  const made = async function (from, to, terms) {
    const r = await kit.call('POST',
      BASE + '/admin-api/agent-delegations/grant', Object.assign({
        delegator: from, delegate: to, sponsor: from,
        expiresAt: '2099-01-01T00:00:00Z', resources: terms.audiences },
      terms, none));
    // Refusing to make one is the same rule, held earlier.
    return r.status === HttpStatus.OK;
  };
  const oauth = await made(w.dn, bare.urn, { scopes: [w.scope],
    heldScopes: [w.scope], audiences: [w.audience] });
  const trust = await made(soapy.person, soapy.agent.urn, soapy.terms);
  await kit.refusedAs(BASE, oauth ? NO_OPERATIONS : 'STS-AGENT-0105',
    async function () {
      return w.exchange(bare.client, await w.signIn());
    }, function (r) {
      return !worlds.issued(r);
    });
  job.check('7. an exchange on a delegation that lists no operation gets ' +
    'nothing', function () {});
  await kit.refusedAs(BASE, trust ? NO_OPERATIONS : 'STS-AGENT-0105',
    soapy.ask, function (r) {
      return r.status >= HttpStatus.BAD_REQUEST && !r.given;
    });
  job.check('7. nor does WS-Trust', function () {});
  await kit.admin(BASE, '/agents/terminate', { id: bare.id });
  log.debug('Leaving noOperations().');
}

async function test() {
  log.debug('Entering test().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent policy (#3028)',
    overrides: { 'mail.transport': 'off',
      // A UsernameToken carries no second factor, which product asks for,
      // and this client is automated, which risk scoring is right to say.
      'authn.passwordAloneDoors': 'wstrust',
      'risk.assessSignIns': false, 'transactions.enforce': 'warn' } });
  const w = await worlds.world(BASE);
  const agent = await w.agent('one', true);
  agent.host = (await kit.call('GET', BASE +
    '/admin-api/agent-hosts?q=' + encodeURIComponent(agent.client)))
    .json.hosts.filter(function (one) {
      return one.clientId === agent.client;
    })[0].id;
  // UserInfo's API is an application of this realm's own, and the person's
  // token gets there as it gets to the tool.
  await kit.admin(BASE, '/applications/add', { application: w.web,
    attribute: 'appAllowedToDelegateTo', value: RESOURCE });
  await kit.admin(BASE, '/applications/add', { application: RESOURCE,
    attribute: 'appAllowedToActOnBehalfOf', value: agent.client });
  await kit.delegate(BASE, w.dn, agent.urn, w.dn, { scopes: [w.scope,
    'openid'], heldScopes: [w.scope, 'openid'],
    audiences: [w.audience, OWN], operations: ['read', 'list'] });
  const made = await w.exchange(agent.client, await w.signIn(), {
    scope: BOTH, requested_token_type: worlds.TYPE + 'refresh_token' });
  assert.ok(worlds.issued(made) && made.json.refresh_token,
            made.text.slice(0, 400));
  const own = await w.exchange(agent.client, await w.signIn(), {
    scope: 'openid', resource: OWN });
  assert.ok(worlds.issued(own), own.text.slice(0, 400));
  const soapy = await trusted(w);
  soapy.delegation = (await kit.delegate(BASE, soapy.person,
    soapy.agent.urn, soapy.person, soapy.terms)).id;
  const doors = doorsOf(w, agent, { access: made.json.access_token,
    own: own.json.access_token,
    refresh: made.json.refresh_token }, async function () {
    return (await soapy.ask()).given;
  });
  await every(doors, true, '1. every door is open to begin with');
  const problems = [];
  for (const part of [policyDecides, holds, operations, noOperations]) {
    try {
      await part(w, agent, doors, soapy);
    } catch (e) {
      log.debug('Caught in test(): ' + ((e && e.message) || e));
      problems.push(part.name + ': ' + String(e.message).slice(0, 400));
    }
  }
  assert.deepStrictEqual(problems, [], problems.join('\n'));
  await kit.admin(BASE, '/agents/terminate', { id: agent.id });
  await kit.admin(BASE, '/agents/terminate', { id: soapy.agent.id });
  assert.ok(job.checks >= 14, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
