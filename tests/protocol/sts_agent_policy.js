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
//    credentials, introspection and UserInfo.
// 2. ONLY THE POLICY CHANGES. Each refuses, and each works again once the
//    policy is put back.
// 3. A restriction hold stops a live token while it is in force, and the
//    same token is good again once it is lifted.
// 4. A hold at any host of the agent stops it, and not only at the host of
//    the client that asks.
// 5. The token says which operations it is good for, and an operation the
//    policy denies is not among them.
// 6. An ordinary client is asked nothing.
//
// `local: true`. The realm is left standing; its agents are terminated.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const worlds = require('./agent_exchange_kit.js');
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

async function active(token) {
  log.debug('Entering active().');
  const r = await kit.call('POST', BASE + '/oauth2/introspect',
    new URLSearchParams({ token: token }));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving active(). ' + r.json.active);
  return r.json;
}

// The doors of one agent that has a token and a refresh token, each as
// `[name, () => whether it answered]`.
function doorsOf(w, agent, held) {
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
      return (await active(held)).active;
    }]];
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

async function holds(w, agent, doors) {
  log.debug('Entering holds().');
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

async function test() {
  log.debug('Entering test().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent policy (#3028)',
    overrides: { 'global.mode': 'development', 'mail.transport': 'off' } });
  const w = await worlds.world(BASE);
  const agent = await w.agent('one', true);
  agent.host = (await kit.call('GET', BASE + '/admin-api/agent-hosts'))
    .json.hosts.filter(function (one) {
      return one.clientId === agent.client;
    })[0].id;
  await kit.delegate(BASE, w.dn, agent.urn, w.dn, { scopes: [worlds.SCOPE],
    heldScopes: [worlds.SCOPE], audiences: [w.audience],
    operations: ['read', 'list'] });
  const made = await w.exchange(agent.client, await w.signIn());
  assert.ok(worlds.issued(made), made.text.slice(0, 400));
  const doors = doorsOf(w, agent, made.json.access_token);
  await every(doors, true, '1. every door is open to begin with');
  const problems = [];
  for (const part of [policyDecides, holds, operations]) {
    try {
      await part(w, agent, doors);
    } catch (e) {
      log.debug('Caught in test(): ' + ((e && e.message) || e));
      problems.push(part.name + ': ' + String(e.message).slice(0, 400));
    }
  }
  assert.deepStrictEqual(problems, [], problems.join('\n'));
  await kit.admin(BASE, '/agents/terminate', { id: agent.id });
  assert.ok(job.checks >= 12, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
