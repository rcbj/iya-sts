// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_longest_chain.js
//
// ===========================================================================
// A TOKEN AT THE END OF THE LONGEST CHAIN (#3028, section 21), over HTTP.
//
// `sts_agent_delegation.js` makes a chain of the most delegations and reads
// it. This one uses it: a person delegates to the first of 64 agents, each
// delegates to the next, and each exchanges the token of the one before it at
// the token endpoint (RFC 8693). An agent asks for a token addressed to the
// next agent, which is the one that will exchange it, and the last asks for
// the tool's.
//
// 1. Every exchange is issued, on the delegation of that agent, and the last
//    too.
// 2. The last token's `act` names every agent, the last outermost, and
//    introspection answers the same.
// 3. One delegation revoked in the middle: the last agent's next exchange is
//    refused, its token is no longer active, and an agent above the revoked
//    one still exchanges.
//
// The agents are made several at a time and the MANIFEST bounds the whole.
// The realm is removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const exchangeKit = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');

const log = require('bunyan').createLogger({ name: 'sts_agent_longest_chain',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = chain.serviceBase();
const REALM = 'agl' + kit.stamp();
const BASE = ROOT + '/realm/' + REALM;

/** The most delegations in a chain (`AgentDelegations.DEPTH_MAX`). */
const LONGEST = 64;
/** How many agents are made at once. */
const AT_ONCE = 8;

const job = kit.counter(log);

function payload(token) {
  log.debug('Entering payload().');
  log.debug('Leaving payload().');
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
}

// The agents an `act` names, the current actor first.
function actors(act) {
  log.debug('Entering actors().');
  const out = [];
  for (let at = act; at; at = at.act) {
    out.push(at.sub);
  }
  log.debug('Leaving actors(). ' + out.length);
  return out;
}

async function agentsOf(world) {
  log.debug('Entering agentsOf().');
  const out = [];
  while (out.length < LONGEST) {
    const names = [];
    for (let i = 0; i < Math.min(AT_ONCE, LONGEST - out.length); i += 1) {
      names.push('l' + (out.length + i));
    }
    out.push(...await Promise.all(names.map(function (name) {
      return world.agent(name, true);
    })));
  }
  log.debug('Leaving agentsOf().');
  return out;
}

// Where an agent is handed the token of the one before it.
function addressOf(agent) {
  log.debug('Entering addressOf().');
  log.debug('Leaving addressOf().');
  return 'https://' + agent.client + '.example.com';
}

// Each agent's client accepts the one before it, and the first token comes
// from the web application.
async function accepting(world, agents) {
  log.debug('Entering accepting().');
  for (let i = 1; i < agents.length; i += AT_ONCE) {
    await Promise.all(agents.slice(i, i + AT_ONCE).map(function (one, j) {
      return kit.admin(BASE, '/applications/add', {
        application: one.client, attribute: 'appAllowedToActOnBehalfOf',
        value: agents[i + j - 1].client });
    }));
  }
  await kit.admin(BASE, '/applications/add', { application: world.web,
    attribute: 'appAllowedToDelegateTo', value: agents[1].client });
  log.debug('Leaving accepting().');
}

async function delegations(world, agents) {
  log.debug('Entering delegations().');
  const rows = [];
  for (let i = 0; i < LONGEST; i += 1) {
    rows.push(await kit.delegate(BASE, i ? agents[i - 1].urn : world.dn,
      agents[i].urn, world.dn, Object.assign({ scopes: [world.scope, 'openid'],
        heldScopes: [world.scope, 'openid'],
        audiences: [world.audience].concat(
          agents.slice(i + 1).map(addressOf)),
        depth: LONGEST - i,
        delegates: agents.slice(i + 1).map(function (one) {
          return one.urn;
        }) }, i ? { parent: rows[i - 1].id } : {})));
  }
  log.debug('Leaving delegations().');
  return rows;
}

async function main() {
  log.debug('Entering main().');
  const began = Date.now();
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'the longest chain (#3028)',
    overrides: { 'mail.transport': 'off' } });
  const world = await exchangeKit.world(BASE);
  const agents = await agentsOf(world);
  await accepting(world, agents);
  const rows = await delegations(world, agents);
  const tokens = [await world.signIn()];
  for (let i = 0; i < LONGEST; i += 1) {
    const got = await world.exchange(agents[i].client, tokens[i],
      i + 1 < LONGEST ? { resource: addressOf(agents[i + 1]),
                          scope: 'openid' } : {});
    assert.ok(exchangeKit.issued(got), 'hop ' + (i + 1) + ': ' + got.status +
      ' ' + got.text.slice(0, 300));
    tokens.push(got.json.access_token);
  }
  job.check('1. each of ' + LONGEST + ' agents is issued a token on its own ' +
    'delegation', function () {
    tokens.slice(1).forEach(function (token, i) {
      assert.strictEqual(payload(token).relationshipId, rows[i].id,
        'hop ' + (i + 1));
    });
  });
  const last = tokens[LONGEST];
  const named = agents.map(function (one) {
    return one.urn;
  }).reverse();
  const seen = await world.introspect(last);
  job.check('2. the last token names every agent, itself first',
    function () {
      assert.deepStrictEqual(actors(payload(last).act), named);
      assert.strictEqual(seen.active, true);
      assert.deepStrictEqual(actors(seen.act), named);
    });
  const middle = LONGEST / 2;
  const again = await world.exchange(agents[LONGEST - 1].client,
    tokens[LONGEST - 1]);
  await kit.admin(BASE, '/agent-delegations/revoke',
    { id: rows[middle].id });
  const refused = await world.exchange(agents[LONGEST - 1].client,
    tokens[LONGEST - 1]);
  const after = await world.introspect(last);
  const above = await world.exchange(agents[middle - 1].client,
    tokens[middle - 1]);
  job.check('3. one delegation revoked in the middle refuses the next ' +
    'exchange at the end', function () {
    assert.ok(exchangeKit.issued(again), again.text.slice(0, 300));
    assert.strictEqual(refused.status, HttpStatus.BAD_REQUEST,
      refused.text.slice(0, 300));
    assert.ok(!refused.json.access_token);
    assert.ok(!/STS-[A-Z]+-\d/.test(refused.text), refused.text);
  });
  job.check('3. and ends the token there, and not the agent above it',
    function () {
      assert.deepStrictEqual(after, { active: false });
      assert.ok(exchangeKit.issued(above), above.text.slice(0, 300));
    });
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed in ' +
    Math.round((Date.now() - began) / 1000) + ' s. Test completed ' +
    'successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
