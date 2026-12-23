// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_gnap.js
//
// ===========================================================================
// AN AGENT'S GNAP DERIVATION (#3028, section 9), OVER HTTP.
//
// A person approves a web application's grant (RFC 9635) on the approval
// page. The API gateway of `gnap_chain_kit.js`'s cast is an agent here: its
// GNAP client is the agent's credential, and it derives a token from the one
// it was handed (RFC 9767 section 4). The same rules as `sts_agent_token.js`
// has for RFC 8693 apply:
//
// 1. No delegation from the person, no token.
// 2. With one, the derived token names the relationship.
// 3. A right the delegation does not cover is refused.
// 4. The token is not rotated once the delegation is revoked, and nothing
//    more is derived.
// 5. A suspended credential starts no grant.
//
// `local: true`. The chain's entries stay, as its own jobs leave theirs; the
// agent is terminated.
// ===========================================================================

const assert = require('assert');
const kit = require('./agent_job_kit.js');
const chain = require('./gnap_chain_kit.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_gnap',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

// Its own entries on every run: an agent's client is held by one agent.
const TAG = 'gnagt' + kit.stamp();
const DELEGATES = { semantics: ['delegation'], default: 'delegation' };
const job = kit.counter(log);

function denied(r) {
  log.debug('Entering denied().');
  const error = r.json && r.json.error;
  log.debug('Leaving denied().');
  return r.status >= 400 && !!error && !(r.json || {}).access_token;
}

function deriving(G, cast, value) {
  log.debug('Entering deriving().');
  const tier = cast.gateway;
  log.debug('Leaving deriving().');
  return tier.client.send('POST', G.h.GRANT, { json: {
    client: { key: tier.client.keyObject() },
    existing_access_token: value,
    access_token: { access: chain.rightsFor(cast, tier.next) } } });
}

async function test() {
  log.debug('Entering test().');
  const started = await chain.start(TAG);
  const G = started.G;
  const cast = started.cast;
  const tier = cast.gateway;
  await chain.provisionCast(G, cast, { apigw1: DELEGATES },
    { finish: G.h.FINISH });
  const person = await kit.personDn(G.base, cast.user);
  const agent = await kit.agent(G.base, cast.user, tier.identifier,
    'gnap ' + TAG);
  const held = (await chain.approvedGrant(G, cast)).value;

  await kit.refusedAs(G.base, 'STS-AGENT-0105', function () {
    return deriving(G, cast, held);
  }, denied);
  job.check('1. an agent with no delegation derives nothing',
    function () {});

  await kit.host(G.base, person, tier.identifier);
  const narrow = await kit.delegate(G.base, person, agent.urn, person, {
    scopes: ['write'], heldScopes: ['read', 'write'],
    audiences: [cast.esb.uri] });
  const outside = await deriving(G, cast, held);
  job.check('3. a right outside the delegation is refused', function () {
    assert.ok(denied(outside), outside.text.slice(0, 400));
  });
  await kit.admin(G.base, '/agent-delegations/revoke', { id: narrow.id });

  const relationship = await kit.delegate(G.base, person, agent.urn,
    person, { scopes: ['read'], heldScopes: ['read'],
      audiences: [cast.esb.uri] });
  const derived = await chain.derive(G, cast, tier, held);
  const seen = await cast.esb.client.send('POST', G.h.realmBase +
    '/gnap/introspect', { json: { access_token: derived.value,
      resource_server: { key: cast.esb.client.keyObject() } } });
  log.info('introspected: ' + seen.status + ' ' + seen.text);
  job.check('2. the derived token names the relationship', function () {
    assert.strictEqual(seen.json.active, true, seen.text.slice(0, 400));
    assert.strictEqual(seen.json.relationshipId, relationship.id);
    assert.strictEqual(seen.json.situation, 'agent-for-person');
  });

  await kit.admin(G.base, '/agent-delegations/revoke',
    { id: relationship.id });
  assert.ok(derived.manage && derived.manage.uri, 'the derived token has ' +
    'no management URI: ' + JSON.stringify(derived).slice(0, 300));
  const manage = derived.manage.access_token &&
    derived.manage.access_token.value;
  const rotated = await tier.client.send('POST', derived.manage.uri,
    { token: manage });
  job.check('4. it is not rotated once the delegation is revoked',
    function () {
      assert.ok(denied(rotated), rotated.status + ' ' +
        rotated.text.slice(0, 400));
      assert.strictEqual(rotated.text.indexOf('STS-'), -1, rotated.text);
    });
  const more = await deriving(G, cast, held);
  job.check('4. and nothing more is derived', function () {
    assert.ok(denied(more), more.text.slice(0, 400));
  });

  await kit.admin(G.base, '/agents/suspendCredential', { id: agent.id,
    credential: agent.credential });
  await kit.refusedAs(G.base, 'STS-AGENT-0161', function () {
    return tier.client.send('POST', G.h.GRANT, { json: {
      client: { key: tier.client.keyObject() },
      access_token: { access: chain.rightsFor(cast, tier.next) } } });
  }, denied);
  job.check('5. a suspended credential starts no grant', function () {});
  await kit.admin(G.base, '/agents/terminate', { id: agent.id });
  assert.ok(job.checks >= 6, 'only ' + job.checks + ' checks ran');
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving test().');
}

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
