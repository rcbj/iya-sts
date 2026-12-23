// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_verdicts.js
//
// ===========================================================================
// WHAT THE DOORS ANSWER WHEN A FACT ABOUT AN AGENT CHANGES (#3028), for the
// facts no request can change yet. The doors that can be asked over HTTP are
// `tests/protocol/sts_agent_policy.js`'s. The registers, the policies and
// the engine are the real ones, in a realm of its own.
//
//   1. an agent with a HIGH risk is issued nothing by an exchange, and what
//      it holds stops being good
//   2. a delegation with no expiry is refused
//   3. a register that cannot be read makes nobody an ordinary party
//   4. an approval is of one operation on one resource, and of no other the
//      delegation covers
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_verdicts',
  level: process.env.LOG_LEVEL || 'info' });

function exchange(w, over) {
  log.debug('Entering exchange().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const server = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
  log.debug('Leaving exchange().');
  return server.projectTokenExchange(Object.assign({
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: w.agent.client, ownSubject: true,
    subject: { sub: w.owner.name, username: w.owner.name,
               jti: 'jti-' + Math.random() },
    scope: 'openid', audiences: [world.RESOURCE],
    resources: [world.RESOURCE] }, over || {}));
}

async function risk(t, k) {
  log.debug('Entering risk().');
  t.log.info('=== 1. a HIGH risk ===');
  const w = world.ready(k);
  const renewal = require('../oauth-oidc/agent_renewal');
  const claims = { relationshipId: w.relationship, sessionId: w.session,
                   sts_agent: w.agent.urn, scope: 'openid',
                   aud: world.RESOURCE };
  const before = await exchange(w);
  t.check(before.refused === false && renewal.ended(claims) === null,
    '1. an agent nobody has reported is issued its token',
    JSON.stringify(before));
  world.must(k.facts.record({ subject: w.agent.urn, score: 1000,
    realm: k.realms.currentId() }), 'risk');
  const after = await exchange(w);
  t.check(after.refused === true && after.code === 'STS-AGENT-0122',
    '1. one with a HIGH risk is not', JSON.stringify(after));
  t.check(!!renewal.ended(claims),
    '1. and the token it holds stops being good');
  log.debug('Leaving risk().');
}

function noExpiry(t) {
  log.debug('Entering noExpiry().');
  t.log.info('=== 2. no expiry ===');
  const projection = require('../common/agent_projection');
  const urn = 'urn:uuid:11111111-2222-4333-8444-555555555555';
  const got = projection.accept({ agentId: urn, audience: world.RESOURCE,
    relationship: { id: 'r', status: 'active', delegate: urn,
      scopes: ['openid'], audiences: [world.RESOURCE] },
    requested: { scopes: ['openid'] } });
  t.equal(require('../common/error_codes').codeOf(got), 'STS-AGENT-0105',
    '2. a delegation that does not say when it ends is not live');
  log.debug('Leaving noExpiry().');
}

function unreadable(t, k) {
  log.debug('Entering unreadable().');
  t.log.info('=== 3. a register that cannot be read ===');
  const gnap = require('../gnap/gnap_grants');
  const grants = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps());
  const agents = k.agents;
  const real = agents.list;
  let got = 'none';
  agents.list = function () {
    throw new Error('the directory is away');
  };
  try {
    got = grants.registeredAgentId(
      'urn:uuid:11111111-2222-4333-8444-555555555555', []);
  } catch (e) {
    log.debug('Caught in unreadable(): ' + ((e && e.message) || e));
    got = 'refused';
  } finally {
    agents.list = real;
  }
  t.equal(got, 'refused', '3. GNAP does not take the subject for a person');
  log.debug('Leaving unreadable().');
}

const PAPERS = 'https://papers.example/v1';

async function approvedOne(t, k) {
  log.debug('Entering approvedOne().');
  t.log.info('=== 4. an approval is of one action ===');
  const approvals = require('../common/agent_approvals');
  const w = world.ready(k, { approval: 'ciba', operations: ['sign', 'shred'],
    resources: [world.RESOURCE, PAPERS] });
  const transaction = { transaction_id: 'contract-7', actions: ['sign'],
                        identifier: PAPERS };
  const bound = { agentId: w.agent.urn, relationshipId: w.relationship,
    sessionId: w.session, scopes: ['openid'], audiences: [world.RESOURCE],
    transaction: transaction };
  await approvals.settle(Object.assign({ approval: 'ciba',
    subject: w.owner.dn, risk: 'LOW', refusal: function () {
      return null;
    } }, bound));
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true,
                                    { amr: ['pwd'] }), 'approval');
  const ask = function (operation, resource) {
    return world.ask(k, w.agent.urn, { operation: operation,
      resource: resource, named: { scopes: bound.scopes,
        audiences: bound.audiences, transaction: Object.assign(
          { type: 'agent_transaction' }, transaction) } });
  };
  const yes = ask('sign', PAPERS);
  t.check(yes.permit, '4. what was approved is permitted',
          JSON.stringify(yes));
  [['shred', PAPERS], ['sign', world.RESOURCE]].forEach(function (one) {
    const got = ask(one[0], one[1]);
    t.check(!got.permit && got.code === 'STS-AGENT-0443',
      '4. ' + one.join(' on ') + ' was not approved', JSON.stringify(got));
  });
  log.debug('Leaving approvedOne().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'verdicts', async function () {
    await risk(t, k);
    unreadable(t, k);
    await approvedOne(t, k);
  });
  noExpiry(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_verdicts',
  describe: 'a risk, a missing expiry and an unreadable register refuse an ' +
            'agent at every door (#3028)',
  run: run
};
