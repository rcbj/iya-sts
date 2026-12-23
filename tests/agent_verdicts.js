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
//   5. an agent whose sponsor is disabled is refused at every door, though
//      nothing suspended the delegation
//   6. a delegation with a link that lists no operations gives no token, and
//      one issued before is refused at use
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

function noExpiry(t, w) {
  log.debug('Entering noExpiry().');
  t.log.info('=== 2. no expiry ===');
  const urn = 'urn:uuid:11111111-2222-4333-8444-555555555555';
  const got = require('../xacml/agent_verdicts').ask({ action: 'stand',
    about: require('../common/agent_question').gather({ only: 'chain',
      relationshipId: 'r', rows: [{ id: 'r', status: 'active',
        delegator: w.owner.dn, delegate: urn, sponsor: w.owner.dn,
        depth: 1, approval: 'none', scopes: ['openid'],
        audiences: [world.RESOURCE] }] }) });
  t.equal(got.refused && got.refused.code, 'STS-AGENT-0078',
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
      'urn:uuid:11111111-2222-4333-8444-555555555555', []) === null
      ? 'refused' : 'taken for no agent';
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

// The doors that issue on a delegation, each answering the code it refused
// with, or '' for a token.
function doorsOf(w) {
  log.debug('Entering doorsOf().');
  const renewal = require('../oauth-oidc/agent_renewal');
  const gnap = require('../gnap/gnap_grants');
  const wst = require('../ws-trust/wstrust');
  const app = require('../common/applications').get(w.agent.client);
  const claims = { agentId: w.agent.urn, relationshipId: w.relationship,
                   sessionId: w.session };
  const out = {
    'token exchange': async function () {
      const got = await exchange(w);
      return got.refused ? got.code : '';
    },
    'GNAP': async function () {
      const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
        .projectDerived({ client: { identifier: w.agent.client,
          instanceId: w.agent.client } }, app,
        { sub: w.owner.name, username: w.owner.name,
          jti: 'jti-' + Math.random() },
        [{ access: [{ type: 'api', actions: ['openid'],
                      locations: [world.RESOURCE] }] }], {}, '');
      return got.ok ? '' : got.code;
    },
    'WS-Trust': async function () {
      const got = new wst.WsTrust(wst.WsTrust.defaultDeps())
        .projectDelegation({ subject: w.owner.name, delegation: {
          element: 'OnBehalfOf', requester: w.agent.client } },
        world.RESOURCE, 'urn:ietf:params:oauth:token-type:jwt');
      return got.ok ? '' : got.errorCode;
    },
    'refresh': async function () {
      const got = renewal.refusal(Object.assign({ renews: {
        scopes: ['openid'], targets: [world.RESOURCE] } }, claims),
      [w.agent.client]);
      return got ? got.code : '';
    },
    'use': async function () {
      return renewal.ended(Object.assign({ scope: 'openid',
        aud: world.RESOURCE, sts_agent: w.agent.urn }, claims)) || '';
    }
  };
  log.debug('Leaving doorsOf().');
  return out;
}

async function refusedEverywhere(t, w, code, what) {
  log.debug('Entering refusedEverywhere(). ' + what);
  const doors = doorsOf(w);
  for (const name of Object.keys(doors)) {
    const got = await doors[name]();
    t.equal(got, code, what + ': ' + name);
  }
  log.debug('Leaving refusedEverywhere().');
}

async function sponsor(t, k) {
  log.debug('Entering sponsor().');
  t.log.info('=== 5. a sponsor who left, and a cascade that failed ===');
  const real = k.agents.sponsorWent;
  const keeper = world.person(k, 'keeper-' + Math.random().toString(36)
    .slice(2, 8));
  const w = world.ready(k, { sponsor: keeper.dn });
  await refusedEverywhere(t, w, '', '5. a sponsor who stands');
  k.agents.sponsorWent = function () {
    log.debug('Entering sponsorWent(). It does nothing here.');
  };
  try {
    require('../common/account_state').setDisabled(keeper.name, true,
      { by: 'the-admin' });
  } finally {
    k.agents.sponsorWent = real;
  }
  t.equal(k.delegations.read(w.relationship).relationship.status, 'active',
    '5. fixture: nothing suspended the delegation');
  const doors = doorsOf(w);
  for (const name of Object.keys(doors)) {
    const got = await doors[name]();
    t.check(!!got, '5. a sponsor who is disabled: ' + name + ' refuses',
            got);
  }
  log.debug('Leaving sponsor().');
}

// `parent` and `child` are the operations of the two links; `child` null is
// a chain of one link.
function linked(k, parent, child) {
  log.debug('Entering linked().');
  if (child === null) {
    log.debug('Leaving linked(). One link.');
    return world.ready(k, { operations: parent });
  }
  const run = Math.random().toString(36).slice(2, 8);
  const owner = world.person(k, 'owner-' + run);
  const first = world.agent(k, owner);
  const second = world.agent(k, owner);
  const above = world.grant(k, owner.dn, first.urn, { depth: 2,
    delegates: [second.urn], operations: parent });
  const below = world.must(k.delegations.redelegate({ parent: above.id,
    delegator: first.urn, delegate: second.urn, sponsor: owner.dn,
    scopes: ['openid'], audiences: [world.RESOURCE],
    resources: [world.RESOURCE], operations: child, approval: 'none',
    expiresAt: above.expiresAt, depth: 1 }), 'redelegate').relationship;
  log.debug('Leaving linked().');
  return { owner: owner, agent: second, relationship: below.id,
           session: '' };
}

async function noOperations(t, k) {
  log.debug('Entering noOperations().');
  t.log.info('=== 6. a delegation that lists no operations ===');
  const real = k.delegations.chainOf;
  // The register refuses to make some of these. The rule holds for a row
  // that is there anyway.
  const stripped = function (id, which) {
    k.delegations.chainOf = function (asked) {
      const got = real(asked);
      return asked !== id || !got.ok ? got : Object.assign({}, got, {
        rows: got.rows.map((row, i) => which(i, got.rows.length)
          ? Object.assign({}, row, { operations: [] }) : row) });
    };
  };
  const cases = [
    ['one link', ['read'], null, () => true],
    ['a child under a parent that lists some', ['read'], ['read'],
     (i) => i === 0],
    ['a parent above a child that lists some', ['read'], ['read'],
     (i, n) => i === n - 1]];
  for (const one of cases) {
    const w = linked(k, one[1], one[2]);
    if (!w.session) {
      w.session = world.session(k, w.agent.urn, w.relationship);
    }
    const all = doorsOf(w);
    const names = one[2] === null ? Object.keys(all) : ['refresh', 'use'];
    for (const name of names) {
      t.equal(await all[name](), '', '6. fixture: ' + one[0] + ', all ' +
        'listed: ' + name);
    }
    stripped(w.relationship, one[3]);
    try {
      for (const name of names) {
        t.equal(await all[name](), 'STS-AGENT-0420',
          '6. ' + one[0] + ': ' + name);
      }
    } finally {
      k.delegations.chainOf = real;
    }
  }
  log.debug('Leaving noOperations().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'verdicts', async function () {
    await risk(t, k);
    noExpiry(t, world.ready(k));
    unreadable(t, k);
    await approvedOne(t, k);
    await sponsor(t, k);
    await noOperations(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_verdicts',
  describe: 'a risk, a missing expiry and an unreadable register refuse an ' +
            'agent at every door (#3028)',
  run: run
};
