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
//      one issued before is refused at use where that link is the one the
//      token was issued on; a parent above it is decided at the next
//      issuance (#3689)
//   7. a realm's policy that denies is the only change, and every door and
//      every use refuses; put back, each is open again
//   8  an agent that acts for itself needs no host; one it has that cannot be
//      read refuses, and a hold at either of two is found
//   9  a stored list that is too long gets no token
//  10  an address that climbs, or hides a slash, is not beneath the one the
//      delegation names, at the doors that read an address
//  11  the person's page of a delegation names the operations the realm's
//      policy has them approve each time, as that policy answers, and none
//      it would refuse for another reason
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_verdicts',
  level: process.env.LOG_LEVEL || 'info' });

async function risk(t, k) {
  log.debug('Entering risk().');
  t.log.info('=== 1. a HIGH risk ===');
  const w = world.ready(k);
  const renewal = require('../oauth-oidc/agent_renewal');
  const claims = { relationshipId: w.relationship, sessionId: w.session,
                   sts_agent: w.agent.urn, scope: 'openid',
                   aud: world.RESOURCE };
  const before = await world.exchange(w);
  t.check(before.refused === false && renewal.ended(claims) === null,
    '1. an agent nobody has reported is issued its token',
    JSON.stringify(before));
  const both = { aud: [world.RESOURCE, 'https://not-passed-on.example'] };
  t.check(!!renewal.ended(Object.assign({}, claims, both)),
    '1. a token for two APIs is no longer good when one of them is not ' +
    'passed on');
  t.check(renewal.ended(Object.assign({ renews: true }, claims, both)) ===
    null, '1. and a refresh token may still be renewed for the other');
  world.must(k.facts.record({ subject: w.agent.urn, score: 1000,
    source: 'service' }), 'risk');
  const after = await world.exchange(w);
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

function down() {
  log.debug('Entering down().');
  log.debug('Leaving down().');
  throw new Error('it is away');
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
  const w = world.ready(k);
  t.equal(ownToken(w), '', '3. an agent whose marks are read has its token');
  const facts = require('../risk/agent_facts');
  const marks = facts.deps.marks;
  facts.deps.marks = { get: down };
  try {
    t.check(!!ownToken(w), '3. one whose marks cannot be read has none');
  } finally {
    facts.deps.marks = marks;
  }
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

async function refusedEverywhere(t, w, code, what) {
  log.debug('Entering refusedEverywhere(). ' + what);
  const doors = world.doorsOf(w);
  for (const name of Object.keys(doors)) {
    const got = await doors[name]();
    t.equal(got, code, what + ': ' + name);
  }
  log.debug('Leaving refusedEverywhere().');
}

async function sponsor(t, k) {
  log.debug('Entering sponsor().');
  t.log.info('=== 5. a sponsor who left, and a cascade that failed ===');
  const real = k.delegations.suspend;
  const keeper = world.person(k, 'keeper-' +
    nodeCrypto.randomBytes(3).toString('hex'));
  const w = world.ready(k, { sponsor: keeper.dn });
  await refusedEverywhere(t, w, '', '5. a sponsor who stands');
  k.delegations.suspend = function () {
    log.debug('Entering suspend(). It fails here.');
    log.debug('Leaving suspend().');
    return { ok: false, errors: ['the cascade is down'] };
  };
  try {
    require('../common/account_state').setDisabled(keeper.name, true,
      { by: 'the-admin' });
  } finally {
    k.delegations.suspend = real;
  }
  t.equal(k.delegations.read(w.relationship).relationship.status, 'active',
    '5. fixture: nothing suspended the delegation');
  const doors = world.doorsOf(w);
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
  const run = nodeCrypto.randomBytes(3).toString('hex');
  const owner = world.person(k, 'owner-' + run);
  const first = world.agent(k, owner);
  const second = world.agent(k, owner);
  const above = world.grant(k, owner.dn, first.urn, { depth: 2,
    delegates: [second.urn], operations: parent });
  const below = world.must(k.delegations.grant({ parent: above.id,
    delegator: first.urn, delegate: second.urn, sponsor: owner.dn,
    scopes: ['openid'], audiences: [world.RESOURCE],
    resources: [world.RESOURCE], operations: child, approval: 'none',
    expiresAt: above.expiresAt, depth: 1 }), 'the child').relationship;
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
    // A use decides the leaf and asks of the parent only whether it is
    // live (rcbj, 2026-12-30, #3689): the refresh, an issuance, refuses.
    ['a parent above a child that lists some', ['read'], ['read'],
     (i, n) => i === n - 1, ['use']]];
  for (const one of cases) {
    const w = linked(k, one[1], one[2]);
    if (!w.session) {
      w.session = world.session(k, w.agent.urn, w.relationship);
    }
    const all = world.doorsOf(w);
    const names = one[2] === null ? Object.keys(all) : ['refresh', 'use'];
    for (const name of names) {
      t.equal(await all[name](), '', '6. fixture: ' + one[0] + ', all ' +
        'listed: ' + name);
    }
    stripped(w.relationship, one[3]);
    try {
      for (const name of names) {
        const passes = (one[4] || []).indexOf(name) >= 0;
        t.equal(await all[name](), passes ? '' : 'STS-AGENT-0420',
          '6. ' + one[0] + ': ' + name + (passes ? ' still passes' : ''));
      }
    } finally {
      k.delegations.chainOf = real;
    }
  }
  log.debug('Leaving noOperations().');
}

// A row from before there was a limit gets no token, and can be ended.
async function tooLong(t, k) {
  log.debug('Entering tooLong().');
  t.log.info('=== 9. a stored list that is too long ===');
  const w = world.ready(k);
  const real = k.delegations.chainOf;
  const lists = { delegates: 0, operations: 0, resources: 0, audiences: 0,
                  scopes: 0 };
  for (const name of Object.keys(lists)) {
    k.delegations.chainOf = function (id) {
      const got = real(id);
      return !got.ok ? got : Object.assign({}, got, {
        rows: got.rows.map((row) => Object.assign({}, row, {
          [name]: (row[name] || []).concat(Array.from({ length: 65 },
            (_, i) => 'https://v' + i + '.example/')) })) });
    };
    try {
      const doors = world.doorsOf(w);
      t.equal(await doors.refresh(), 'STS-AGENT-0421', '9. ' + name +
        ': a refresh');
      t.equal(await doors.use(), 'STS-AGENT-0395', '9. ' + name +
        ': a use');
    } finally {
      k.delegations.chainOf = real;
    }
  }
  await refusedEverywhere(t, w, '', '9. as it is stored');
  log.debug('Leaving tooLong().');
}

// What is beneath a permitted address is covered, and what only seems so is
// not.
function beneath(t, k) {
  log.debug('Entering beneath().');
  t.log.info('=== 10. an address beneath a permitted one ===');
  const w = world.ready(k);
  const gnap = require('../gnap/gnap_grants');
  const app = k.applications.get(w.agent.client);
  // Each answers whether the address is left. A GNAP right is asked for at
  // the audience of its session as well.
  const doors = {
    'AuthZEN': (address) => world.ask(k, w.agent.urn,
      { resource: address }).permit,
    'GNAP': function (address) {
      const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
        .projectDerived({ client: { identifier: w.agent.client,
          instanceId: w.agent.client } }, app,
        { sub: w.owner.name, username: w.owner.name,
          jti: 'jti-' + nodeCrypto.randomUUID() },
        [{ access: [{ type: 'api', actions: ['openid'],
                      locations: [world.RESOURCE, address] }] }], {}, '');
      return got.ok === true && got.kept.targets.indexOf(address) >= 0;
    }
  };
  for (const name of Object.keys(doors)) {
    t.equal(doors[name](world.RESOURCE + '/deeds'), true,
      '10. ' + name + ': one beneath it');
    ['/../other', '/%2e%2e/other', '/a%2fother'].forEach(function (end) {
      t.equal(doors[name](world.RESOURCE + end), false,
        '10. ' + name + ': ' + end);
    });
  }
  log.debug('Leaving beneath().');
}

// Its own token, from its own client.
function ownToken(w, more) {
  log.debug('Entering ownToken().');
  const got = require('../common/agent_issuance').issueItself(Object.assign({
    agentId: w.agent.urn, clientIds: [w.agent.client], door: 'oauth',
    grant: 'client_credentials', scopes: ['openid'] }, more));
  log.debug('Leaving ownToken().');
  return got.ok ? '' : require('../common/error_codes').codeOf(got) ||
    'refused';
}

// It needs no host. What cannot be read of one it has is not "none".
async function itself(t, k) {
  log.debug('Entering itself().');
  t.log.info('=== 8. an agent that acts for itself ===');
  const owner = world.person(k, 'self-' +
    nodeCrypto.randomBytes(3).toString('hex'));
  t.equal(ownToken({ agent: world.agent(k, owner, { host: false }) }), '',
    '8. it needs no host');
  const w = world.ready(k);
  t.equal(ownToken(w), '', '8. and one it has is no obstacle');
  const away = function (register, name, answer, what) {
    const real = register[name];
    register[name] = answer;
    try {
      const got = ownToken(w);
      t.check(!!got, '8. ' + what + ' refuses', got);
    } finally {
      register[name] = real;
    }
  };
  const down = function () {
    throw new Error('the directory is away');
  };
  const none = () => ({ ok: false, errors: ['away'] });
  away(k.hosts, 'hostForClient', down, 'an index that cannot be read');
  away(k.hosts, 'hostsOfClient', down, 'or one that cannot say how many');
  away(k.hosts, 'get', down, 'a host that cannot be read');
  away(k.hosts, 'get', none, 'a host that is not answered');
  away(k.holds, 'check', down, 'holds that cannot be read');
  // As when two processes each bound the client to a host of their own.
  const other = world.agent(k, owner);
  const hold = world.must(await k.holds.place({ userId: owner.dn,
    hostId: other.host, hosts: [{ id: other.host }] }, 'the-admin'), 'hold');
  const single = k.hosts.hostForClient;
  const both = k.hosts.hostsOfClient;
  const twice = { agent: world.agent(k, owner, { host: false }) };
  k.hosts.hostForClient = (id) => id === twice.agent.client ? ''
    : single.call(k.hosts, id);
  k.hosts.hostsOfClient = (id) => id === twice.agent.client
    ? [w.agent.host, other.host] : both.call(k.hosts, id);
  try {
    t.equal(ownToken(twice), 'STS-AGENT-0223', '8. a hold at one of two ' +
      'hosts of its client is found', JSON.stringify(hold));
    t.equal(ownToken(twice, { hostIds: [] }), 'STS-AGENT-0223',
      '8. and a door that names no host has not named one');
  } finally {
    k.hosts.hostForClient = single;
    k.hosts.hostsOfClient = both;
  }
  log.debug('Leaving itself().');
}

async function onlyPolicy(t, k) {
  log.debug('Entering onlyPolicy().');
  t.log.info('=== 7. only the realm\'s policy changes ===');
  const w = world.ready(k);
  await refusedEverywhere(t, w, '', '7. the policy as it comes');
  world.editPolicy(k, { refuseRisk: 'LOW' });
  await refusedEverywhere(t, w, 'STS-AGENT-0122', '7. a policy that denies');
  world.editPolicy(k);
  await refusedEverywhere(t, w, '', '7. and put back');
  log.debug('Leaving onlyPolicy().');
}

function eachTime(t, k) {
  log.debug('Entering eachTime().');
  t.log.info('=== 11. what is approved each time ===');
  const config = require('../common/config');
  const { PortalAgentDelegations } =
    require('../portal/portal_agent_delegations');
  const pages = require('../portal/web_agent_delegations');
  const book = new PortalAgentDelegations(
    PortalAgentDelegations.defaultDeps());
  const w = world.ready(k, { operations: ['read', 'pay', 'list'] });
  const view = function (id) {
    log.debug('Entering view().');
    log.debug('Leaving view().');
    return book.oneFor(k.delegations.read(id || w.relationship)
      .relationship);
  };
  const said = function () {
    log.debug('Entering said().');
    log.debug('Leaving said().');
    return view().approvedEachTime.join();
  };
  const drawn = function (one) {
    log.debug('Entering drawn().');
    const html = pages.alsoAsks(one.delegation, one, {
      html: (key, values) => key + ' ' + ((values || {}).operations || '') });
    log.debug('Leaving drawn().');
    return html;
  };
  t.equal(said(), 'pay', '11. an operation the realm gave no class');
  t.check(/realmAsks pay</.test(drawn(view())),
    '11. and the page names it', drawn(view()));
  const other = world.ready(k, { operations: ['read'] }).relationship;
  t.check(view(other).approvedEachTime.length === 0 &&
          /mayAsk/.test(drawn(view(other))),
    '11. one with none of them says that something may ask',
    drawn(view(other)));
  const asks = world.ready(k, { operations: ['pay'],
                                approval: 'webauthn' }).relationship;
  t.equal(drawn(view(asks)), '',
    '11. one that asks itself says only that');
  world.editPolicy(k, { runsAlone: 'read, reversible, unclassified' });
  t.equal(said(), '', '11. a policy that lets it run alone is believed');
  world.editPolicy(k, { runsAlone: 'none' });
  t.equal(said(), 'read,pay,list',
    '11. and one that lets nothing run alone');
  world.editPolicy(k);
  const classes = config.value('agents.operationClasses').join(',');
  world.must(config.setOverride('agents.operationClasses',
    classes + ',pay=reversible'), 'classes');
  t.equal(said(), '', '11. so is the class the realm gives it');
  world.must(config.setOverride('agents.operationClasses', classes),
             'classes');
  world.must(k.delegations.suspend(w.relationship,
    { actor: w.owner.name, through: 'portal' }), 'suspend');
  t.equal(said(), '', '11. one that is not live says nothing of a use');
  const risky = world.ready(k, { operations: ['pay'] });
  world.must(k.facts.record({ subject: risky.agent.urn, score: 1000,
    source: 'service' }), 'risk');
  t.equal(view(risky.relationship).approvedEachTime.join(), '',
    '11. nor does one an approval would not help');
  log.debug('Leaving eachTime().');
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
    await onlyPolicy(t, k);
    await itself(t, k);
    await tooLong(t, k);
    beneath(t, k);
    eachTime(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_verdicts',
  describe: 'a risk, a missing expiry and an unreadable register refuse an ' +
            'agent at every door (#3028)',
  run: run
};
