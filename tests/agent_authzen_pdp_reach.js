// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_pdp_reach.js
//
// ===========================================================================
// THE AGENT'S HOST AND ITS RESTRICTION HOLD (#3028, sections 10 and 14).
//
// The real decision, registers, hosts and holds, in a realm of its own.
//
//   1. an agent whose host is not known is refused, and a host the question
//      names is not a host
//   2. the caller's own client may be what says which host
//   3. a hold on the person's agents at that host refuses, and lifting it
//      ends that
//   4. the hold is the PERSON's: at the same host, an agent acting for
//      somebody else is not held
//   5. through a chain, it is the person the chain begins with
//   6. every host the agent's clients run on is asked, so a second host is
//      no way round
//   7. so are the hosts of the client whose token a PEP was shown, which
//      says nothing of the agent's own host
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_authzen_pdp_reach',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = { administrator: true, name: 'the-admin' };

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(!!got && got.permit === !code && got.code === code,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

async function hold(k, person, hostId) {
  log.debug('Entering hold().');
  const placed = world.must(await k.holds.place({ userId: person, hostId: hostId,
    hosts: [{ id: hostId }] }, ADMIN), 'hold');
  log.debug('Leaving hold().');
  return placed.hold.id;
}

function noHost(t, k) {
  log.debug('Entering noHost().');
  t.log.info('=== 1, 2. which host ===');
  const owner = world.person(k, 'reach-dora');
  const it = world.agent(k, owner, { host: false });
  world.session(k, it.urn, world.grant(k, owner.dn, it.urn).id);
  const got = world.ask(k, it.urn);
  t.check(got && got.permit === false && !!got.code && !got.policy.id,
    '1. no host is known, and the policy is not asked', JSON.stringify(got));
  const lied = world.ask(k, it.urn, { named: { host: 'h', hostId: 'h' } });
  t.equal(lied.code, got.code, '1. a host the question names is not one');
  const clientId = 'reach-gateway';
  // A host names the application that registers its client (#3521).
  world.application(k, clientId);
  world.must(k.hosts.create(ADMIN, { displayName: 'gateway',
    owners: [owner.dn], clientId: clientId }), 'host');
  says(t, world.ask(k, it.urn, {}, { clientId: clientId }), '',
    '2. the caller\'s client is on one');
  log.debug('Leaving noHost().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  log.debug('Leaving run().');
  return world.inRealm(k, 'aar', async function () {
    noHost(t, k);
    t.log.info('=== 3, 4. the hold ===');
    const w = world.ready(k);
    const urn = w.agent.urn;
    says(t, world.ask(k, urn), '', '3. with no hold');
    const other = world.person(k, 'reach-eve');
    const theirs = world.grant(k, other.dn, urn);
    world.session(k, urn, theirs.id);
    const mine = { named: { delegation: w.relationship } };
    const id = await hold(k, w.owner.dn, w.agent.host);
    const held = world.ask(k, urn, mine);
    says(t, held, 'STS-AGENT-0223', '3. held');
    says(t, world.ask(k, urn, { named: { delegation: theirs.id } }), '',
      '4. for somebody else at that host, it is not');
    world.must(await k.holds.restore({ holdId: id,
      hosts: [{ id: w.agent.host }] }, ADMIN), 'restore');
    says(t, world.ask(k, urn, mine), '', '3. lifted');
    t.log.info('=== 5. through a chain ===');
    const below = world.agent(k, other);
    k.delegations.revoke(w.relationship);
    const top = world.grant(k, w.owner.dn, urn, { depth: 2,
      delegates: [below.urn] });
    const link = world.grant(k, urn, below.urn, { parent: top.id,
      sponsor: w.owner.dn });
    world.session(k, below.urn, link.id);
    says(t, world.ask(k, below.urn), '', '5. with no hold');
    await hold(k, w.owner.dn, below.host);
    says(t, world.ask(k, below.urn), 'STS-AGENT-0223',
      '5. the person at its beginning is held at the last one\'s host');
    t.log.info('=== 6. two hosts ===');
    const both = world.ready(k);
    const second = 'reach-second';
    world.application(k, second);
    world.must(k.agents.act('issueCredential', { id: both.agent.id,
      kind: 'oauth-client', ref: second }, 'the-admin'), 'credential');
    const host = world.must(k.hosts.create(ADMIN, { displayName: 'second',
      owners: [both.owner.dn], clientId: second }), 'host').host.id;
    says(t, world.ask(k, both.agent.urn), '', '6. with no hold');
    await hold(k, both.owner.dn, host);
    says(t, world.ask(k, both.agent.urn), 'STS-AGENT-0223',
      '6. held at either');
    t.log.info('=== 7. the client a PEP names ===');
    const last = world.ready(k);
    const shown = { named: { client: second } };
    // A PEP may name only the agent's own client or a gateway the agent's
    // application names (#3683); this one is named, so its hosts are asked.
    const names = function (agentClient) {
      world.must(k.applications.updateApplication(agentClient, {
        attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: second,
        actor: 'the-admin' }), 'the gateway is named');
    };
    names(last.agent.client);
    says(t, world.ask(k, last.agent.urn, shown), '', '7. with no hold');
    const at = await hold(k, last.owner.dn, host);
    says(t, world.ask(k, last.agent.urn), '', '7. held where nobody said');
    says(t, world.ask(k, last.agent.urn, shown), 'STS-AGENT-0223',
      '7. and at the named client\'s host');
    world.must(await k.holds.restore({ holdId: at, hosts: [{ id: host }] },
      ADMIN), 'restore');
    const none = world.agent(k, last.owner, { host: false });
    names(none.client);
    world.session(k, none.urn, world.grant(k, last.owner.dn, none.urn).id);
    const bare = world.ask(k, none.urn);
    const named = world.ask(k, none.urn, shown);
    t.check(bare.permit === false && named.permit === false &&
      named.code === bare.code, '7. a named client is not the agent\'s host',
    JSON.stringify([bare, named]));
  });
}

module.exports = {
  name: 'agent_authzen_pdp_reach',
  describe: 'a decision about an agent needs a known host, and the hold on ' +
            'the person it acts for refuses there (#3028)',
  run: run
};
