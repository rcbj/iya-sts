// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_adapter.js
//
// ===========================================================================
// AN AUTHZEN QUESTION ABOUT AN AGENT: WHO, AND BY WHICH DELEGATION (#3028,
// section 10).
//
// The real `authzen/agent_decision.ts` over the real registers, in a realm of
// its own.
//
//   1. every name an agent has is the agent, and nobody else is one
//   2. a subject that says it is an agent and is not is refused, once the
//      realm has an agent
//   3. two people delegating to one agent: the question that names neither is
//      refused, and each delegation is decided with its own session
//   4. what the question may name is looked up: another agent's delegation
//      or session, one that ended, and two that disagree are refused
//   5. what a question says about the agent is not read
//   6. a revoked delegation and a suspended agent are refused
//   7. a chain counts its links and names the person it begins with
//   8. another realm does not know the agent
//   9. the names a token and a connection give an agent are the agent, and a
//      credential that was revoked is nobody's to use
//  10. the remote PEPs are told of a realm's first agent, and of no other
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'list=read,read=read';

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_authzen_adapter',
  level: process.env.LOG_LEVEL || 'info' });

const OTHER = 'https://ledger.example/api';

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(!!got && got.permit === !code && got.code === code,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

function who(t, k, w) {
  log.debug('Entering who().');
  t.log.info('=== 1. who is an agent ===');
  const a = w.agent;
  [[{ type: 'agent', id: a.id }, 'its uuid'],
    [{ type: 'agent', id: a.id.toUpperCase() }, 'its uuid in capitals'],
    [{ type: 'user', id: a.urn }, 'its urn, called a user'],
    [{ type: 'user', id: a.dn }, 'its DN, called a user'],
    [{ type: 'client', id: a.client }, 'its OAuth client']]
    .forEach(function (row) {
      const got = world.ask(k, row[0]);
      says(t, got, '', '1. ' + row[1]);
      t.equal(got && got.facts.agentId, a.urn, '1. as the same agent');
    });
  [[{ type: 'user', id: w.owner.name }, 'a person'],
    [{ type: 'user', id: w.owner.dn }, 'a person\'s DN'],
    [{ type: 'user', id: a.client }, 'a user named like the client'],
    [{ type: 'client', id: 'some-client' }, 'another client'],
    [{ type: 'user', id: 'urn:uuid:11111111-2222-4333-8444-555555555555' },
      'a urn no agent has']]
    .forEach(function (row) {
      t.check(world.ask(k, row[0]) === null, '1. not an agent: ' + row[1]);
    });
  t.log.info('=== 2. who only says so ===');
  ['nobody', '11111111-2222-4333-8444-555555555555', w.owner.dn]
    .forEach(function (id) {
      says(t, world.ask(k, { type: 'agent', id: id }), 'STS-AGENT-0446',
        '2. an "agent" that is not one: ' + id.slice(0, 12));
    });
  says(t, world.ask(k, { type: 'user', id: a.dn.replace(a.id,
    '11111111-2222-4333-8444-555555555555') }), 'STS-AGENT-0446',
  '2. and a DN under the agents that names none');
  log.debug('Leaving who().');
}

function twoPeople(t, k, w) {
  log.debug('Entering twoPeople().');
  t.log.info('=== 3. one agent, two people ===');
  const bob = world.person(k, 'adapter-bob');
  const theirs = world.grant(k, bob.dn, w.agent.urn);
  const urn = w.agent.urn;
  says(t, world.ask(k, urn), 'STS-AGENT-0438', '3. neither is named');
  // One of them, or both, cannot be decided: that is not "the other one".
  const deps = k.decision.AgentDecision.defaultDeps();
  const verdicts = deps.verdicts;
  const unsure = function (ids) {
    deps.verdicts = { ACTION: verdicts.ACTION, ask: function (asked) {
      return asked.action === verdicts.ACTION.STAND &&
        ids.indexOf(asked.about.facts.relationshipId) >= 0
        ? { ok: false, refused: { reason: 'unknown', why: 'the test',
                                  code: 'STS-AGENT-0123' } }
        : verdicts.ask(asked);
    } };
    return world.ask(k, urn, {
      decision: new k.decision.AgentDecision(deps) });
  };
  [[[theirs.id], 'one, and the other covers the call'],
    [[w.relationship], 'the first, and the second covers it'],
    [[theirs.id, w.relationship], 'both']].forEach(function (row) {
    const got = unsure(row[0]);
    t.check(got && got.permit === false && got.undecided === true &&
      got.code === 'STS-AGENT-0442', '3. not decided: ' + row[1],
    JSON.stringify(got));
  });
  says(t, world.ask(k, urn, { named: { delegation: theirs.id } }),
    'STS-AGENT-0441', '3. a session of the other one is not this one\'s');
  const session = world.session(k, urn, theirs.id);
  const a = world.ask(k, urn, { named: { delegation: w.relationship } });
  const b = world.ask(k, urn, { named: { delegation: theirs.id } });
  const c = world.ask(k, urn, { named: { session: session } });
  says(t, a, '', '3. the first, named');
  says(t, b, '', '3. the second, named');
  t.check(a.facts.sessionId === w.session && b.facts.sessionId === session &&
    a.facts.delegator === w.owner.dn && b.facts.delegator === bob.dn,
  '3. each with its own session and person',
  JSON.stringify([a.facts, b.facts]));
  t.check(c.permit && c.facts.relationshipId === theirs.id,
    '3. a session names its delegation', JSON.stringify(c));
  const only = world.grant(k, world.person(k, 'adapter-carol').dn, urn,
    { resources: [OTHER], audiences: [OTHER], operations: ['list'] });
  world.session(k, urn, only.id, OTHER);
  const d = world.ask(k, urn, { resource: OTHER, operation: 'list' });
  t.check(d.permit && d.facts.relationshipId === only.id,
    '3. one that alone covers the question needs no name',
    JSON.stringify(d));
  says(t, world.ask(k, urn, { resource: OTHER }), 'STS-AGENT-0124',
    '3. two delegations do not add up to a third');
  says(t, world.ask(k, urn, { resource: OTHER,
    named: { delegation: theirs.id } }), 'STS-AGENT-0121',
  '3. and one named does not borrow from another');
  log.debug('Leaving twoPeople().');
  return { relationship: theirs.id, session: session };
}

function named(t, k, w, theirs) {
  log.debug('Entering named().');
  t.log.info('=== 4. what the question names ===');
  const other = world.ready(k);
  const ask = function (value) {
    return world.ask(k, w.agent.urn, { named: value });
  };
  says(t, ask({ delegation: other.relationship }), 'STS-AGENT-0439',
    '4. another agent\'s delegation');
  says(t, ask({ delegation: 'no-such' }), 'STS-AGENT-0439', '4. none');
  says(t, ask({ session: other.session }), 'STS-AGENT-0440',
    '4. another agent\'s session');
  says(t, ask({ session: theirs.session, delegation: w.relationship }),
    'STS-AGENT-0440', '4. a session of the other delegation');
  k.sessions.terminate(theirs.session);
  says(t, ask({ session: theirs.session }), 'STS-AGENT-0440',
    '4. a session that ended');
  says(t, ask({ delegation: theirs.relationship }), 'STS-AGENT-0441',
    '4. and its delegation has none');
  t.log.info('=== 5. what the question claims ===');
  const lied = k.decision.decide({ subject: { type: 'agent',
    id: w.agent.urn, properties: { lifecycle: 'suspended', owner: 'mallory',
      risk: 'HIGH' } }, action: { name: 'read' },
  resource: { type: 'api', id: world.RESOURCE },
  agent: { delegation: w.relationship, risk: 'HIGH', depth: 40,
           owner: 'mallory', principal: 'mallory' } }, { clientId: '' });
  t.check(lied.verdict.permit && lied.facts.owner === w.owner.dn &&
    lied.facts.risk === 'LOW' && lied.facts.depth === 1 &&
    lied.facts.lifecycle === 'active' &&
    lied.facts.principal === w.owner.dn, '5. is not read',
  JSON.stringify(lied));
  log.debug('Leaving named().');
}

function chain(t, k) {
  log.debug('Entering chain().');
  t.log.info('=== 7. a chain ===');
  const w = world.ready(k, { depth: 2 });
  const below = world.agent(k, w.owner);
  k.delegations.revoke(w.relationship);
  const top = world.grant(k, w.owner.dn, w.agent.urn, { depth: 2,
    delegates: [below.urn] });
  const link = world.grant(k, w.agent.urn, below.urn, { parent: top.id,
    sponsor: w.owner.dn });
  world.session(k, below.urn, link.id);
  const got = world.ask(k, below.urn);
  t.check(got.permit && got.facts.depth === 2 &&
    got.facts.principal === w.owner.dn, '7. two links, and who began it',
  JSON.stringify(got));
  world.editPolicy(k, { maximumDepth: '1' });
  says(t, world.ask(k, below.urn), 'STS-AGENT-0122',
    '7. a policy may refuse the second link');
  world.editPolicy(k);
  k.delegations.revoke(top.id);
  const cut = world.ask(k, below.urn);
  t.check(cut && cut.permit === false,
    '7. the first link revoked, the second is refused', JSON.stringify(cut));
  log.debug('Leaving chain().');
}

function byCredential(t, k) {
  log.debug('Entering byCredential().');
  t.log.info('=== 9. the names of a token and a connection ===');
  const w = world.ready(k);
  const a = w.agent;
  const print = 'certificate-sha256:' + 'ab'.repeat(32);
  const far = 'https://platform.example';
  const add = function (form) {
    return world.must(k.agents.act('issueCredential',
      Object.assign({ id: a.id }, form), 'the-admin'), 'credential');
  };
  add({ kind: 'spiffe', ref: 'spiffe://adapter.example/' + a.id });
  add({ kind: 'certificate', ref: print });
  const all = add({ kind: 'workload', issuer: far, subject: 'job-1' })
    .agent.credentials;
  t.equal(all.length, 4, '9. it has four credentials');
  const pair = function (subject) {
    return { type: 'workload', id: JSON.stringify([far, '', subject]) };
  };
  const names = [
    [{ type: 'party', id: a.id }, 'its uuid, of no type'],
    [{ type: 'party', id: 'urn:sts:client:' + a.client }, 'its client\'s urn'],
    [{ type: 'user', id: 'urn:sts:client:' + a.client },
      'and called a user'],
    [{ type: 'client', id: a.client }, 'its client'],
    [{ type: 'user', id: 'spiffe://adapter.example/' + a.id },
      'its SPIFFE ID'],
    [{ type: 'certificate', id: print }, 'its certificate'],
    [pair('job-1'), 'its outside workload']];
  names.forEach(function (row) {
    const got = world.ask(k, row[0]);
    says(t, got, '', '9. ' + row[1]);
    t.equal(got && got.facts.agentId, a.urn, '9. as the same agent');
  });
  [[{ type: 'party', id: 'spiffe://adapter.example/none' }, 'a SPIFFE ID'],
    [{ type: 'certificate', id: 'certificate-sha256:' + 'cd'.repeat(32) },
      'a certificate'],
    [pair('job-2'), 'a workload'],
    [{ type: 'party', id: 'urn:sts:client:nobody' }, 'a client']]
    .forEach(function (row) {
      t.check(world.ask(k, row[0]) === null, '9. no agent\'s: ' + row[1]);
    });
  all.forEach(function (one) {
    world.must(k.agents.act('revokeCredential', { id: a.id,
      credential: one.id }, 'the-admin'), 'revoke');
  });
  names.slice(1).forEach(function (row) {
    const got = world.ask(k, row[0]);
    t.check(got && got.permit === false, '9. revoked: ' + row[1],
      JSON.stringify(got));
  });
  // An issuer with several tenants: the name a PEP sends says none.
  const b = world.agent(k, world.person(k, 'tenant-ann'), { host: false });
  const at = function (who, tenant, subject) {
    return world.must(k.agents.act('issueCredential', { id: who.id,
      kind: 'workload', issuer: far, subject: subject, tenant: tenant },
    'the-admin'), 'credential');
  };
  at(b, 'north', 'job-3');
  const one = world.ask(k, pair('job-3'));
  t.equal(one && one.facts.agentId, b.urn, '9. a tenant\'s, unsaid');
  at(world.agent(k, world.person(k, 'tenant-bob'), { host: false }),
    'south', 'job-3');
  const two = world.ask(k, pair('job-3'));
  t.check(two && two.permit === false, '9. of two tenants, refused',
    JSON.stringify(two));
  log.debug('Leaving byCredential().');
}

async function firstAgent(t, k) {
  log.debug('Entering firstAgent().');
  t.log.info('=== 10. the first agent ===');
  const facade = require('../xacml/xacml');
  const real = facade.nudgeRegisteredPeps;
  let told = 0;
  facade.nudgeRegisteredPeps = function () {
    told += 1;
    throw new Error('no PEP can be told');
  };
  try {
    await world.inRealm(k, 'aaf', function () {
      const owner = world.person(k, 'first-ann');
      const made = world.agent(k, owner, { host: false });
      t.check(!!made.id && told === 1, '10. told once, and a nudge that ' +
        'fails costs nobody the agent', String(told));
      world.agent(k, owner, { host: false });
      t.equal(told, 1, '10. and not of the second');
    });
  } finally {
    facade.nudgeRegisteredPeps = real;
  }
  log.debug('Leaving firstAgent().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'aad', async function () {
    t.check(world.ask(k, { type: 'agent', id: 'nobody' }) === null,
      '2. in a realm with no agent, the word is the realm\'s own');
    const w = world.ready(k);
    who(t, k, w);
    const theirs = twoPeople(t, k, w);
    named(t, k, w, theirs);
    t.log.info('=== 6. what ended ===');
    const gone = world.ready(k);
    k.delegations.revoke(gone.relationship);
    says(t, world.ask(k, gone.agent.urn), 'STS-AGENT-0124',
      '6. a revoked delegation');
    const stopped = world.ready(k);
    world.must(k.agents.act('suspend', { id: stopped.agent.id },
      'the-admin'), 'suspend');
    const got = world.ask(k, stopped.agent.urn);
    t.check(got && got.permit === false, '6. a suspended agent',
      JSON.stringify(got));
    chain(t, k);
    byCredential(t, k);
    await firstAgent(t, k);
    await world.inRealm(k, 'aae', function () {
      t.check(world.ask(k, { type: 'user', id: w.agent.urn }) === null,
        '8. another realm does not know it');
      world.ready(k);
      says(t, world.ask(k, w.agent.id), 'STS-AGENT-0446',
        '8. nor call it an agent');
    });
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_adapter',
  describe: 'an AuthZEN question about an agent is decided by the one ' +
            'delegation it is about, from the registers (#3028)',
  run: require('./tools/operation_classes').during('list=read,read=read',
    run)
};
