// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_governance.js
//
// ===========================================================================
// WHO ANSWERS FOR AN AGENT, WHEN IT MAY START, AND WHAT STOPS IT (#3028,
// section 23), in process. `tests/protocol/sts_agent_governance.js` sees the
// same over HTTP.
//
//   1. An agent before its start is not usable, and its stored state does
//      not change. An autonomy level is one of three words and changes no
//      decision.
//   2. A sponsor is one enabled person: at a create, an update, an
//      activation, a delegation and a resumption.
//   3. Quarantine: the owner, the deputy and an operator change nothing and
//      lift nothing; an administrator releases it to suspended.
//   4. A deputy has no rights while the owner is active, and the owner's
//      while the owner is disabled.
//   5. A sponsor who is disabled or deleted: the agent is suspended, their
//      manager is asked, and only that person's acceptance changes anything.
//      Of two answers at once, and of one from each of two nodes, one counts.
//   6. A resumed agent that was restricted is restricted again.
//   7. A delegation lists its operations. One stored with none passes on
//      nothing and can be read, ended or completed, once.
//   8. A delegation is to an agent of the realm's register, passed on or
//      not, and to nobody while the register cannot be read.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const administration = require('../common/agent_administration');
const agents = require('../common/agents');
const applications = require('../common/applications');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const governance = require('../common/agent_governance');
const handover = require('../common/agent_handover');
const ldap = require('../ldap/ldap_server');
const notices = require('../common/agent_notices');

const log = require('bunyan').createLogger({ name: 'agent_governance',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(4).toString('hex');
const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const FUTURE = '2099-01-01T00:00:00Z';
const LATER = '2099-02-01T00:00:00Z';
const PAST = '2020-01-01T00:00:00Z';
const AUDIENCE = 'https://records.example';

function codeOf(result) {
  log.debug('Entering codeOf().');
  log.debug('Leaving codeOf().');
  return errorCodes.codeOf(result) || '';
}

function personOf(tag, manager) {
  log.debug('Entering personOf(). ' + tag);
  const name = 'gov-' + tag + '-' + STAMP;
  const made = ldap.createUser(name, { invent: false,
    attributes: Object.assign({ cn: name, givenName: 'Gov', sn: tag,
      mail: name + '@example.test' }, manager ? { manager: manager.dn } :
      {}) });
  log.debug('Leaving personOf().');
  return { name: name, dn: String((made && made.dn) || '') };
}

function act(action, body, actor) {
  log.debug('Entering act(). ' + action);
  log.debug('Leaving act().');
  return agents.act(action, body, actor || ADMIN);
}

function agentOf(owner, sponsor, extra) {
  log.debug('Entering agentOf().');
  const made = act('create', Object.assign({ owner: owner.name,
    sponsor: sponsor.name, purpose: 'governed ' + STAMP }, extra || {}));
  const id = made.ok ? made.agent.id : '';
  act('activate', { id: id });
  log.debug('Leaving agentOf().');
  return { id: id, urn: 'urn:uuid:' + id };
}

function read(agent) {
  log.debug('Entering read().');
  log.debug('Leaving read().');
  return agents.list({ agent: agent.id }).agent;
}

function delegationOf(from, agent, sponsor) {
  log.debug('Entering delegationOf().');
  const made = agents.delegate({ delegator: from.dn, delegate: agent.urn,
    sponsor: sponsor.dn, scopes: [], audiences: [AUDIENCE],
    resources: [AUDIENCE], operations: ['records.read'],
    expiresAt: FUTURE });
  log.debug('Leaving delegationOf().');
  return made;
}

// What the access-control policy answers a person about an agent.
function asked(who, agent, action, attributes) {
  log.debug('Entering asked(). ' + action);
  const caller = administration.fromPortal({ username: who.name });
  // The same person with the standing a token of the management API gives.
  caller.standing = ['owner'];
  caller.door = 'admin-api';
  const facts = administration.objectFacts(caller, 'agent', agent.id);
  log.debug('Leaving asked().');
  return codeOf(administration.decide({ kind: 'agent', id: agent.id,
    act: action, caller: caller, relations: facts.relations,
    state: facts.state, attributes: attributes }) || {});
}

function starts(t, p) {
  log.debug('Entering starts().');
  t.log.info('=== 1. the start and the autonomy level ===');
  const agent = agentOf(p.owner, p.sponsor, { validFrom: FUTURE,
    autonomyLevel: 'supervised' });
  const early = read(agent);
  t.check(early.lifecycle === 'active' &&
    early.effectiveLifecycle === 'pending' && early.validFrom === FUTURE,
  '1. before its start it is stored active and is not usable',
  JSON.stringify(early));
  const begun = act('update', { id: agent.id, validFrom: PAST });
  t.check(begun.ok === true && begun.agent.lifecycle === 'active' &&
    begun.agent.effectiveLifecycle === 'active' &&
    JSON.stringify(begun.agent.lifecycleChange) ===
      JSON.stringify(early.lifecycleChange),
  '1. and is usable after it, with no change of state in between',
  JSON.stringify(begun));
  [[{ validFrom: 'tomorrow' }, 'a start that is no instant'],
    [{ validFrom: LATER, expiresAt: FUTURE }, 'a start after the expiry'],
    [{ autonomyLevel: 'free' }, 'a level that is not one of the three']]
    .forEach(function (row) {
      t.equal(codeOf(act('update', Object.assign({ id: agent.id },
        row[0]))), 'STS-AGENT-0007', '1. ' + row[1] + ' is refused');
    });
  const before = read(agent);
  const said = act('update', { id: agent.id, autonomyLevel: 'autonomous' });
  t.check(said.ok === true && said.agent.autonomyLevel === 'autonomous' &&
    said.agent.effectiveLifecycle === before.effectiveLifecycle &&
    said.agent.approvalPolicy === before.approvalPolicy,
  '1. the level is stored and moves nothing else', JSON.stringify(said));
  t.equal(act('update', { id: agent.id, validFrom: '',
    autonomyLevel: '' }).agent.validFrom, null, '1. an empty one clears it');
  log.debug('Leaving starts().');
}

function onePerson(t, p) {
  log.debug('Entering onePerson().');
  t.log.info('=== 2. a sponsor is one enabled person ===');
  const group = ldap.createGroup('gov-group-' + STAMP,
    { members: [p.owner.name] });
  const app = applications.createApplication({
    identifier: 'gov-app-' + STAMP });
  const off = personOf('off');
  credentials.setAccountDisabled(off.name, true);
  const agent = agentOf(p.owner, p.sponsor);
  const other = agentOf(p.owner, p.sponsor);
  [['a group', group.dn], ['an application', app.application.dn],
    ['a disabled person', off.dn], ['nobody', 'gov-none-' + STAMP]]
    .forEach(function (row) {
      t.equal(codeOf(act('create', { owner: p.owner.name, sponsor: row[1],
        purpose: 'x' })), 'STS-AGENT-0002', '2. ' + row[0] +
        ' sponsors no agent at a create');
      t.equal(codeOf(act('update', { id: agent.id, sponsor: row[1] })),
        'STS-AGENT-0002', '2. nor at an update');
      const granted = delegationOf(p.owner, other, { dn: row[1] });
      t.check(granted.ok === false && !!codeOf(granted),
        '2. nor a delegation', JSON.stringify(granted));
    });
  const named = delegationOf(p.owner, agent, p.sponsor);
  t.check(named.ok === true, '2. an enabled person does',
    JSON.stringify(named));
  log.debug('Leaving onePerson().');
}

function quarantined(t, p) {
  log.debug('Entering quarantined().');
  t.log.info('=== 3. quarantine ===');
  const agent = agentOf(p.owner, p.sponsor, { deputy: p.deputy.name,
    operators: [p.operator.name] });
  const row = delegationOf(p.owner, agent, p.sponsor).relationship;
  t.equal(asked(p.operator, agent, 'suspend'), '',
    'fixture: an operator may suspend it');
  const put = act('quarantine', { id: agent.id });
  t.check(put.ok === true && put.agent.lifecycle === 'quarantined' &&
    delegations.read(row.id).relationship.status === 'suspended',
  '3. it is quarantined, and its delegation suspended',
  JSON.stringify(put));
  [p.owner, p.deputy, p.operator].forEach(function (who) {
    ['update', 'releaseQuarantine', 'resume', 'terminate',
      'issueCredential', 'askSponsor'].forEach(function (action) {
      const code = asked(who, agent, action);
      t.check(code === 'STS-AGENT-0700' || (who === p.deputy && !!code),
        '3. ' + who.name.split('-')[1] + ' may not ' + action, code);
    });
  });
  t.equal(codeOf(act('update', { id: agent.id, purpose: 'other' })),
    'STS-AGENT-0700', '3. its entry is frozen for an administrator too');
  t.equal(codeOf(act('resume', { id: agent.id })) !== '', true,
    '3. and it is not resumed without being released');
  const out = act('releaseQuarantine', { id: agent.id });
  t.check(out.ok === true && out.agent.lifecycle === 'suspended' &&
    delegations.read(row.id).relationship.status === 'suspended',
  '3. released, it is suspended and nothing is resumed',
  JSON.stringify(out));
  log.debug('Leaving quarantined().');
}

function deputies(t, p) {
  log.debug('Entering deputies().');
  t.log.info('=== 4. a deputy ===');
  const boss = personOf('boss');
  const agent = agentOf(boss, p.sponsor, { deputy: p.deputy.name });
  [[boss.name, 'its owner'], ['gov-group-' + STAMP, 'a group'],
    ['gov-off-' + STAMP, 'a disabled person']].forEach(function (row) {
    t.equal(codeOf(act('update', { id: agent.id, deputy: row[0] })),
      'STS-AGENT-0701', '4. ' + row[1] + ' is no deputy');
  });
  t.check(agents.ownsAny([p.deputy.dn]) === true &&
    agents.deputisedBy(p.deputy.dn).some(function (one) {
      return one.identifier === agent.id;
    }), '4. the deputy is found by the index at all times');
  t.check(asked(p.deputy, agent, 'update', ['purpose']) !== '' &&
    asked(p.deputy, agent, 'suspend') !== '',
  '4. with the owner active the deputy may do nothing');
  credentials.setAccountDisabled(boss.name, true);
  t.check(asked(p.deputy, agent, 'update', ['purpose']) === '' &&
    asked(p.deputy, agent, 'suspend') === '' &&
    asked(p.deputy, agent, 'update', ['owner']) === '',
  '4. with the owner disabled, what the owner may');
  t.check(asked(p.stranger, agent, 'suspend') !== '',
    '4. a stranger still nothing');
  const changed = act('update', { id: agent.id, purpose: 'kept' },
    { name: p.deputy.name, kind: 'person', steward: true });
  t.check(changed.ok === true && changed.agent.purpose === 'kept',
    '4. the register takes the deputy\'s change',
  JSON.stringify(changed));
  credentials.setAccountDisabled(boss.name, false);
  t.check(asked(p.deputy, agent, 'suspend') !== '',
    '4. and nothing again when the owner is back');
  log.debug('Leaving deputies().');
}

function callerOf(who, more) {
  log.debug('Entering callerOf().');
  log.debug('Leaving callerOf().');
  return administration.fromPortal(Object.assign({ username: who.name },
    more || {}));
}

function toldOf(who, ref) {
  log.debug('Entering toldOf().');
  log.debug('Leaving toldOf().');
  return notices.list(who.name).filter(function (row) {
    return row.ref === ref;
  }).length;
}

async function leaves(t, p) {
  log.debug('Entering leaves().');
  t.log.info('=== 5. a sponsor leaves ===');
  const manager = personOf('manager');
  const leaver = personOf('leaver', manager);
  const kept = agentOf(p.owner, leaver);
  const refused = agentOf(p.owner, leaver);
  const raced = agentOf(p.owner, leaver);
  const nodes = agentOf(p.owner, leaver);
  const row = delegationOf(p.owner, kept, leaver).relationship;
  credentials.setAccountDisabled(leaver.name, true);
  const now = read(kept);
  const waiting = handover.waitingFor(manager.name);
  t.check(now.lifecycle === 'suspended' && !!now.sponsorOffer &&
    now.sponsorOffer.state === 'open' && now.sponsor === leaver.dn &&
    delegations.read(row.id).relationship.status === 'suspended' &&
    waiting.length === 4,
  '5. each agent is suspended and the manager is asked, once for each',
  JSON.stringify([now, waiting.length]));
  t.equal(toldOf(manager, now.sponsorOffer.id), 1,
    '5. who is told once');
  const offers = {};
  waiting.forEach(function (one) {
    offers[one.agent.identifier] = one.offer.id;
  });
  t.equal(codeOf(act('resume', { id: kept.id })), 'STS-AGENT-0702',
    '5. nobody resumes it for a sponsor who left');
  const id = offers[kept.id];
  const others = [
    ['somebody else', callerOf(p.stranger)],
    ['the one who left', callerOf(leaver)],
    ['somebody with a delegated token', callerOf(manager,
      { delegated: true })],
    ['an agent of theirs', callerOf(manager,
      { claims: { act: { sub: kept.urn } } })]];
  for (const one of others) {
    const got = await handover.answer(one[1], id, true);
    t.check(got.ok === false && /^STS-AGENT-/.test(codeOf(got)) &&
      read(kept).sponsor === leaver.dn, '5. ' + one[0] +
      ' does not accept it', JSON.stringify(got));
  }
  const yes = await handover.answer(callerOf(manager), id, true);
  const after = read(kept);
  t.check(yes.ok === true && after.sponsor === manager.dn &&
    after.sponsorOffer.state === 'accepted' &&
    after.lifecycle === 'suspended' &&
    delegations.read(row.id).relationship.sponsor === manager.dn &&
    delegations.read(row.id).relationship.status === 'suspended',
  '5. the manager who accepts is the sponsor of both, and resumes nothing',
  JSON.stringify([yes, after]));
  t.check(act('resume', { id: kept.id }).ok === true &&
    agents.resumeDelegation(row.id, { actor: 'the-admin',
      through: 'management-api' }).ok === true,
  '5. and then each can be resumed');

  const no = await handover.answer(callerOf(manager), offers[refused.id],
    false);
  t.check(no.ok === true && read(refused).sponsor === leaver.dn &&
    read(refused).sponsorOffer.state === 'declined' &&
    read(refused).lifecycle === 'suspended',
  '5. one who declines changes nothing', JSON.stringify(read(refused)));
  t.equal(codeOf(await handover.answer(callerOf(manager),
    offers[refused.id], true)), 'STS-AGENT-0703',
  '5. and does not accept it afterwards');

  const both = await Promise.all([true, false].map(function (accept) {
    return handover.answer(callerOf(manager), offers[raced.id], accept);
  }));
  t.equal(both.filter(function (one) {
    return one.ok === true;
  }).length, 1, '5. of two answers at once one counts');

  // The other node: the same claims, and a register that has not heard.
  const old = agents.one(nodes.id);
  const there = new handover.AgentHandover({ register: function () {
    return Object.assign({}, agents, { holders: function () {
      return [old];
    } });
  } });
  const first = await handover.answer(callerOf(manager), offers[nodes.id],
    false);
  const second = await there.answer(callerOf(manager), offers[nodes.id],
    true);
  t.check(first.ok === true && codeOf(second) === 'STS-AGENT-0703' &&
    read(nodes).sponsor === leaver.dn,
  '5. nor does a second one at a node that has not heard of the first',
  JSON.stringify([first.ok, second]));

  const named = act('askSponsor', { id: refused.id,
    sponsor: p.stranger.name });
  t.check(named.ok === true && named.agent.sponsorOffer.state === 'open' &&
    named.agent.sponsorOffer.to === p.stranger.dn &&
    handover.waitingFor(p.stranger.name).length === 1,
  '5. an administrator asks another', JSON.stringify(named));
  t.equal(codeOf(act('askSponsor', { id: refused.id,
    sponsor: 'gov-group-' + STAMP })), 'STS-AGENT-0002',
  '5. who is one person');

  const lone = personOf('lone');
  const alone = agentOf(p.owner, lone);
  ldap.deletePerson(lone.dn, { via: 'agent_governance.js' });
  t.check(read(alone).lifecycle === 'suspended' &&
    read(alone).sponsorOffer === null,
  '5. a deleted sponsor with no manager suspends it, and nobody is asked',
  JSON.stringify(read(alone)));
  log.debug('Leaving leaves().');
}

function resumed(t, p) {
  log.debug('Entering resumed().');
  t.log.info('=== 6. resumed to what it was ===');
  const agent = agentOf(p.owner, p.sponsor);
  act('restrict', { id: agent.id });
  act('suspend', { id: agent.id });
  t.equal(act('resume', { id: agent.id }).agent.lifecycle, 'restricted',
    '6. a restricted agent is restricted again');
  act('suspend', { id: agent.id });
  act('quarantine', { id: agent.id });
  const reported = agents.compromised(agent.id, { actor: 'a report' });
  t.check(reported.ok && !reported.suspended &&
    read(agent).lifecycle === 'quarantined',
  '6. a suspended one is quarantined, and a compromise leaves it so',
  JSON.stringify(reported));
  t.equal(act('releaseQuarantine', { id: agent.id }).agent.lifecycle,
    'suspended', '6. and released to suspended');
  t.equal(act('resume', { id: agent.id }).agent.lifecycle, 'restricted',
    '6. through both stops it is still restricted');
  act('quarantine', { id: agent.id });
  act('releaseQuarantine', { id: agent.id });
  t.equal(act('resume', { id: agent.id }).agent.lifecycle, 'restricted',
    '6. and so it is when quarantined while restricted');
  t.check(agents.compromised(agent.id, { actor: 'a report' }).suspended &&
    read(agent).lifecycle === 'suspended',
  '6. a compromise suspends a restricted agent');
  t.equal(act('resume', { id: agent.id }).agent.lifecycle, 'restricted',
    '6. and resuming it leaves the restriction');
  const again = act('resume', { id: agent.id });
  t.check(codeOf(again) === 'STS-AGENT-0003' &&
    /use unrestrict/.test(JSON.stringify(again)) &&
    read(agent).lifecycle === 'restricted',
  '6. a resume sent twice leaves it restricted', JSON.stringify(again));
  act('suspend', { id: agent.id });
  t.equal(codeOf(act('unrestrict', { id: agent.id })), 'STS-AGENT-0003',
    '6. the restriction of a suspended one is not lifted');
  act('resume', { id: agent.id });
  t.equal(act('unrestrict', { id: agent.id }).agent.lifecycle, 'active',
    '6. lifting the restriction is an act of its own');
  const plain = agentOf(p.owner, p.sponsor);
  act('suspend', { id: plain.id });
  t.equal(act('resume', { id: plain.id }).agent.lifecycle, 'active',
    '6. and an active one active');
  log.debug('Leaving resumed().');
}

// Takes the operations off a stored delegation, as one an earlier build
// stored.
function strip(id) {
  log.debug('Entering strip().');
  const entry = credentials.delegationStore('readDelegationEntry', [id]);
  const attributes = Object.assign({}, entry.attributes || entry);
  Object.keys(attributes).forEach(function (name) {
    if (['dn', 'stsdelegationoperation'].indexOf(name.toLowerCase()) >= 0) {
      delete attributes[name];
    }
  });
  credentials.delegationStore('writeDelegationEntry', [id, attributes]);
  log.debug('Leaving strip().');
}

async function operations(t, p) {
  log.debug('Entering operations().');
  t.log.info('=== 7. the operations of a delegation ===');
  const agent = agentOf(p.owner, p.sponsor);
  const body = { delegator: p.owner.dn, delegate: agent.urn,
    sponsor: p.sponsor.dn, audiences: [AUDIENCE], expiresAt: FUTURE };
  [[undefined, 'no operations'], [[], 'an empty list']]
    .forEach(function (one) {
      t.equal(codeOf(agents.delegate(Object.assign({}, body,
        one[0] ? { operations: one[0] } : {}))), 'STS-AGENT-0708',
      '7. one with ' + one[1] + ' is not made');
    });
  const made = delegationOf(p.owner, agent, p.sponsor);
  const id = made.relationship.id;
  t.equal(codeOf(await delegations.complete(id, ['records.delete'])),
    'STS-AGENT-0709', '7. a list that is there is not changed');
  strip(id);
  const old = delegations.read(id);
  t.check(old.ok === true && old.relationship.operations.length === 0,
    'fixture: it is stored with none', JSON.stringify(old));
  t.equal(codeOf(await delegations.complete(id, Array.from({ length: 65 },
    (_one, i) => 'op' + i))), 'STS-AGENT-0421',
  '7. nor with more operations than a delegation may list');
  t.equal(codeOf(await delegations.complete(id, [])), 'STS-AGENT-0708',
    '7. completing it with none is refused');
  const stale = JSON.parse(JSON.stringify(old.relationship));
  const many = await Promise.all(['read', 'list', 'count', 'find']
    .map(function (one) {
      return delegations.complete(id, [one], { actor: 'the-admin',
                                               through: 'management' });
    }));
  const won = many.filter(function (one) {
    return one.ok === true;
  });
  const now = delegations.read(id).relationship;
  t.check(won.length === 1 && now.operations.length === 1 &&
    won[0].relationship.operations[0] === now.operations[0],
  '7. of four completions at once one counts, and it is what is stored',
  JSON.stringify([many.map(codeOf), now.operations]));
  t.check(now.history.some(function (one) {
    return one.act === 'complete' && one.actor === 'the-admin';
  }), '7. and its history says who listed them',
  JSON.stringify(now.history));
  // Another node that has not heard: its copy still lists none.
  const Engine = delegations.AgentDelegations;
  const other = new Engine(Object.assign(Engine.defaultDeps(), { store: {
    list: function () {
      return [stale];
    },
    find: function () {
      return [stale];
    },
    read: function () {
      return JSON.parse(JSON.stringify(stale));
    },
    write: function () {
      t.check(false, '7. a second node wrote its own list');
    },
    delete: function () {
      t.check(false, '7. a second node deleted the delegation');
    } } }));
  t.equal(codeOf(await other.complete(id, ['pay'])), 'STS-AGENT-0709',
    '7. nor does another node that has not heard complete it');
  strip(id);
  delegations.revoke(id);
  t.equal(codeOf(await delegations.complete(id, ['read'])),
    'STS-AGENT-0077', '7. one that was ended is not completed');
  log.debug('Leaving operations().');
}

function delegates(t, p) {
  log.debug('Entering delegates().');
  t.log.info('=== 8. a delegation is to a registered agent ===');
  const agent = agentOf(p.owner, p.sponsor);
  const other = agentOf(p.owner, p.sponsor);
  const group = ldap.createGroup('gov-delegate-' + STAMP, {});
  const app = applications.createApplication({
    identifier: 'gov-delegate-app-' + STAMP });
  const gone = 'urn:uuid:' + nodeCrypto.randomUUID();
  const body = { delegator: p.owner.dn, sponsor: p.sponsor.dn,
    audiences: [AUDIENCE], operations: ['records.read'], depth: 2,
    delegates: [other.urn, p.stranger.dn, gone], expiresAt: FUTURE };
  const root = delegations.grant(Object.assign({ delegate: agent.urn },
                                               body));
  t.check(root.ok === true, 'fixture: a delegation that may be passed on',
          JSON.stringify(root));
  const below = { delegator: agent.urn, sponsor: p.sponsor.dn,
                  parent: root.ok ? root.relationship.id : '' };
  const before = delegations.list().relationships.length;
  [[p.stranger.dn, 'a person'], [group.dn, 'a group'],
    [app.application.dn, 'an application'],
    [gone, 'an agent that is not registered']].forEach(function (one) {
    t.check(!!one[0], 'fixture: ' + one[1]);
    t.equal(codeOf(delegations.grant(Object.assign({}, body,
      { delegate: one[0] }))), 'STS-AGENT-0717',
    '8. none is made to ' + one[1]);
    t.equal(codeOf(delegations.grant(Object.assign({}, below,
      { delegate: one[0] }))), 'STS-AGENT-0717',
    '8. nor passed on to ' + one[1]);
  });
  const real = credentials.directoryInstalled().readAgentEntry;
  credentials.directoryInstalled().readAgentEntry = function () {
    throw new Error('the directory is down');
  };
  try {
    t.equal(codeOf(delegations.grant(Object.assign({}, below,
      { delegate: other.urn }))), 'STS-AGENT-0330',
    '8. nor to anybody while the register cannot be read');
  } finally {
    credentials.directoryInstalled().readAgentEntry = real;
  }
  t.equal(delegations.list().relationships.length, before,
    '8. and none of them was stored');
  t.check(delegations.grant(Object.assign({}, below,
    { delegate: other.urn })).ok === true,
  '8. the same one to a registered agent is');
  log.debug('Leaving delegates().');
}

async function cases(t) {
  log.debug('Entering cases().');
  const p = { owner: personOf('owner'), sponsor: personOf('sponsor'),
    deputy: personOf('deputy'), operator: personOf('operator'),
    stranger: personOf('stranger') };
  t.check(governance.stands(p.owner.name), 'fixture: the owner stands');
  starts(t, p);
  onePerson(t, p);
  quarantined(t, p);
  deputies(t, p);
  await leaves(t, p);
  resumed(t, p);
  await operations(t, p);
  delegates(t, p);
  log.debug('Leaving cases().');
}

module.exports = {
  name: 'agent_governance',
  describe: 'the start, the quarantine, the deputy and the one sponsor of ' +
    'an agent, and who takes over from a sponsor who leaves (#3028)',
  run: require('./tools/delegators_hold_all').during(cases)
};
