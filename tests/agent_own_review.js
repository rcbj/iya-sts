// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_own_review.js
//
// ===========================================================================
// AN OWNER DOES NOT REVIEW THEIR AGENT, AND A REVIEW IS DECIDED ON WHAT IS
// TRUE WHEN IT IS RECORDED (#3404), through the real registers, directory
// and policies, in a trust realm of its own.
//
//   1. a person, a member of the group that owns it, a member of a group in
//      that group, and an application: each is an owner to a review
//   2. and a nested group gives nobody an owner's rights, nor does owning an
//      agent give an application any
//   3. an application of another realm has no entry here, and one whose
//      entry cannot be read does nothing
//   4. the agent, its delegations and the reviewer's roles are read again
//      once the review is claimed, and a refusal gives the claim back
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({ name: 'agent_own_review',
  level: process.env.LOG_LEVEL || 'info' });

const ADMIN = { name: 'the-admin', kind: 'person', administrator: true };
const OWN = 'STS-AGENT-0720';
const WRITE = 'STS-AGENT-0071';

function codeOf(result) {
  log.debug('Entering codeOf().');
  log.debug('Leaving codeOf().');
  return require('../common/error_codes').codeOf(result) || '';
}

// A caller of the management API with these roles, as its gate leaves one.
function caller(who, roles, over, deps) {
  log.debug('Entering caller().');
  const { AgentAdministration } = require('../common/agent_administration');
  const asker = new AgentAdministration(Object.assign(
    AgentAdministration.defaultDeps(), { effectiveRoles: () =>
      ({ roles: roles }) }, deps || {}));
  const gate = Object.assign({ name: who, kind: 'person', scopes: [],
    clientId: 'a-client', roles: roles,
    // The management gate records the realm that issued the token.
    // A caller that carries none is nobody in this realm.
    realm: require('../common/realms').currentId() }, over || {});
  log.debug('Leaving caller().');
  return asker.fromManagement({}, { locals: { apiCaller: gate,
    apiTokenClaims: { sub: gate.sub || '', client_id: gate.clientId } } });
}

function client(id, roles, over, deps) {
  log.debug('Entering client().');
  log.debug('Leaving client().');
  return caller(id, roles, Object.assign({ kind: 'application',
    clientId: id }, over || {}), deps);
}

// The agent of `ready()`, owned by `dn` from here on.
function ownedBy(k, dn) {
  log.debug('Entering ownedBy().');
  const w = world.ready(k);
  world.must(k.agents.act('update', { id: w.agent.id, owner: dn }, ADMIN),
             'owner');
  log.debug('Leaving ownedBy().');
  return w;
}

function send(k, w, actor) {
  log.debug('Entering send().');
  log.debug('Leaving send().');
  return k.agents.act('review', { id: w.agent.id, answer: 'confirm',
    delegations: [{ id: w.relationship, answer: 'confirm' }] }, actor);
}

async function owners(t, k) {
  log.debug('Entering owners().');
  t.log.info('=== 1. who an owner is, to a review ===');
  const run = nodeCrypto.randomBytes(3).toString('hex');
  const direct = world.person(k, 'direct-' + run);
  const nested = world.person(k, 'nested-' + run);
  const other = world.person(k, 'other-' + run);
  const inner = k.ldap.createGroup('inner-' + run,
                                   { members: [nested.name] });
  const outer = k.ldap.createGroup('outer-' + run,
                                   { members: [direct.name, inner.dn] });
  t.check(!!inner.dn && !!outer.dn, 'fixture: two groups',
    JSON.stringify([inner, outer]));
  const held = ownedBy(k, outer.dn);
  const roles = ['ADMIN_READ', 'ADMIN_WRITE'];
  t.equal(codeOf(await send(k, held, caller(direct.name, roles))), OWN,
    '1. a member of the group that owns it');
  t.equal(codeOf(await send(k, held, caller(nested.name, roles))), OWN,
    '1. a member of a group in that group');
  const id = 'reviewer-' + run;
  world.application(k, id);
  const app = k.applications.get(id);
  const mine = ownedBy(k, app.dn);
  t.equal(codeOf(await send(k, mine, client(id, roles))), OWN,
    '1. an application that owns it');
  world.application(k, 'plain-' + run);
  t.equal((await send(k, mine, client('plain-' + run, roles))).ok, true,
    '1. another application may');
  t.equal((await send(k, held, caller(other.name, roles))).ok, true,
    '1. and so may a person who is in neither group');

  t.log.info('=== 2. and what that gives ===');
  const owner = ['OWNER_READ', 'OWNER_WRITE'];
  const change = (w, actor) => k.agents.act('update',
    { id: w.agent.id, purpose: 'changed' }, actor);
  t.equal(change(held, caller(direct.name, owner)).ok, true,
    '2. a member of the group changes the agent');
  t.equal(codeOf(change(held, caller(nested.name, owner))), WRITE,
    '2. a member of a group in it does not');
  const plain = client(id, owner);
  t.check(plain.kind === 'application' && plain.keys.length === 1 &&
    plain.dn === '' && plain.standing.join() === 'none',
  '2. an application has its entry, and no owner\'s standing',
  JSON.stringify(plain));
  t.equal(codeOf(change(mine, plain)), WRITE,
    '2. and does not change the agent it owns');

  t.log.info('=== 3. another realm\'s, and one nobody can read ===');
  t.equal(client(id, roles, { realm: 'default' }).keys.length, 0,
    '3. a client of another realm has no entry in this one');
  const lost = client(id, roles, {}, { applications: function () {
    throw new Error('the directory cannot be read');
  } });
  t.equal(lost.kind, 'unreadable', '3. one whose entry cannot be read');
  t.equal(codeOf(await send(k, mine, lost)), 'STS-AGENT-0519',
    '3. reviews nothing');
  log.debug('Leaving owners().');
}

async function current(t, k) {
  log.debug('Entering current().');
  t.log.info('=== 4. what is true when it is recorded ===');
  const claims = require('../cluster/cluster_claims');
  const { AgentReviews } = require('../common/agent_reviews');
  const run = nodeCrypto.randomBytes(3).toString('hex');
  const reviewer = world.person(k, 'reviewer-' + run);
  let roles = ['ADMIN_READ', 'ADMIN_WRITE'];
  const asks = () => caller(reviewer.name, ['ADMIN_READ', 'ADMIN_WRITE'],
    { sub: 'x' }, { effectiveRoles: () => ({ roles: roles }) });
  // `during` runs while the claim is asked for.
  const review = async function (w, during) {
    log.debug('Entering review().');
    const seen = { claimed: 0, released: 0 };
    const reviews = new AgentReviews({ claims: {
      claim: async function (opts) {
        const got = await claims.claim(opts);
        seen.claimed += 1;
        during();
        return got;
      },
      release: function (handle) {
        seen.released += 1;
        return claims.release(handle);
      }
    } });
    seen.said = await reviews.review(k.agents.one(w.agent.id), {
      answer: 'confirm', delegations: [{ id: w.relationship,
                                         answer: 'confirm' }] }, asks());
    seen.last = k.agents.list({ agent: w.agent.id }).agent.review.last;
    log.debug('Leaving review().');
    return seen;
  };
  const w = world.ready(k);
  const refused = function (seen, code, what) {
    log.debug('Entering refused().');
    t.check(codeOf(seen.said) === code && seen.claimed === 1 &&
      seen.released === 1 && !seen.last, '4. ' + what +
      ' is refused, and the claim given back', codeOf(seen.said) + ' ' +
      JSON.stringify(seen));
    log.debug('Leaving refused().');
  };
  refused(await review(w, function () {
    roles = ['ADMIN_READ'];
  }), WRITE, 'a reviewer whose role was taken away meanwhile');
  roles = ['ADMIN_READ', 'ADMIN_WRITE'];
  refused(await review(w, function () {
    world.must(k.agents.act('update', { id: w.agent.id,
      owner: reviewer.name }, ADMIN), 'owner');
  }), OWN, 'one who became the owner meanwhile');
  world.must(k.agents.act('update', { id: w.agent.id,
    owner: w.owner.name }, ADMIN), 'owner');
  const more = world.person(k, 'more-' + run);
  let added = null;
  refused(await review(w, function () {
    added = world.grant(k, more.dn, w.agent.urn);
  }), 'STS-AGENT-0722', 'an answer that misses a new delegation');
  world.must(k.delegations.revoke(added.id, 'test'), 'revoke');
  const good = await review(w, function () {});
  t.check(good.said.ok === true && good.released === 0 &&
    good.last && good.last.by === reviewer.name,
  '4. where nothing changed it is recorded', JSON.stringify(good));
  const gone = world.ready(k);
  refused(await review(gone, function () {
    world.must(k.agents.act('terminate', { id: gone.agent.id }, ADMIN),
               'terminate');
  }), 'STS-AGENT-0008', 'an agent that was terminated meanwhile');
  log.debug('Leaving current().');
}

module.exports = {
  name: 'agent_own_review',
  describe: 'an owner, a group\'s members at any depth and an application ' +
    'do not review their own agent, and a review is decided on what is ' +
    'true when it is recorded (#3404)',
  run: async function (t) {
    log.debug('Entering run().');
    const k = world.registers();
    await world.inRealm(k, 'agentownreview', async function () {
      await owners(t, k);
      await current(t, k);
    });
    log.debug('Leaving run().');
  }
};
