// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_run_evidence.js
//
// ===========================================================================
// THE WORKLOAD AN AGENT SHOWED IN THIS RUN (#3028): what an exchange records
// on the execution session, how a gateway's session follows the agent's, and
// the rule of the realm's policy that demands it.
//
// The realm's policy is edited to need it for `consequential`, and that class
// runs alone here, so no approval is in the way. `read` needs nothing, and is
// asked beside each refusal: the refusal is about the evidence and not about
// the agent.
// ===========================================================================

const nodeCrypto = require('crypto');
const kit = require('./tools/agent_authz_world');
const { ownProcess } = require('./tools/own_process');

const log = require('bunyan').createLogger({
  name: 'agent_run_evidence', level: process.env.LOG_LEVEL || 'info' });

const NEEDED = 'STS-AGENT-0795';
const CLASSES = 'read=read,list=read,openid=read,pay=consequential';
const HOUR_MS = 60 * 60 * 1000;

function bind(k, agent, name) {
  log.debug('Entering bind().');
  const ref = 'spiffe://runs.example/' + name + '-' +
    nodeCrypto.randomBytes(3).toString('hex');
  const held = kit.must(k.agents.act('issueCredential', { id: agent.id,
    kind: 'spiffe', ref: ref }, 'the-admin'), 'spiffe').agent;
  const one = held.credentials.filter((row) => row.ref === ref)[0];
  log.debug('Leaving bind().');
  return { id: one.id, ref: ref };
}

// A person, their agent, and the gateway it passes its delegation on to.
function worldOf(k) {
  log.debug('Entering worldOf().');
  const owner = kit.person(k, 'owner-' +
    nodeCrypto.randomBytes(3).toString('hex'));
  const agent = kit.agent(k, owner);
  const gateway = kit.agent(k, owner);
  const terms = { operations: ['read', 'pay'] };
  const row = kit.grant(k, owner.dn, agent.urn, Object.assign({ depth: 2,
    delegates: [gateway.urn] }, terms));
  const onward = kit.grant(k, agent.urn, gateway.urn, Object.assign({
    parent: row.id, sponsor: owner.dn }, terms));
  const w = { k: k, owner: owner, agent: agent, gateway: gateway,
    row: row, onward: onward, workload: bind(k, agent, 'agent'),
    shown: function (ref, ms) {
      return { spiffeId: ref, expiresAt: Date.now() + (ms || HOUR_MS) };
    },
    // The agent's exchange of the person's token.
    first: async function (over) {
      return kit.exchange({ owner: owner, agent: agent }, over);
    },
    // The gateway's, of the token the agent was issued in `session`.
    next: async function (session, over) {
      return kit.exchange({ owner: owner, agent: gateway }, Object.assign({
        subject: { sub: owner.name, username: owner.name,
          jti: 'jti-' + nodeCrypto.randomUUID(), sts_agent: agent.urn,
          relationshipId: row.id, sessionId: session } }, over || {}));
    },
    may: function (who, session, operation) {
      return kit.ask(k, who.urn, { operation: operation || 'pay',
        named: { delegation: who === agent ? row.id : onward.id,
                 session: session } });
    } };
  log.debug('Leaving worldOf().');
  return w;
}

function refused(t, w, who, session, what) {
  log.debug('Entering refused().');
  const got = w.may(who, session);
  const read = w.may(who, session, 'read');
  t.check(got.permit === false && got.code === NEEDED &&
    read.permit === true, what, JSON.stringify([got.code, got.why, read.code,
    read.why]));
  log.debug('Leaving refused().');
}

function allowed(t, w, who, session, what) {
  log.debug('Entering allowed().');
  const got = w.may(who, session);
  t.check(got.permit === true, what, JSON.stringify([got.code, got.why]));
  log.debug('Leaving allowed().');
}

async function off(t, k) {
  log.debug('Entering off().');
  const w = worldOf(k);
  const got = await w.first();
  t.check(got.refused !== true && !!got.sessionId, '1. fixture: a session',
    JSON.stringify(got));
  kit.editPolicy(k, { runsAlone: 'read, consequential' });
  allowed(t, w, w.agent, got.sessionId,
    '1. a realm that did not turn the rule on asks for no evidence');
  log.debug('Leaving off().');
}

async function shown(t, k) {
  log.debug('Entering shown().');
  const w = worldOf(k);
  const without = await w.first();
  refused(t, w, w.agent, without.sessionId, '2. a workload that is recorded ' +
    'for the agent and was not presented is no evidence');
  const got = await w.first({ workload: w.shown(w.workload.ref) });
  allowed(t, w, w.agent, got.sessionId, '2. one it presented is');
  const later = await w.first();
  t.check(got.sessionId !== without.sessionId &&
    later.sessionId === without.sessionId, '2. a request that shows none ' +
    'is not put in the session of one that did',
  JSON.stringify([without.sessionId, got.sessionId, later.sessionId]));
  refused(t, w, w.agent, later.sessionId,
    '2. and has no evidence, while the other has');
  const view = k.sessions.get(got.sessionId).session;
  t.check(view.workload === w.workload.ref &&
    Date.parse(view.workloadExpiresAt) > Date.now(),
  '2. and the session says which, and until when', JSON.stringify(view));
  const unnamed = w.may(w.agent, '');
  t.check(unnamed.permit === false && unnamed.code === NEEDED, '2. a ' +
    'question that names no session is not told of another run\'s',
  JSON.stringify(unnamed));
  kit.must(k.agents.act('revokeCredential', { id: w.agent.id,
    credential: w.workload.id }, 'the-admin'), 'revoke');
  refused(t, w, w.agent, got.sessionId,
    '2. and is not any more once the credential is revoked');
  log.debug('Leaving shown().');
}

async function onward(t, k) {
  log.debug('Entering onward().');
  const w = worldOf(k);
  const own = bind(k, w.gateway, 'gateway');
  const bare = await w.first();
  const lent = await w.next(bare.sessionId, { workload: w.shown(own.ref) });
  t.check(lent.refused !== true && lent.sessionId !== bare.sessionId,
    '3. fixture: the gateway\'s session', JSON.stringify(lent));
  refused(t, w, w.gateway, lent.sessionId, '3. what the gateway shows of ' +
    'itself is not what the agent showed');
  t.check(lent.operations.indexOf('read') >= 0 &&
    lent.operations.indexOf('pay') < 0, '3. nor does its token carry what ' +
    'needs evidence', JSON.stringify(lent.operations));
  const plain = await w.next(bare.sessionId);
  const got = await w.first({ workload: w.shown(w.workload.ref) });
  const passed = await w.next(got.sessionId);
  t.check(passed.refused !== true && passed.sessionId !== lent.sessionId &&
    passed.sessionId !== plain.sessionId &&
    passed.operations.indexOf('pay') >= 0,
    '3. another run of the agent\'s is another session of the gateway\'s',
    JSON.stringify(passed));
  allowed(t, w, w.gateway, passed.sessionId,
    '3. the gateway goes on with what the agent showed');
  refused(t, w, w.gateway, lent.sessionId,
    '3. and the other run is none the better for it');
  const mixed = await w.next(bare.sessionId,
    { agentSession: passed.sessionId });
  t.check(mixed.refused === true && mixed.code === 'STS-AGENT-0394',
    '3. a run cannot name a session that followed another',
    JSON.stringify(mixed));
  kit.must(k.sessions.terminate(got.sessionId), 'terminate');
  refused(t, w, w.gateway, passed.sessionId,
    '3. once the agent\'s session has ended, what it showed is over');
  log.debug('Leaving onward().');
}

async function over(t, k) {
  log.debug('Entering over().');
  const w = worldOf(k);
  const got = await w.first({ workload: w.shown(w.workload.ref, 2000) });
  const passed = await w.next(got.sessionId);
  allowed(t, w, w.gateway, passed.sessionId, '4. fixture: evidence for two ' +
    'seconds');
  await new Promise((resolve) => setTimeout(resolve, 2100));
  refused(t, w, w.agent, got.sessionId, '4. expired evidence is none');
  refused(t, w, w.gateway, passed.sessionId, '4. for the gateway as well');
  const again = await w.first({ workload: w.shown(w.workload.ref) });
  t.equal(again.sessionId, got.sessionId, '4. shown again, it is the same ' +
    'session');
  allowed(t, w, w.gateway, passed.sessionId,
    '4. and the gateway goes on in its own');
  await w.first({ workload: w.shown(w.workload.ref, 1000) });
  const view = k.sessions.get(got.sessionId).session;
  t.check(Date.parse(view.workloadExpiresAt) > Date.now() + 60000,
    '4. a shorter one does not replace it', JSON.stringify(view));
  log.debug('Leaving over().');
}

async function unread(t, k) {
  log.debug('Entering unread().');
  const w = worldOf(k);
  const got = await w.first({ workload: w.shown(w.workload.ref) });
  k.sessions.evidence = function () {
    throw new Error('the store is away');
  };
  let said;
  try {
    said = w.may(w.agent, got.sessionId);
  } finally {
    delete k.sessions.evidence;
  }
  t.check(said.permit === false, '5. a store that cannot be read refuses',
    JSON.stringify(said));
  allowed(t, w, w.agent, got.sessionId, '5. and permits once it can be');
  const merge = k.sessions.constructor.SESSION_ROWS.mergeRow;
  const base = { id: 's', endedAt: 0, endReason: '' };
  const later = Object.assign({}, base, { workload: 'spiffe://a/late',
                                          workloadUntil: 20 });
  const sooner = Object.assign({}, base, { workload: 'spiffe://a/soon',
                                           workloadUntil: 10 });
  const ended = Object.assign({}, base, { endedAt: 5, endReason: 'risk' });
  t.check([[later, sooner], [sooner, later], [ended, later],
    [later, ended]].every(function (two) {
    const one = merge(two[0], two[1]);
    return one.workload === 'spiffe://a/late' && one.workloadUntil === 20 &&
      one.endedAt === (two.indexOf(ended) >= 0 ? 5 : 0);
  }), '5. two nodes that both wrote keep the evidence that lasts longer, ' +
    'and an ending');
  log.debug('Leaving unread().');
}

async function inside(t) {
  log.debug('Entering inside().');
  require('../common/protocol_stack');
  const k = kit.registers();
  await kit.inRealm(k, 'evidence', async function () {
    kit.must(require('../common/config').setOverride(
      'agents.operationClasses', CLASSES), 'classes');
    for (const part of [off, shown, onward, over, unread]) {
      if (part === shown) {
        kit.editPolicy(k, { runsAlone: 'read, consequential',
                            evidenceClasses: 'consequential' });
      }
      try {
        await part(t, k);
      } catch (e) {
        log.debug('Caught in inside(): ' + ((e && e.message) || e));
        t.check(false, part.name + ' ran to its end', e && e.stack);
      }
    }
  });
  log.debug('Leaving inside().');
}

function run(t) {
  log.debug('Entering run().');
  ownProcess(t, __filename, 26);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_run_evidence',
  describe: 'An agent\'s workload counts in the run it was presented in, and ' +
    'the realm\'s policy may demand it (#3028)',
  run: run,
  inside: inside
};
