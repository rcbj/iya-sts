// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval_token_jti.js
//
// ===========================================================================
// AN APPROVAL ANSWERED BY THE TOKEN IT WAS SPENT ON (#3730).
//
// A downstream delegation actor that asks before every call names the `jti`
// of the token it was shown (`context.sts_agent.jti`). Where that token is
// the one a person's approval was spent on, the approved operation is decided
// on the approval as often as it is asked while the token lives, and nothing
// is spent. The approval engine, the token endpoint's projection, the
// registers, the policies and the decision are the real ones; the claim
// store is this process's memory, as it is with no database.
//
//   A  one approval, one token: the spend names the approval, the note is
//      written once, and a second token is refused
//   B  the yes is idempotent: asked again and again, it permits and spends
//      nothing
//   C  nothing else permits: no jti, an unknown one, another agent's,
//      another delegation's, another session's, a caller not scoped to the
//      application the token was issued to, no caller at all, spends the
//      door did not read, a revoked token, and another operation
//   D  the spend's claim decides: given back, it is a no (run last)
//   E  atomic: an operation that spent and noted and then failed leaves
//      neither the note nor the claim
//   F  concurrent token requests on one approval: one token, one note
//   G  it ends: past the token's life, and on a hold
//   H  a question that names no jti is decided exactly as before
// ===========================================================================

delete process.env.CONFIG_FILE;
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'agent_approval_token_jti', level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const PAY = world.RESOURCE;
// When a noted token expires: five minutes from the start of the run.
const LIVES = Date.now() + 300000;

function detail(id) {
  log.debug('Entering detail().');
  log.debug('Leaving detail().');
  return { type: 'agent_transaction', transaction_id: id, actions: ['pay'],
           identifier: PAY, payee: 'Acme Ltd', amount: '10.00',
           currency: 'USD' };
}

function made(k) {
  log.debug('Entering made().');
  const w = world.ready(k, { approval: 'ciba', operations: ['pay'],
    scopes: ['openid'] });
  log.debug('Leaving made().');
  return w;
}

function exchange(w, id, over) {
  log.debug('Entering exchange().');
  log.debug('Leaving exchange().');
  return Promise.resolve(world.exchange(w, Object.assign({
    details: [detail(id)], tokenType: TYPE }, over || {}), 'agentProjection'));
}

async function approve(w) {
  log.debug('Entering approve().');
  const approvals = require('../common/agent_approvals');
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true, {}),
             'approval');
  log.debug('Leaving approve().');
  return row;
}

// Asked for, approved and spent: the projection the token is minted on.
async function spent(t, w, id) {
  log.debug('Entering spent().');
  const asked = await exchange(w, id);
  t.check(asked.refused === true && asked.error === 'authorization_pending',
    'fixture: the transaction ' + id + ' is asked for', JSON.stringify(asked));
  await approve(w);
  const got = await exchange(w, id);
  log.debug('Leaving spent().');
  return got;
}

// The actor's question, as the door asks it once it has read the spends.
async function asked(k, w, named, asker, options) {
  log.debug('Entering asked().');
  const o = options || {};
  const approvals = require('../common/agent_approvals');
  const decision = require('../authzen/agent_decision');
  const spends = new Map();
  const key = approvals.tokenKey(named.jti);
  if (key && o.unread !== true) {
    spends.set(key, await approvals.spendHeld(key));
  }
  const ask = function () {
    return (o.decision || decision).decide({
      subject: { type: 'agent', id: w.agent.urn },
      action: { name: o.operation || 'pay' },
      resource: { type: 'api', id: PAY },
      agent: Object.assign({ delegation: w.relationship,
                             session: w.session }, named) },
    { kind: 'pep', name: 'a-pep', clientId: '' }, asker);
  };
  const out = o.unread === true && !o.withNone ? ask()
    : decision.withHeldSpends(spends, ask);
  log.debug('Leaving asked().');
  return out;
}

function permits(answer) {
  log.debug('Entering permits().');
  log.debug('Leaving permits().');
  return !!answer && answer.verdict && answer.verdict.permit === true;
}

async function cases(t, k) {
  log.debug('Entering cases().');
  const approvals = require('../common/agent_approvals');
  const claims = require('../cluster/cluster_claims');
  const scope = require('../persistence/write_scope');
  const { AgentDecision } = require('../authzen/agent_decision');
  const applications = require('../common/applications');
  let actor = AgentDecision.applicationAt([PAY]);
  if (!actor) {
    actor = 'actor-' + Date.now().toString(36);
    world.must(applications.createApplication({ identifier: actor,
      protocols: ['oauth2'], fields: { oauthClientId: [actor],
        oauthAudience: [PAY] } }), 'actor');
  }
  const asker = { application: actor, own: [actor] };

  // ---- A ------------------------------------------------------------------
  const w = made(k);
  const got = await spent(t, w, 'inv-1');
  t.check(got.refused === false && got.approved === true &&
    typeof got.spentApprovalId === 'string' && got.spentApprovalId !== '',
  'A. the spend names the approval the token is minted on',
  JSON.stringify(got));
  const jti = 'tok-' + w.agent.id.slice(0, 8);
  t.equal(approvals.noteToken(got.spentApprovalId, jti, LIVES), true,
    'A. the token is noted on the approval');
  t.equal(approvals.noteToken(got.spentApprovalId, jti + '-2', LIVES),
    false,
    'A. and a second token is not');
  t.equal(approvals.noteToken('no-such-approval', jti, LIVES), false,
    'A. nor is a token on no approval');
  const again = await exchange(w, 'inv-1');
  t.check(again.refused === true && again.error === 'invalid_grant',
    'A. one approval, one token', JSON.stringify(again));

  // ---- B ------------------------------------------------------------------
  const before = approvals.tokenKey(jti);
  let all = true;
  for (let i = 0; i < 5; i++) {
    const one = await asked(k, w, { jti: jti }, asker);
    all = all && permits(one) && one.spends === null;
  }
  t.check(all, 'B. the token\'s question permits, five times, spending ' +
    'nothing');
  t.equal(approvals.tokenKey(jti), before, 'B. and the row is the same one');

  // ---- C ------------------------------------------------------------------
  t.check(!permits(await asked(k, w, {}, asker)),
    'C. a question that names no jti is not answered on it');
  t.check(!permits(await asked(k, w, { jti: 'tok-unknown' }, asker)),
    'C. nor one naming a jti no approval was spent on');
  const other = made(k);
  const theirs = await spent(t, other, 'inv-2');
  const theirJti = 'tok-' + other.agent.id.slice(0, 8);
  approvals.noteToken(theirs.spentApprovalId, theirJti, LIVES);
  t.check(!permits(await asked(k, w, { jti: theirJti }, asker)),
    'C. nor another agent\'s token, on its own delegation');
  t.check(!permits(await asked(k, w, { jti: jti,
    session: other.session }, asker)),
  'C. nor its own token asked about in another session');
  t.check(!permits(await asked(k, w, { jti: jti }, { application: 'elsewhere',
    own: ['elsewhere'] })),
  'C. nor by a caller not scoped to the application the token was for');
  t.check(!permits(await asked(k, w, { jti: jti }, null)),
    'C. nor where no call is asked about');
  t.check(!permits(await asked(k, w, { jti: jti }, asker, { unread: true })),
    'C. nor where the door read no spends');
  const revoked = new AgentDecision(Object.assign(
    AgentDecision.defaultDeps(), { revoked: function () {
      return true;
    } }));
  t.check(!permits(await asked(k, w, { jti: jti }, asker,
    { decision: revoked })), 'C. nor a revoked token');
  t.check(!permits(await asked(k, w, { jti: jti }, asker,
    { operation: 'read-ledger' })),
  'C. nor another operation asked about beside the token');
  t.check(permits(await asked(k, w, { jti: jti }, asker)),
    'C. and the token itself still does');

  // ---- E ------------------------------------------------------------------
  const fourth = made(k);
  await exchange(fourth, 'inv-4');
  await approve(fourth);
  const fourthJti = 'tok-' + fourth.agent.id.slice(0, 8);
  let inside = null;
  const failing = new Error('the response could not be sent');
  let caught = null;
  try {
    await scope.unit('mint-and-fail', async function () {
      inside = await exchange(fourth, 'inv-4');
      approvals.noteToken(inside.spentApprovalId, fourthJti, LIVES);
      throw failing;
    });
  } catch (e) {
    log.debug('Caught in cases(): ' + ((e && e.message) || e));
    caught = e;
  }
  t.check(caught === failing && inside && inside.approved === true,
    'fixture: E. the operation spent, noted and failed',
    JSON.stringify(inside));
  const left = approvals.tokenKey(fourthJti);
  const held = left ? await approvals.spendHeld(left) : false;
  t.check(!held, 'E. the failed operation holds no spend');
  t.check(!permits(await asked(k, fourth, { jti: fourthJti }, asker)),
    'E. and its token is answered nothing');

  // ---- F ------------------------------------------------------------------
  const fifth = made(k);
  await exchange(fifth, 'inv-5');
  await approve(fifth);
  const racing = await Promise.all([0, 1, 2, 3, 4, 5, 6, 7].map(function () {
    return exchange(fifth, 'inv-5');
  }));
  const tokens = racing.filter(function (one) {
    return one.refused === false && one.approved === true;
  });
  t.equal(tokens.length, 1, 'F. eight token requests at once: one token');
  const noted = racing.map(function (one, i) {
    return one.spentApprovalId
      ? approvals.noteToken(one.spentApprovalId, 'tok-f-' + i, LIVES)
      : false;
  }).filter(Boolean);
  t.equal(noted.length, 1, 'F. and one note');

  // ---- G ------------------------------------------------------------------
  const store = approvals.deps.store;
  const key = approvals.tokenKey(jti);
  const goodUntil = store.get(key).goodUntil;
  store.change(key, function (copy) {
    copy.goodUntil = Date.now() - 1;
  });
  t.check(!permits(await asked(k, w, { jti: jti }, asker)),
    'G. past the token\'s life it is a no');
  store.change(key, function (copy) {
    copy.goodUntil = goodUntil;
  });
  t.check(permits(await asked(k, w, { jti: jti }, asker)),
    'fixture: G. within it, a yes');
  const tokenLives = store.get(key).tokenExpiresAt;
  store.change(key, function (copy) {
    copy.tokenExpiresAt = Date.now() - 1;
  });
  t.check(!permits(await asked(k, w, { jti: jti }, asker)),
    'G. past the token\'s own expiry it is a no, though the approval is ' +
    'still good');
  store.change(key, function (copy) {
    copy.tokenExpiresAt = tokenLives;
  });
  const hold = world.must(await k.holds.place({ userId: w.owner.dn,
    hostId: w.agent.host, hosts: [{ id: w.agent.host }] }, 'the-admin'),
  'hold').hold;
  t.check(!permits(await asked(k, w, { jti: jti }, asker)),
    'G. a hold on the agent is a no, whatever the token');
  world.must(await k.holds.restore({ holdId: hold.id,
    hosts: [{ id: w.agent.host }] }, 'the-admin'), 'restore');

  // ---- H ------------------------------------------------------------------
  const plain = world.ask(k, w.agent.urn, { operation: 'pay', resource: PAY,
    named: { delegation: w.relationship, session: w.session },
    asker: asker });
  const named = await asked(k, w, { jti: 'tok-unknown' }, asker);
  t.check(!!plain && !!named && plain.permit === named.verdict.permit &&
    plain.code === named.verdict.code,
  'H. an unknown jti is decided as a question that names none',
  JSON.stringify([plain, named && named.verdict]));
  // ---- D ------------------------------------------------------------------
  const third = made(k);
  const thirdGot = await spent(t, third, 'inv-3');
  const thirdJti = 'tok-' + third.agent.id.slice(0, 8);
  approvals.noteToken(thirdGot.spentApprovalId, thirdJti, LIVES);
  t.check(permits(await asked(k, third, { jti: thirdJti }, asker)),
    'fixture: D. a spent and noted approval permits');
  // Last: the reset gives back every claim, not only this one.
  claims.reset();
  t.equal(await approvals.spendHeld(approvals.tokenKey(thirdJti)), false,
    'D. the spend\'s claim is gone');
  t.check(!permits(await asked(k, third, { jti: thirdJti }, asker)),
    'D. and with it the yes');

  log.debug('Leaving cases().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'token-jti', function () {
    return cases(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_approval_token_jti',
  describe: 'an approval is answered by the token it was spent on, as ' +
            'often as it is asked while the token lives (#3730)',
  run: require('./tools/operation_classes').during('read=read', run)
};
