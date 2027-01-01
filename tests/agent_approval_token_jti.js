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
//      door did not read, a revoked token, another operation, and a jti
//      without the token's hash (`ath`) or with another token's
//   D  the spend's claim decides: given back, it is a no (run last)
//   E  atomic: an operation that spent and noted and then failed leaves
//      neither the note nor the claim
//   F  concurrent token requests on one approval: one token, one note
//   G  it ends: past the token's life, and on a hold
//   H  a question that names no jti is decided exactly as before
//   I  the party that acts still asks for itself: checks by the token
//      before it change nothing in its answer (rcbj, 2026-12-31)
//   K  at the door, through the claims: checks before, between and after
//      the acting party's questions leave its answers as they are with
//      nobody checking (the second review's finding)
// ===========================================================================

delete process.env.CONFIG_FILE;
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const crypto = require('crypto');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'agent_approval_token_jti', level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const PAY = world.RESOURCE;
// When a noted token expires: five minutes from the start of the run.
const LIVES = Date.now() + 300000;

// The `ath` of the token a `jti` stands for here: a test has no token, so
// the hash is of a text of its own.
function athOf(jti) {
  log.debug('Entering athOf().');
  log.debug('Leaving athOf().');
  return crypto.createHash('sha256').update('token of ' + jti)
    .digest('base64url');
}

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
        session: w.session }, named.jti && !('ath' in named)
        ? { ath: athOf(named.jti) } : {}, named) },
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
  t.equal(approvals.noteToken(got.spentApprovalId, jti, LIVES,
      athOf(jti)), true,
    'A. the token is noted on the approval');
  t.equal(approvals.noteToken(got.spentApprovalId, jti + '-2', LIVES,
      athOf(jti + '-2')),
    false,
    'A. and a second token is not');
  t.equal(approvals.noteToken('no-such-approval', jti, LIVES,
      athOf(jti)), false,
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
  t.check(!permits(await asked(k, w, { jti: jti, ath: undefined }, asker)),
    'C. nor the token\'s jti without its hash');
  t.check(!permits(await asked(k, w, { jti: jti, ath: athOf('other') },
    asker)), 'C. nor with the hash of another token');
  const other = made(k);
  const theirs = await spent(t, other, 'inv-2');
  const theirJti = 'tok-' + other.agent.id.slice(0, 8);
  approvals.noteToken(theirs.spentApprovalId, theirJti, LIVES,
      athOf(theirJti));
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
      approvals.noteToken(inside.spentApprovalId, fourthJti, LIVES,
      athOf(fourthJti));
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
      ? approvals.noteToken(one.spentApprovalId, 'tok-f-' + i, LIVES,
        athOf('tok-f-' + i))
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

  // ---- I ------------------------------------------------------------------
  const acting = async function (one, id) {
    return asked(k, one, { transaction: id }, asker);
  };
  const checked = made(k);
  const checkedGot = await spent(t, checked, 'inv-6');
  const checkedJti = 'tok-' + checked.agent.id.slice(0, 8);
  approvals.noteToken(checkedGot.spentApprovalId, checkedJti, LIVES,
    athOf(checkedJti));
  let checks = true;
  for (let i = 0; i < 3; i++) {
    checks = checks && permits(await asked(k, checked, { jti: checkedJti },
      asker));
  }
  t.check(checks, 'fixture: I. the actor in front checked three times');
  const unchecked = made(k);
  const uncheckedGot = await spent(t, unchecked, 'inv-7');
  approvals.noteToken(uncheckedGot.spentApprovalId,
    'tok-' + unchecked.agent.id.slice(0, 8), LIVES,
    athOf('tok-' + unchecked.agent.id.slice(0, 8)));
  const after = await acting(checked, 'inv-6');
  const alone = await acting(unchecked, 'inv-7');
  t.check(!!after && !!alone && after.verdict.permit === alone.verdict.permit &&
    after.verdict.code === alone.verdict.code &&
    // Each spends its own row; what matters is whether it spends.
    (after.spends === null) === (alone.spends === null),
  'I. the acting party is answered as it would be with nobody in front',
  JSON.stringify([after && after.verdict, alone && alone.verdict]));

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
  approvals.noteToken(thirdGot.spentApprovalId, thirdJti, LIVES,
      athOf(thirdJti));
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

// The AuthZEN door, with the policy's own answer a permit, so what is
// decided is the agent's part: its approval, and the claim of its once.
function surfaceOf(application) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: application };
      } }) }));
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] },
    faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

// One agent's approval, spent and noted, and the door's questions about it:
// `ask(true)` is a check by the token, `ask(false)` the acting party's own.
async function doorWorld(t, k, actor, id) {
  log.debug('Entering doorWorld(). ' + id);
  const approvals = require('../common/agent_approvals');
  const w = made(k);
  const got = await spent(t, w, id);
  const jti = 'tok-' + w.agent.id.slice(0, 8);
  t.equal(approvals.noteToken(got.spentApprovalId, jti, LIVES, athOf(jti)),
    true, 'fixture: K. the token is noted for ' + id);
  const surface = surfaceOf(actor);
  const caller = { kind: 'application', name: actor, door: 'bearer',
    identifier: actor, clientId: actor, roles: ['AUTHZEN_PEPS'] };
  const ask = async function (check) {
    const one = { subject: { type: 'agent', id: w.agent.urn },
      action: { name: 'pay' }, resource: { type: 'api', id: PAY },
      context: { sts_agent: Object.assign({ delegation: w.relationship,
        session: w.session, transaction: detail(id),
        scopes: ['openid'], audiences: [PAY] },
      check ? { jti: jti, ath: athOf(jti) } : {}) } };
    const out = await surface.numbered([one], caller, function () {
      return [surface.evaluateOne(one, caller, surface.rows(), 'request-1',
        'the test')];
    });
    return !!out[0] && out[0].decision === true;
  };
  log.debug('Leaving doorWorld().');
  return ask;
}

async function atTheDoor(t, k, actor) {
  log.debug('Entering atTheDoor().');
  // With nobody in front.
  const alone = await doorWorld(t, k, actor, 'inv-10');
  const unchecked = [await alone(false), await alone(false)];
  // And with checks before, between and after.
  const ask = await doorWorld(t, k, actor, 'inv-11');
  const checks = [await ask(true), await ask(true)];
  const first = await ask(false);
  checks.push(await ask(true));
  const second = await ask(false);
  checks.push(await ask(true));
  t.check(checks.every(Boolean), 'K. every check by the token is yes',
    JSON.stringify(checks));
  t.equal(JSON.stringify([first, second]), JSON.stringify(unchecked),
    'K. the acting party\'s answers at the door are those it gets with ' +
    'nobody checking');
  log.debug('Leaving atTheDoor().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'token-jti', function () {
    return cases(t, k);
  });
  await world.inRealm(k, 'token-jti-door', async function () {
    const { AgentDecision } = require('../authzen/agent_decision');
    let actor = AgentDecision.applicationAt([PAY]);
    if (!actor) {
      actor = 'actor-' + Date.now().toString(36);
      world.must(require('../common/applications').createApplication({
        identifier: actor, protocols: ['oauth2'], fields: {
          oauthClientId: [actor], oauthAudience: [PAY] } }), 'actor');
    }
    return atTheDoor(t, k, actor);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_approval_token_jti',
  describe: 'an approval is answered by the token it was spent on, as ' +
            'often as it is asked while the token lives (#3730)',
  run: require('./tools/operation_classes').during('read=read', run)
};
