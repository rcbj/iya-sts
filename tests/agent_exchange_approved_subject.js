// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_exchange_approved_subject.js
//
// ===========================================================================
// WHAT AN RFC 8693 EXCHANGE MAKES OF A SUBJECT TOKEN A PERSON APPROVED, AND
// OF A SCOPE THAT NEEDS AN APPROVAL (#3028).
//
// The token endpoint's projection, the approval engine, the registers and
// the policies are the real ones.
//
//   A  a token issued on an approval, exchanged again, gives a token for
//      that transaction alone, one token for the transaction, or none
//   B  an operation that needs an approval is not issued without one
//   C  the same exchange again is answered the same token, also when two
//      arrive at once, until that token expires
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'agent_exchange_approved_subject',
  level: process.env.LOG_LEVEL || 'info' });

const PAY = world.RESOURCE;
const OTHER = 'https://other.example/api';
const DETAIL = { type: 'agent_transaction', transaction_id: 'inv-77',
                 actions: ['pay'], identifier: PAY,
                 payee: 'Acme Ltd', amount: '10.00', currency: 'USD' };

function ask(w, over) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return Promise.resolve(world.exchange(w, over || {}, 'agentProjection'));
}

async function cases(t, k) {
  log.debug('Entering cases().');
  const approvals = require('../common/agent_approvals');
  // No approval on the delegation; paying needs one by its class.
  const w = world.ready(k, { operations: ['read', 'pay'] });
  const plain = await ask(w, { details: null });
  t.check(plain.refused === true ||
    (plain.operations || []).indexOf('pay') < 0,
  'B. a plain exchange is not issued paying', JSON.stringify(plain));
  // A scope that names an operation: one the realm classified, and one the
  // delegation lists as an operation. `openid` names none.
  const scoped = world.ready(k, { operations: ['read', 'pay'],
    scopes: ['openid', 'payroll.pay', 'pay'] });
  const wide = await ask(scoped, { details: null,
    scope: 'openid payroll.pay pay' });
  const issued = String(wide.scope || '').split(' ');
  t.check(wide.refused === false && issued.indexOf('openid') >= 0,
    'B. a scope that names no operation is issued as before',
    JSON.stringify(wide));
  t.check(issued.indexOf('payroll.pay') < 0,
    'B. nor a scope the realm classified as needing an approval',
    JSON.stringify(wide));
  t.check(issued.indexOf('pay') < 0,
    'B. nor a scope the delegation lists as an operation that needs one',
    JSON.stringify(wide));
  // Whatever door issues, with nothing saying which scopes are operations.
  const atDoor = require('../common/agent_issuance').issue({
    agentId: scoped.agent.urn, relationshipId: scoped.relationship,
    sessionId: scoped.session, audience: PAY, audiences: [PAY],
    scopes: ['openid', 'payroll.pay'], door: 'platform' });
  t.check(atDoor.ok === true && atDoor.scopes.indexOf('openid') >= 0 &&
    atDoor.scopes.indexOf('payroll.pay') < 0,
  'B. at any door, a scope that names an operation is decided as one',
  JSON.stringify(atDoor));
  const asked = await ask(w, { details: [DETAIL] });
  t.check(asked.refused === true && asked.code === 'STS-AGENT-0492',
    'A. fixture: the transaction is asked for', JSON.stringify(asked));
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true, {}),
             'approval');
  const got = await ask(w, { details: [DETAIL] });
  t.check(got.refused === false && (got.operations || []).join() === 'pay',
    'A. fixture: approved, it is issued for paying', JSON.stringify(got));
  // That token, presented again by the agent to be exchanged.
  const approved = approvedToken(w, got, 'approved');
  const carry = function (subject, over) {
    log.debug('Entering carry().');
    log.debug('Leaving carry().');
    return ask(w, Object.assign({ details: null, subject: subject,
      ownToken: true, base: baseOf() }, over || {}));
  };
  const unnamed = await carry(Object.assign({}, approved, { exp: undefined }));
  t.check(unnamed.refused === true && unnamed.code === 'STS-AGENT-0983',
    'A. a token that says no expiry is not exchanged', JSON.stringify(unnamed));
  const nameless = await carry(Object.assign({}, approved,
    { jti: undefined }));
  t.check(nameless.refused === true && nameless.code === 'STS-AGENT-0983',
    'A. nor one that names no jti', JSON.stringify(nameless));
  const again = await carry(approved);
  t.check(again.refused === false && again.approved === true &&
    again.renewable === false &&
    JSON.stringify(again.operations) === '["pay"]' &&
    JSON.stringify(again.carriedDetails) === JSON.stringify([DETAIL]) &&
    again.subjectExpiresAt === approved.exp,
  'A. exchanged, the token is for that transaction alone, with no refresh ' +
    'token, and no longer than the approved one', JSON.stringify(again));
  t.check(!!again.issuedAs && typeof again.issuedAs.jti === 'string' &&
    again.issuedAs.jti.length >= 22 && again.repeat === false &&
    again.issuedAs.exp <= approved.exp &&
    again.issuedAs.exp > again.issuedAs.iat,
  'A. the first exchange names the one token it issues, no longer than ' +
    'the approved one', JSON.stringify(again.issuedAs));
  // THE SAME EXCHANGE AGAIN (a gateway exchanges the token for each request
  // it forwards) is answered the same token: same jti, times and claims.
  const twice = await carry(approved);
  t.check(twice.refused === false && twice.repeat === true &&
    JSON.stringify(twice.issuedAs) === JSON.stringify(again.issuedAs),
  'A. the same exchange again is answered the same jti, iat and exp',
  JSON.stringify({ first: again.issuedAs, again: twice.issuedAs }));
  const minted = [await mintOf(w, again), await mintOf(w, twice)];
  t.check(!!minted[0].jti && minted[0].jti === again.issuedAs.jti &&
    JSON.stringify(minted[1]) === JSON.stringify(minted[0]),
  'A. and minted, the two are the same token, claim for claim',
  JSON.stringify({ first: minted[0], again: minted[1] }));
  // Another token for the same transaction is not that exchange.
  const second = await carry(Object.assign({}, approved,
    { jti: 'second-' + w.agent.id }));
  t.check(second.refused === true && second.code === 'STS-AGENT-0982' &&
    second.error === 'invalid_grant',
  'A. another subject token for the transaction is refused',
  JSON.stringify(second));
  // The token that exchange issued carries the same transaction, so it is
  // not exchanged in its turn.
  const chained = await carry(approvedToken(w, again, 'carried'));
  t.check(chained.refused === true && chained.code === 'STS-AGENT-0982',
    'A. the chain stops after one exchange', JSON.stringify(chained));
  // Nor another client presenting the same token: a gateway the agent's
  // application names, which stands in for the agent on its token.
  const gateway = 'client-gw-' + w.agent.id;
  world.application(k, gateway);
  const named = k.applications.updateApplication(w.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: gateway,
    actor: 'the-admin' });
  const viaGateway = Object.assign({}, approved, { act: { sub: w.agent.urn },
    aud: [PAY, gateway] });
  const elsewhom = await carry(viaGateway, { clientId: gateway });
  t.check(!!named && named.ok === true && elsewhom.refused === true &&
    elsewhom.code === 'STS-AGENT-0982',
  'A. another client presenting the token is refused', JSON.stringify(
    { named: named, answer: elsewhom }));
  // A client that stands in for no agent is no agent's exchange, and is
  // not answered the approved token either.
  const stranger = 'client-other-' + w.agent.id;
  world.application(k, stranger);
  const unrelated = await carry(approved, { clientId: stranger });
  t.check(unrelated.approved !== true && !unrelated.issuedAs,
    'A. nor is a client that stands in for no agent answered it',
    JSON.stringify(unrelated));
  const other = await carry(Object.assign({}, approved,
    { jti: 'other-' + w.agent.id, operations: ['read', 'pay'] }));
  t.check(other.refused === true ||
    (other.operations || []).indexOf('pay') < 0,
  'A. a token whose operations are not its transaction\'s carries nothing',
  JSON.stringify(other));
  const elsewhere = await carry(Object.assign({}, approved, {
    jti: 'else-' + w.agent.id,
    authorization_details: [Object.assign({}, DETAIL,
      { identifier: 'https://elsewhere.example/api' })] }));
  t.check(elsewhere.refused === true ||
    (elsewhere.operations || []).indexOf('pay') < 0,
  'A. nor one for a transaction the delegation does not cover',
  JSON.stringify(elsewhere));
  await wider(t, k, approvals);
  await repeats(t, k, approvals);
  log.debug('Leaving cases().');
}

// The base URL the exchanges here are asked at, in the ambient realm.
function baseOf() {
  log.debug('Entering baseOf().');
  log.debug('Leaving baseOf().');
  return 'https://sts.approved-subject.example' +
    require('../common/realms').currentPrefix();
}

// The access token the token endpoint mints on a projection, decoded: the
// options `tokenGrant()` passes for an approved transaction's token.
async function mintOf(w, projected) {
  log.debug('Entering mintOf().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const p = projected || {};
  const issuedAs = p.issuedAs || {};
  const signed = await oauth2.accessTokenAsync(baseOf(), {
    client_id: w.agent.client, username: w.owner.name,
    sub: w.owner.name, scope: p.scope, audience: p.audiences,
    operations: p.operations, authorization_details: p.carriedDetails,
    relationshipId: p.relationshipId, sessionId: p.sessionId,
    situation: p.situation, subject: p.subject, actor: p.actor,
    access_jti: issuedAs.jti, access_iat: issuedAs.iat,
    access_exp: issuedAs.exp, status_ref: p.statusRef,
    answered_again: p.repeat === true || undefined,
    grant: 'token exchange' });
  const part = String(signed).split('.')[1] || '';
  log.debug('Leaving mintOf().');
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

// The claims of a token issued on an approval, as the token endpoint
// reads them back.
function approvedToken(w, issued, name, detail) {
  log.debug('Entering approvedToken().');
  log.debug('Leaving approvedToken().');
  return { sub: w.owner.name, username: w.owner.name,
    jti: name + '-' + w.agent.id, client_id: w.agent.client,
    relationshipId: w.relationship, sessionId: issued.sessionId,
    sts_agent: w.agent.urn, operations: issued.operations,
    scope: issued.scope, aud: PAY,
    exp: Math.floor(Date.now() / 1000) + 120,
    authorization_details: [detail || DETAIL] };
}

// A transaction of its own, approved, and the token issued on it.
async function approvedOwn(t, k, approvals, id) {
  log.debug('Entering approvedOwn().');
  const detail = Object.assign({}, DETAIL, { transaction_id: id });
  const w = world.ready(k, { operations: ['read', 'pay'] });
  const asked = await ask(w, { details: [detail] });
  t.check(asked.refused === true && asked.code === 'STS-AGENT-0492',
    'fixture: ' + id + ' is asked for', JSON.stringify(asked));
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true, {}),
             'approval');
  const got = await ask(w, { details: [detail] });
  t.check(got.refused === false, 'fixture: ' + id + ' is approved',
    JSON.stringify(got));
  log.debug('Leaving approvedOwn().');
  return { w: w, subject: approvedToken(w, got, id, detail) };
}

// C  two exchanges at once are one exchange; a repeat after the token
//    issued has expired is refused.
async function repeats(t, k, approvals) {
  log.debug('Entering repeats().');
  const both = await approvedOwn(t, k, approvals, 'inv-race');
  const carry = function (own) {
    log.debug('Entering carry().');
    log.debug('Leaving carry().');
    return ask(own.w, { details: null, subject: own.subject,
      ownToken: true, base: baseOf() });
  };
  const raced = await Promise.all([carry(both), carry(both)]);
  const jtis = raced.map(function (one) {
    return one.refused === false && one.issuedAs ? one.issuedAs.jti : '';
  });
  t.check(!!jtis[0] && jtis[0] === jtis[1] &&
    raced.filter(function (one) { return one.repeat === true; }).length ===
      1,
  'C. two exchanges at once are answered one jti, one of them as the repeat',
  JSON.stringify(raced.map(function (one) {
    return { refused: one.refused, code: one.code, repeat: one.repeat,
             issuedAs: one.issuedAs };
  })));
  const mintedRace = [await mintOf(both.w, raced[0]),
    await mintOf(both.w, raced[1])];
  t.check(!!mintedRace[0].jti &&
    JSON.stringify(mintedRace[1]) === JSON.stringify(mintedRace[0]),
  'C. and minted, the two are the same token, claim for claim',
  JSON.stringify(mintedRace));
  // And the access token minted on it is the same token each time: the
  // jti and the times the projection named, wherever it is minted.
  const fixed = raced[0].issuedAs || {};
  const mint = async function () {
    log.debug('Entering mint().');
    const oauth2 = require('../oauth-oidc/oauth2');
    const signed = await oauth2.accessTokenAsync('https://sts.example', {
      client_id: both.w.agent.client, username: both.w.owner.name,
      scope: 'openid', audience: PAY, access_jti: fixed.jti,
      access_iat: fixed.iat, access_exp: fixed.exp });
    const part = String(signed).split('.')[1] || '';
    log.debug('Leaving mint().');
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  };
  const minted = [await mint(), await mint()];
  t.check(minted.every(function (one) {
    return one.jti === fixed.jti && one.iat === fixed.iat &&
      one.nbf === fixed.iat && one.exp === fixed.exp;
  }), 'C. minted twice, it is one jti with the same iat, nbf and exp',
  JSON.stringify({ fixed: fixed, minted: minted.map(function (one) {
    return { jti: one.jti, iat: one.iat, nbf: one.nbf, exp: one.exp };
  }) }));
  // A repeat of an exchange whose token was revoked is refused.
  const stats = require('../common/admin_stats');
  const revoked = stats.revoke(fixed.jti, 'test', null, fixed.exp);
  const afterRevoke = await carry(both);
  t.check(revoked === true && afterRevoke.refused === true &&
    afterRevoke.code === 'STS-AGENT-0982',
  'C. the same exchange after its token was revoked is refused',
  JSON.stringify({ revoked: revoked, answer: afterRevoke }));
  // Past the expiry of the token it issued, and inside the subject token's
  // and its record's, the clock the exchange reads moved on.
  const late = await approvedOwn(t, k, approvals, 'inv-late');
  late.subject.exp = Math.floor(Date.now() / 1000) + 1200;
  const first = await carry(late);
  t.check(first.refused === false && !!first.issuedAs &&
    first.issuedAs.exp < late.subject.exp,
  'C. fixture: the token issued expires before the one presented',
  JSON.stringify(first.issuedAs));
  const helpers = require('../common/helpers');
  const real = helpers.nowSec;
  const shift = first.issuedAs ? first.issuedAs.exp - real() + 1 : 0;
  helpers.nowSec = function () {
    return real() + shift;
  };
  let after = null;
  try {
    after = await carry(late);
  } finally {
    helpers.nowSec = real;
  }
  t.check(!!after && after.refused === true &&
    after.code === 'STS-AGENT-0982',
  'C. the same exchange after the token issued expired is refused',
  JSON.stringify(after));
  log.debug('Leaving repeats().');
}

// A delegation a person approves each time (`ciba`): exchanging the token
// for the approved transaction gives nothing wider than it.
async function wider(t, k, approvals) {
  log.debug('Entering wider().');
  const w = world.ready(k, { operations: ['read', 'pay'], approval: 'ciba',
    scopes: ['openid', 'payroll.pay', 'pay'],
    audiences: [PAY, OTHER], resources: [PAY, OTHER] });
  const asked = await ask(w, { details: [DETAIL],
    scope: 'openid payroll.pay pay' });
  t.check(asked.refused === true && asked.code === 'STS-AGENT-0492',
    'A. fixture: under ciba the transaction is asked for',
    JSON.stringify(asked));
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true, {}),
             'approval');
  const got = await ask(w, { details: [DETAIL],
    scope: 'openid payroll.pay pay' });
  const scopes = String(got.scope || '').split(' ');
  t.check(got.refused === false && scopes.indexOf('payroll.pay') < 0 &&
    scopes.indexOf('openid') >= 0,
  'A. approving the payment issues no other operation\'s scope',
  JSON.stringify(got));
  const subject = Object.assign(approvedToken(w, got, 'ciba'),
    { scope: got.scope });
  const added = await ask(w, { details: null, subject: subject,
    ownToken: true, scope: 'openid payroll.pay pay' });
  const kept = String(added.scope || '').split(' ');
  t.check(added.refused === false &&
    JSON.stringify(added.operations) === '["pay"]' &&
    kept.indexOf('payroll.pay') < 0 && kept.indexOf('pay') >= 0 &&
    kept.every(function (one) {
      return scopes.indexOf(one) >= 0;
    }),
  'A. and a scope added to the exchange gives nothing wider, and the ' +
    'approved operation\'s own scope is kept',
  JSON.stringify(added));
  // In an agent session for that audience, so that is not what refuses it.
  const there = Object.assign({}, subject, { jti: 'other-' + w.agent.id,
    sessionId: world.session(k, w.agent.urn, w.relationship, OTHER) });
  const out = await ask(w, { details: null, subject: there, ownToken: true,
    audiences: [OTHER], resources: [OTHER] });
  t.check(out.refused === true && out.code === 'STS-AGENT-0984',
    'A. it is not exchanged for another audience', JSON.stringify(out));
  // The token exchanged above, for both audiences: the other one is its own,
  // and is still not the exchange that was made. The projection holds a
  // subject token to the audience it was first exchanged for before the
  // approval is looked at (`agent_projection.ts`, STS-AGENT-0109).
  const both = Object.assign({}, subject, { aud: [PAY, OTHER],
    sessionId: there.sessionId });
  const another = await ask(w, { details: null, subject: both,
    ownToken: true, audiences: [OTHER], resources: [OTHER] });
  t.check(another.refused === true && another.code === 'STS-AGENT-0109' &&
    !another.issuedAs,
  'A. nor, once exchanged, for another of its own audiences',
  JSON.stringify(another));
  log.debug('Leaving wider().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'approved-subject', function () {
    // The world's classes, and a scope this realm says is consequential.
    const set = require('../common/config').setOverride(
      'agents.operationClasses',
      'read=read,list=read,openid=read,payroll.pay=consequential');
    t.check(!!set && set.ok !== false, 'fixture: the classes are set',
            JSON.stringify(set));
    return cases(t, k);
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_exchange_approved_subject',
  describe: 'an exchange of an approved token keeps its transaction, and ' +
            'an operation that needs an approval is not issued without one ' +
            '(#3028)',
  run: require('./tools/operation_classes').during('read=read', run)
};
