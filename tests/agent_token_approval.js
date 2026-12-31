// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_approval.js
//
// ===========================================================================
// WHAT AN RFC 8693 EXCHANGE HANDS TO THE APPROVAL (#3028, section 12).
//
// The token endpoint's projection, the approval engine, the registers and
// the policies are the real ones.
//
//   A  the transaction is the request's detail, and no claim of the subject
//      token is one
//   B  the token's scopes, audiences, session and agent are what is bound
//   C  the approval comes after everything else that could refuse
//   D  a detail nobody was asked about is refused, and so is a token type
//      that could not carry it
//   E  the detail is taken at the token exchange and nowhere else
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const crypto = require('crypto');
const world = require('./tools/agent_authz_world');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_token_approval',
  level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'urn:ietf:params:oauth:token-type:';
const PAY = world.RESOURCE;
const DETAIL = { type: 'agent_transaction', transaction_id: 'inv-9',
                 actions: ['pay'], identifier: PAY,
                 payee: 'Acme Ltd', amount: '10.00', currency: 'USD' };

function ask(w, over) {
  log.debug('Entering ask().');
  log.debug('Leaving ask().');
  return Promise.resolve(world.exchange(w, Object.assign({
    details: [DETAIL] }, over || {}), 'agentProjection'));
}

function says(t, result, error, code, what) {
  log.debug('Entering says().');
  t.check(!!result && result.refused === true && result.code === code &&
    (result.error || 'invalid_request') === error, what,
  JSON.stringify(result));
  log.debug('Leaving says().');
}

// One agent whose delegation takes a person's approval, and a hold that can
// be put on its person's agents.
function made(k) {
  log.debug('Entering made().');
  const w = world.ready(k, { approval: 'ciba', operations: ['pay'],
    scopes: ['openid'] });
  w.hold = async function () {
    return world.must(await k.holds.place({ userId: w.owner.dn,
      hostId: w.agent.host, hosts: [{ id: w.agent.host }] }, 'the-admin'),
    'hold').hold;
  };
  log.debug('Leaving made().');
  return w;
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

async function cases(t, k) {
  log.debug('Entering cases().');
  const approvals = require('../common/agent_approvals');
  const issuance = require('../common/agent_issuance');
  const w = made(k);
  says(t, await ask(w, { details: null, subject: { sub: w.owner.name,
    username: w.owner.name, jti: 'claims-' + w.agent.id,
    approvalId: 'a', transactionId: 'inv-9', payee: 'Acme Ltd',
    amount: '10.00', currency: 'USD', amr: ['webauthn'],
    standingApprovalId: 'b' } }), 'invalid_request', 'STS-AGENT-0490',
  'A. claims of the subject token are no transaction and no approval');
  says(t, await ask(w, { details: [DETAIL, { type: 'other' }] }),
    'invalid_request', 'STS-AGENT-0490',
    'D. another detail beside the transaction is refused');
  for (const type of ['wag', 'id-jag', 'refresh_token']) {
    says(t, await ask(w, { tokenType: TYPE + type }),
      'invalid_request', 'STS-AGENT-0490',
      'D. a ' + type + ' cannot carry it, and nobody is asked');
  }
  const risk = k.facts.evaluate;
  k.facts.evaluate = function () {
    return errorCodes.mark({ ok: false, errors: ['No risk.'] },
                           'STS-AGENT-0153');
  };
  try {
    says(t, await ask(w), 'invalid_request', 'STS-AGENT-0436',
      'C. a risk that cannot be read is refused first');
  } finally {
    k.facts.evaluate = risk;
  }
  says(t, await ask(w, { details: [Object.assign({}, DETAIL,
    { actions: ['close_account'] })] }), 'invalid_authorization_details',
  'STS-AGENT-0505', 'C. so is an operation outside the delegation');
  t.equal(approvals.waitingFor(w.owner.name).length, 0,
    'C. and nobody was asked in vain');
  says(t, await ask(w, { tokenType: TYPE + 'access_token' }),
    'authorization_pending', 'STS-AGENT-0492', 'A. the detail is asked for');
  const row = await approve(w);
  t.check(row && row.agentId === w.agent.urn && !!row.sessionId &&
    row.scopes.join() === 'openid' && row.audiences.join() === PAY &&
    row.transactionId === 'inv-9' && row.payee === 'Acme Ltd' &&
    row.amount === '10.00' && row.currency === 'USD' &&
    row.risk === 'LOW' && row.subject === w.owner.dn,
  'B. the person sees what the token would carry', JSON.stringify(row));
  // Between the decision and the spend.
  const real = issuance.mayIssue;
  let held = null;
  issuance.mayIssue = function (wanted) {
    held = held || w.hold();
    return real(wanted);
  };
  try {
    says(t, await ask(w), 'invalid_request', 'STS-AGENT-0223',
      'C. an agent held since it was approved spends nothing');
  } finally {
    issuance.mayIssue = real;
  }
  says(t, await ask(w), 'invalid_request', 'STS-AGENT-0223',
    'C. nor while it is held');
  world.must(await k.holds.restore({ holdId: (await held).id,
    hosts: [{ id: w.agent.host }] }, 'the-admin'), 'restore');
  const refusing = new Error('the issuance policy refused it');
  let threw = null;
  try {
    await ask(w, { mayMint: function () {
      throw refusing;
    } });
  } catch (e) {
    log.debug('Caught in cases(): ' + e.message);
    threw = e;
  }
  t.equal(threw, refusing, 'C. what else would refuse the token is asked ' +
    'before the approval is spent');
  const got = await ask(w);
  t.check(got.refused === false && got.approved === true &&
    got.renewable === false && got.scope === 'openid' &&
    got.operations.join() === 'pay', 'B. approved, it is ' +
    'issued once, with no refresh token', JSON.stringify(got));
  says(t, await ask(w), 'invalid_grant', 'STS-AGENT-0495',
    'B. and not twice');
  const free = world.ready(k);
  const plain = await ask(free, { details: null });
  t.check(plain.refused === false && plain.approved === undefined,
    'D. a delegation that needs no approval asks for none',
    JSON.stringify(plain));
  says(t, await ask(free, { details: [Object.assign({}, DETAIL,
    { actions: ['read'] })] }), 'invalid_request', 'STS-AGENT-0490',
  'D. and what runs alone cannot be named as one');
  const server = serverOf();
  t.equal(server.withoutStrayTransaction({ skip: true }, [DETAIL]).code,
    'STS-AGENT-0490', 'D. nor can one with no agent at all');
  t.equal(server.withoutStrayTransaction(got, [DETAIL]), got,
    'D. the approved one carries it');
  log.debug('Leaving cases().');
}

// F  A GATEWAY THAT STANDS IN FOR THE AGENT (rcbj, 2026-12-28) asks for
//    the same approval the agent would: an application the agent's own
//    application names, presenting the token issued to the agent's client
//    on the delegation, with the transaction. It is asked for, and spent
//    once approved, as the agent's.
async function standIn(t, k) {
  log.debug('Entering standIn().');
  const applications = require('../common/applications');
  const w = made(k);
  const gw = 'gw-' + w.agent.id.slice(0, 8);
  world.must(applications.createApplication({ identifier: gw,
    protocols: ['oauth2'], fields: { oauthClientId: [gw] } }), 'gateway');
  world.must(applications.updateApplication(w.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: gw,
    actor: 'the-admin' }), 'named');
  const asGateway = function () {
    return ask(w, { clientId: gw, tokenType: TYPE + 'access_token',
      subject: { sub: w.owner.name, username: w.owner.name,
        client_id: w.agent.client, relationshipId: w.relationship,
        sessionId: w.session, act: { sub: w.agent.urn }, aud: [gw],
        jti: 'gw-' + crypto.randomBytes(8).toString('hex') } });
  };
  says(t, await asGateway(), 'authorization_pending', 'STS-AGENT-0492',
    'F. a gateway standing in for the agent asks for the approval');
  const row = await approve(w);
  t.check(!!row && row.agentId === w.agent.urn &&
    row.transactionId === 'inv-9', 'F. and the person is asked about the ' +
    'agent\'s transaction', JSON.stringify(row));
  const got = await asGateway();
  t.check(got.refused === false && got.approved === true &&
    got.standIn === gw && got.operations.join() === 'pay',
  'F. approved, the gateway is issued it once, standing in',
  JSON.stringify(got));
  log.debug('Leaving standIn().');
}

// F, by the operation's class: a delegation that asks for no approval,
// and an operation whose class does (`pay=consequential`). The gateway is
// asked about it as the agent is.
async function standInByClass(t, k) {
  log.debug('Entering standInByClass().');
  const applications = require('../common/applications');
  const config = require('../common/config');
  config.setOverride('agents.operationClasses',
                     'read=read,pay=consequential');
  try {
    const own = world.ready(k, { operations: ['pay'], scopes: ['openid'] });
    says(t, await ask(own, { tokenType: TYPE + 'access_token' }),
      'authorization_pending', 'STS-AGENT-0492',
      'F. a consequential operation is asked about when the agent asks');
    const w = world.ready(k, { operations: ['pay'], scopes: ['openid'] });
    const gw = 'gw-' + w.agent.id.slice(0, 8);
    world.must(applications.createApplication({ identifier: gw,
      protocols: ['oauth2'], fields: { oauthClientId: [gw] } }), 'gateway');
    world.must(applications.updateApplication(w.agent.client, {
      attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: gw,
      actor: 'the-admin' }), 'named');
    says(t, await ask(w, { clientId: gw, tokenType: TYPE + 'access_token',
      subject: { sub: w.owner.name, username: w.owner.name,
        client_id: w.agent.client, relationshipId: w.relationship,
        sessionId: w.session, act: { sub: w.agent.urn }, aud: [gw],
        jti: 'gw-' + crypto.randomBytes(8).toString('hex') } }),
    'authorization_pending', 'STS-AGENT-0492',
    'F. and when a gateway standing in for it asks');
  } finally {
    config.setOverride('agents.operationClasses', 'read=read');
  }
  log.debug('Leaving standInByClass().');
}

function serverOf() {
  log.debug('Entering serverOf().');
  const oauth2 = require('../oauth-oidc/oauth2');
  log.debug('Leaving serverOf().');
  return new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
}

function parsing(t, server) {
  log.debug('Entering parsing().');
  const raw = JSON.stringify([DETAIL]);
  const read = server.parseAuthorizationDetails(raw, { exchange: true });
  t.check(!read.error && JSON.stringify(read.details[0]) ===
    JSON.stringify(DETAIL), 'E. a token exchange takes the detail',
  JSON.stringify(read));
  const other = server.parseAuthorizationDetails(raw, {});
  t.check(!!other.error && errorCodes.codeOf(other) === 'STS-AGENT-0490',
    'E. every other request is refused it', JSON.stringify(other));
  const bad = server.parseAuthorizationDetails(JSON.stringify([
    Object.assign({}, DETAIL, { amount: 10 })]), { exchange: true });
  t.check(!!bad.error, 'E. and one that is not whole', JSON.stringify(bad));
  log.debug('Leaving parsing().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  await world.inRealm(k, 'approval', function () {
    return cases(t, k);
  });
  await world.inRealm(k, 'approval-gw', function () {
    return standIn(t, k);
  });
  await world.inRealm(k, 'approval-class', function () {
    return standInByClass(t, k);
  });
  parsing(t, serverOf());
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_approval',
  describe: 'a token exchange asks for the transaction its request names, ' +
            'and spends the approval last (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
