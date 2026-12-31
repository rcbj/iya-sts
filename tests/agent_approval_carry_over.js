// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approval_carry_over.js
//
// ===========================================================================
// A PERSON'S APPROVAL FOR AN AGENT CARRIES OVER TO ITS GATEWAY REGISTERED AS
// AN AGENT (#3585), by `agents.approvalCarriesToDownstreamActor`, on by
// default.
//
// The real decision, approvals, delegations, applications, holds and token
// exchange projection. The owner delegates to the assistant, the assistant
// to the gateway's agent directly below it, and the assistant's application
// names the gateway's client in `oauthDownstreamDelegationActor`.
//
//   1. on: the AuthZEN decision about the gateway's agent permits on the
//      assistant's approval, and names both agents; off: refused as before
//   2. an agent below that is not the gateway, and a gateway registered as
//      the assistant's but two levels down: no carry-over
//   3. another transaction id, another member under the same id, and
//      another operation: no carry-over
//   4. a hold at the assistant's host refuses the gateway's agent, at
//      AuthZEN and at its exchange of the approved token, and claims
//      nothing: lifted, the approval carries over
//   5. the person who answered is not the chain's principal: refused
//   6. SPENT ONCE, AT TODAY'S SPEND POINT (`settle()`, a token exchange
//      that names the transaction). These follow wherever the approval is
//      spent and do not define it: the second use is refused whichever of
//      the two agents makes it, and of two uses at once exactly one spends
//   7. a token issued on the assistant's approval, exchanged by the
//      gateway's agent: carried, recorded, once for the transaction, and
//      not carried with the setting off
//   8. AT THE LAST CHECKPOINT (#3560's claim): the service's question about
//      the gateway's agent is yes on the assistant's spent approval, by the
//      same claim, so once whichever of the two agents it is about, and of
//      two at once exactly one
//   9. external authorization before it, about either agent, does not use
//      up the service's yes
//  11. THE EXCHANGE CARRIES IT: the gateway's agent names no
//      authorization_details and is issued the one approved entry and its
//      operation's scope alone; the same exchange is the same token, two at
//      once are one, any other is STS-AGENT-0982; another audience is 0984,
//      a backup approver 1020, a hold or a revoked delegation refuses; the
//      payroll service's second yes is no; another RAR type is not carried
//  12. NOTHING CARRIED IS RECORDED (STS-AGENT-1023): the setting off, and a
//      token from two levels down
//  13. BY WHO THEY ARE, NOT BY WHAT THEY ARE CALLED: a backup approver whose
//      username is given to the chain's principal afterwards is still not
//      them; the principal, renamed after approving, still is, also once
//      somebody new has their old name; a row that does not say who answered
//      is nobody's; a directory that cannot be read carries nothing and
//      records no answer; a name given away WHILE an answer is recorded is
//      refused and gives the claim back; a run of a standing approval is
//      whoever gave that; a backup
//      approver who was deleted is not whoever has their name
//  10. approved and NOT yet spent by the assistant's exchange: no decision
//      door carries it, however often it is asked: AuthZEN with or without
//      an asker, external authorization, or a search (1 asks it too)
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const world = require('./tools/agent_authz_world');
const transactions = require('./tools/agent_transaction');

const log = require('bunyan').createLogger({
  name: 'agent_approval_carry_over',
  level: process.env.LOG_LEVEL || 'info' });

const SETTING = 'agents.approvalCarriesToDownstreamActor';
const RESOURCE = world.RESOURCE;
const SCOPES = ['openid'];
const AUDIENCES = [RESOURCE];

function says(t, got, code, what) {
  log.debug('Entering says(). ' + code);
  t.check(!!got && got.permit === !code && got.code === code,
    what + (code ? ' (' + code + ')' : ''), JSON.stringify(got));
  log.debug('Leaving says().');
}

function setting(value) {
  log.debug('Entering setting(). ' + value);
  const set = require('../common/config').setOverride(SETTING, value);
  log.debug('Leaving setting().');
  return set;
}

// The owner, the assistant and the gateway's agent below it, the
// assistant's application naming the gateway's client. `terms` are the
// delegations' own. `gateway` false leaves the gateway unregistered.
function made(k, terms, gateway, linkTerms) {
  log.debug('Entering made().');
  const applications = require('../common/applications');
  const w = world.ready(k, Object.assign({ approval: 'ciba' }, terms));
  const below = world.agent(k, w.owner);
  k.delegations.revoke(w.relationship);
  const top = world.grant(k, w.owner.dn, w.agent.urn, Object.assign({
    approval: 'ciba', depth: 2, delegates: [below.urn] }, terms));
  const link = world.grant(k, w.agent.urn, below.urn, Object.assign({
    approval: 'ciba' }, terms, linkTerms || {},
  { parent: top.id, sponsor: w.owner.dn }));
  if (gateway !== false) {
    world.must(applications.updateApplication(w.agent.client, {
      attribute: 'oauthDownstreamDelegationActor', mode: 'add',
      value: below.client, actor: 'the-admin' }), 'the gateway is named');
  }
  const out = Object.assign(w, { relationship: top.id,
    session: world.session(k, w.agent.urn, top.id), gateway: below,
    link: link.id, gatewaySession: world.session(k, below.urn, link.id) });
  log.debug('Leaving made().');
  return out;
}

// The assistant's exchange that names the transaction: asked for, and
// spent once approved (`settle()`).
function settleAs(w, who, transaction) {
  log.debug('Entering settleAs(). ' + who);
  const approvals = require('../common/agent_approvals');
  const gw = who === 'gateway';
  log.debug('Leaving settleAs().');
  return approvals.settle({
    agentId: gw ? w.gateway.urn : w.agent.urn,
    relationshipId: gw ? w.link : w.relationship,
    sessionId: gw ? w.gatewaySession : w.session,
    scopes: SCOPES, audiences: AUDIENCES, transaction: transaction,
    approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
    refusal: function () {
      return null;
    } });
}

// What a door says of a person who answers: how they signed in, and as whom.
function signedIn(who, more) {
  log.debug('Entering signedIn().');
  log.debug('Leaving signedIn().');
  return Object.assign({ amr: ['pwd'], caller: { sub: who.sub } }, more);
}

// The assistant asks, and the owner approves.
async function approved(t, k, w, transaction) {
  log.debug('Entering approved().');
  const approvals = require('../common/agent_approvals');
  const asked = await settleAs(w, 'assistant', transaction);
  t.equal(k.errorCodes.codeOf(asked), 'STS-AGENT-0492',
    'fixture: the assistant\'s transaction ' + transaction.transaction_id +
    ' waits');
  const row = approvals.waitingFor(w.owner.name).filter(function (one) {
    return one.transactionId === transaction.transaction_id;
  })[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true,
    signedIn(w.owner)), 'the owner approves');
  log.debug('Leaving approved().');
  return row;
}

// The decision about the gateway's agent, with what the answer carries.
function askGateway(k, w, transaction, over) {
  log.debug('Entering askGateway().');
  const o = over || {};
  const agent = o.agent || w.gateway;
  const answer = (o.decision || k.decision).decide({
    subject: { type: 'agent', id: agent.urn },
    action: { name: o.operation || 'read' },
    resource: { type: 'api', id: RESOURCE },
    agent: { delegation: o.link || w.link,
             session: o.session || w.gatewaySession,
             transaction: transaction, scopes: SCOPES,
             audiences: o.audiences || AUDIENCES } },
  { kind: 'pep', name: 'a-pep', clientId: '' }, o.asker || null);
  log.debug('Leaving askGateway().');
  return answer ? Object.assign({ facts: answer.facts,
    carried: answer.carried, obligation: answer.approval }, answer.verdict)
    : null;
}

async function onAndOff(t, k) {
  log.debug('Entering onAndOff().');
  const asker = payrollService(t, k);
  const w = made(k);
  const asked = transactions.whole('cv-1', 'read', RESOURCE);
  says(t, askGateway(k, w, asked), 'STS-AGENT-0443',
    '1. nothing approved: the gateway\'s agent is refused');
  const row = await approved(t, k, w, asked);
  // Approved and not yet spent: only an exchange spends it, so a decision
  // door still says that an approval is required (#3595 review, M1).
  [null, asker, null, asker].forEach(function (who, n) {
    const before = askGateway(k, w, asked, { asker: who });
    t.check(!!before && before.permit === false && !before.carried &&
      before.code === 'STS-AGENT-0443' && !!before.obligation,
    '1. approved and unspent, asked ' + (n + 1) + ' times (' +
      (who ? 'with' : 'without') + ' an asker): an approval is still ' +
      'required, and the answer says a person can give it',
    JSON.stringify(before));
  });
  const spent = await settleAs(w, 'assistant', asked);
  t.check(!!spent && spent.ok === true,
    'fixture: the assistant\'s exchange spends it', JSON.stringify(spent));
  const yes = askGateway(k, w, asked, { asker: asker });
  t.check(!!yes && yes.permit === true && !!yes.carried &&
    yes.carried.from === w.agent.urn && yes.carried.to === w.gateway.urn &&
    yes.carried.approvalId === row.id &&
    String(yes.why).indexOf(w.agent.urn) >= 0,
  '1. on (the default), spent: the service\'s question about the gateway\'s ' +
    'agent carries it over, naming both agents', JSON.stringify(yes));
  const audit = require('../authzen/authzen').AuthzenSurface.carriedDetail(
    yes.carried);
  t.check(audit.approvalCarriedFrom === w.agent.urn &&
    audit.approvalCarriedTo === w.gateway.urn,
  '1. and the decision\'s audit row names both', JSON.stringify(audit));
  const own = world.ask(k, w.agent.urn, { named: { transaction: asked,
    scopes: SCOPES, audiences: AUDIENCES, delegation: w.relationship,
    session: w.session } });
  t.check(own.permit === true, '1. the assistant is still permitted on its ' +
    'own approval', JSON.stringify(own));
  world.must(setting(false), 'the setting off');
  try {
    says(t, askGateway(k, w, asked, { asker: asker }), 'STS-AGENT-0443',
      '1. off: the gateway\'s agent needs an approval of its own, as before');
  } finally {
    world.must(setting(true), 'the setting on');
  }
  log.debug('Leaving onAndOff().');
}

async function notTheGateway(t, k) {
  log.debug('Entering notTheGateway().');
  const unnamed = made(k, {}, false);
  const asked = transactions.whole('cv-2', 'read', RESOURCE);
  await approved(t, k, unnamed, asked);
  says(t, askGateway(k, unnamed, asked), 'STS-AGENT-0443',
    '2. an agent below that is not registered as the gateway: no carry-over');
  // A gateway the assistant's application names, two levels down.
  const applications = require('../common/applications');
  const w = world.ready(k, { approval: 'ciba' });
  const middle = world.agent(k, w.owner);
  const deep = world.agent(k, w.owner);
  k.delegations.revoke(w.relationship);
  const top = world.grant(k, w.owner.dn, w.agent.urn, { approval: 'ciba',
    depth: 3, delegates: [middle.urn, deep.urn] });
  const mid = world.grant(k, w.agent.urn, middle.urn, { approval: 'ciba',
    depth: 2, delegates: [deep.urn], parent: top.id,
    sponsor: w.owner.dn });
  const low = world.grant(k, middle.urn, deep.urn, { approval: 'ciba',
    parent: mid.id, sponsor: w.owner.dn });
  world.must(applications.updateApplication(w.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add',
    value: deep.client, actor: 'the-admin' }), 'the deep gateway is named');
  const two = Object.assign(w, { relationship: top.id,
    session: world.session(k, w.agent.urn, top.id) });
  const far = transactions.whole('cv-3', 'read', RESOURCE);
  await approved(t, k, two, far);
  says(t, askGateway(k, two, far, { agent: deep, link: low.id,
    session: world.session(k, deep.urn, low.id) }), 'STS-AGENT-0443',
  '2. a gateway two levels down: no carry-over');
  log.debug('Leaving notTheGateway().');
}

async function otherTransactions(t, k) {
  log.debug('Entering otherTransactions().');
  const w = made(k, { operations: ['read', 'pay'] });
  const asked = transactions.whole('cv-4', 'read', RESOURCE);
  await approved(t, k, w, asked);
  says(t, askGateway(k, w, transactions.whole('cv-5', 'read', RESOURCE)),
    'STS-AGENT-0443', '3. another transaction id: no carry-over');
  says(t, askGateway(k, w, transactions.other('cv-4', 'read', RESOURCE)),
    'STS-AGENT-1021', '3. another member under the same id is refused');
  says(t, askGateway(k, w, asked, { audiences: ['https://other.example/'] }),
    'STS-AGENT-1021', '3. so is an audience the approval was not given for');
  const pay = askGateway(k, w, asked, { operation: 'pay' });
  t.check(!!pay && pay.permit === false && !pay.carried,
    '3. another operation than the one approved is refused',
    JSON.stringify(pay));
  log.debug('Leaving otherTransactions().');
}

// The service at the usual resource, as the one that asks AuthZEN about a
// spent approval: without an asker none is found (#3560).
function payrollService(t, k) {
  log.debug('Entering payrollService().');
  const made_ = k.applications.createApplication({
    identifier: 'carry-payroll', kind: 'oauth2-client', name: 'carry-payroll',
    protocols: ['oauth2'], fields: { oauthClientId: ['carry-payroll'],
      oauthAudience: [RESOURCE] } });
  t.check(made_.ok === true, 'fixture: the payroll service',
    JSON.stringify(made_));
  log.debug('Leaving payrollService().');
  return { application: 'carry-payroll', own: ['carry-payroll'] };
}

async function aHold(t, k) {
  log.debug('Entering aHold().');
  const asker = payrollService(t, k);
  const w = made(k);
  const detail = transactions.whole('cv-6', 'read', RESOURCE);
  const at = await assistantToken(t, k, w, detail);
  t.check(askGateway(k, w, detail, { asker: asker }).permit === true,
    'fixture: before the hold the approval carries over');
  const placed = await k.holds.place({ userId: w.owner.dn,
    hostId: w.agent.host, hosts: [{ id: w.agent.host }],
    reason: 'agent_approval_carry_over' }, 'the-admin');
  t.check(!!placed && placed.ok === true, 'fixture: the hold is placed',
    JSON.stringify(placed));
  const held = askGateway(k, w, detail, { asker: asker });
  t.check(!!held && held.permit === false && !held.carried,
    '4. a hold at the assistant\'s host, above in the chain, refuses the ' +
    'gateway\'s agent', JSON.stringify(held));
  const exchanged = await at.asGateway();
  t.check(!!exchanged && exchanged.approved !== true &&
    !exchanged.carriedDetails,
    '4. and the gateway\'s exchange is not issued on the approval either',
    JSON.stringify(exchanged));
  const lifted = await k.holds.restore({ holdId: placed.hold.id,
    hosts: [{ id: w.agent.host }] }, 'the-admin');
  t.check(!!lifted && lifted.ok === true, 'fixture: the hold is lifted',
    JSON.stringify(lifted));
  const after = await at.asGateway();
  t.check(!!after && after.approved === true && !!after.carriedDetails,
    '4. lifted, the refused exchange claimed nothing, and the approval ' +
    'carries over', JSON.stringify(after));
  log.debug('Leaving aHold().');
}

async function anotherPerson(t, k) {
  log.debug('Entering anotherPerson().');
  const carry = require('../common/agent_carry_over');
  const w = made(k);
  const asked = transactions.whole('cv-7', 'read', RESOURCE);
  await approved(t, k, w, asked);
  // The chain read as beginning with somebody else than the one who
  // answered: the approval is not that person's word.
  const elsewhere = new carry.AgentCarryOver({ principalOf: function () {
    return 'somebody-else';
  } });
  const decision = new k.decision.AgentDecision(Object.assign(
    k.decision.AgentDecision.defaultDeps(), { carryOver: function () {
      return elsewhere;
    } }));
  says(t, askGateway(k, w, asked, { decision: decision }), 'STS-AGENT-1020',
    '5. the person who answered is not the chain\'s principal: refused');
  const read = require('../common/agent_approvals').readTransaction(asked);
  const direct = elsewhere.carried({ agentId: w.gateway.urn,
    relationshipId: w.link, transaction: read.transaction,
    audiences: AUDIENCES });
  t.check(!!direct && direct.ok === false &&
    direct.code === 'STS-AGENT-1020' && direct.error === 'invalid_grant',
  '5. and the decider says so to every door', JSON.stringify(direct));
  const broken = new carry.AgentCarryOver({ delegations: function () {
    throw new Error('the register is down');
  } });
  const unread = broken.carried({ agentId: w.gateway.urn,
    relationshipId: w.link, transaction: read.transaction,
    audiences: AUDIENCES });
  t.check(!!unread && unread.ok === false && unread.fault === true &&
    unread.code === 'STS-AGENT-1022',
  '5. a register that cannot be read carries nothing', JSON.stringify(unread));
  log.debug('Leaving anotherPerson().');
}

// SPENT ONCE AT TODAY'S SPEND POINT: these follow it.
async function spentOnceAtTodaysSpendPoint(t, k) {
  log.debug('Entering spentOnceAtTodaysSpendPoint().');
  const approvals = require('../common/agent_approvals');
  const audit = require('../common/audit');
  const w = made(k);
  const first = transactions.whole('cv-8', 'read', RESOURCE);
  const row = await approved(t, k, w, first);
  const spent = await settleAs(w, 'gateway', first);
  t.check(!!spent && spent.ok === true && spent.approvalId === row.id,
    '6. the gateway\'s agent spends the assistant\'s approval through the ' +
    'carry-over', JSON.stringify(spent));
  const said = audit.list().filter(function (one) {
    return one && one.action === 'agent.approval.spent' && one.detail &&
      one.detail.approvalId === row.id;
  })[0];
  t.check(!!said && said.target === w.agent.urn &&
    said.actor === w.gateway.urn && said.detail.carriedFrom === w.agent.urn &&
    said.detail.carriedTo === w.gateway.urn && !!said.detail.answeredBy,
  '6. the spend\'s audit row names both agents', JSON.stringify(said));
  t.equal(k.errorCodes.codeOf(await settleAs(w, 'gateway', first)),
    'STS-AGENT-0495', '6. a second use by the gateway\'s agent is refused');
  t.equal(k.errorCodes.codeOf(await settleAs(w, 'assistant', first)),
    'STS-AGENT-0495', '6. and by the assistant');
  const second = transactions.whole('cv-9', 'read', RESOURCE);
  await approved(t, k, w, second);
  const own = await settleAs(w, 'assistant', second);
  t.check(!!own && own.ok === true, 'fixture: the assistant spends its own',
    JSON.stringify(own));
  t.equal(k.errorCodes.codeOf(await settleAs(w, 'gateway', second)),
    'STS-AGENT-0495',
    '6. spent by the assistant, it is refused to the gateway\'s agent');
  for (const pair of [['gateway', 'gateway'], ['assistant', 'gateway']]) {
    const id = 'cv-at-once-' + pair.join('-');
    const both = transactions.whole(id, 'read', RESOURCE);
    await approved(t, k, w, both);
    const got = await Promise.all([settleAs(w, pair[0], both),
      settleAs(w, pair[1], both)]);
    const ok = got.filter(function (one) {
      return one && one.ok === true;
    });
    const refused = got.filter(function (one) {
      return k.errorCodes.codeOf(one) === 'STS-AGENT-0495';
    });
    t.check(ok.length === 1 && refused.length === 1,
      '6. two uses at once (' + pair.join(' and ') + '): exactly one spends',
      JSON.stringify(got));
  }
  t.check(approvals.stands(approvals.transactionRow(w.relationship, 'cv-8')),
    '6. a spent approval still stands for a decision while its token lives');
  log.debug('Leaving spentOnceAtTodaysSpendPoint().');
}

function baseOf() {
  log.debug('Entering baseOf().');
  log.debug('Leaving baseOf().');
  return 'https://sts.carry-over.example' +
    require('../common/realms').currentPrefix();
}

// The assistant's exchange naming the transaction, asked, approved and
// issued; and the gateway's agent's exchange of that token, as a function.
async function assistantToken(t, k, w, detail, scope) {
  log.debug('Entering assistantToken().');
  const approvals = require('../common/agent_approvals');
  const scoped = scope ? { scope: scope } : {};
  const exchange = function (over) {
    return Promise.resolve(world.exchange(w, Object.assign({}, scoped, over),
                                          'agentProjection'));
  };
  const asked = await exchange({ details: [detail] });
  t.check(asked.refused === true && asked.code === 'STS-AGENT-0492',
    'fixture: the assistant\'s exchange asks', JSON.stringify(asked));
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true,
    signedIn(w.owner)), 'approval');
  const got = await exchange({ details: [detail] });
  t.check(got.refused === false && got.approved === true,
    'fixture: approved, the assistant is issued its token',
    JSON.stringify(got));
  const token = { sub: w.owner.name, username: w.owner.name,
    jti: 'cv-' + crypto.randomBytes(6).toString('hex'),
    client_id: w.agent.client, relationshipId: w.relationship,
    sessionId: got.sessionId, sts_agent: w.agent.urn,
    operations: got.operations, scope: got.scope, aud: RESOURCE,
    exp: Math.floor(Date.now() / 1000) + 120,
    authorization_details: [detail] };
  const asGateway = function (over) {
    return exchange(Object.assign({ clientId: w.gateway.client,
      subject: token, ownToken: true, details: null, base: baseOf() },
    over || {}));
  };
  log.debug('Leaving assistantToken().');
  return { exchange: exchange, token: token, asGateway: asGateway,
    row: row };
}

async function approvedToken(t, k) {
  log.debug('Entering approvedToken().');
  const asker = payrollService(t, k);
  const w = made(k);
  const detail = transactions.whole('cv-10', 'read', RESOURCE);
  const at = await assistantToken(t, k, w, detail);
  const exchange = at.exchange;
  const token = at.token;
  const asGateway = at.asGateway;
  const row = at.row;
  world.must(setting(false), 'the setting off');
  let off;
  try {
    off = await asGateway();
  } finally {
    world.must(setting(true), 'the setting on');
  }
  t.check(!!off && off.approved !== true && !off.carriedDetails,
    '7. off: the gateway\'s agent is not issued on the assistant\'s approval',
    JSON.stringify(off));
  const on = await asGateway();
  t.check(!!on && on.refused === false && on.approved === true &&
    JSON.stringify(on.carriedDetails) === JSON.stringify([detail]) &&
    on.relationshipId === w.link,
  '7. on: the gateway\'s agent exchanges the approved token on its own ' +
    'delegation, for that transaction alone', JSON.stringify(on));
  const said = require('../common/audit').list().filter(function (one) {
    return one && one.action === 'protocol.call' && one.detail &&
      one.detail.approvalId === row.id;
  })[0];
  t.check(!!said && said.detail.carriedFrom === w.agent.urn &&
    said.detail.carriedTo === w.gateway.urn,
  '7. and its audit row names both agents', JSON.stringify(said));
  const decided = askGateway(k, w, detail, { session: on.sessionId,
    asker: asker });
  t.check(!!decided && decided.permit === true && !!decided.carried,
    '7. the AuthZEN decision about that token permits on the carry-over',
    JSON.stringify(decided));
  const again = await exchange({ subject: Object.assign({}, token, {
    jti: 'cv-again-' + crypto.randomBytes(6).toString('hex') }),
  ownToken: true, details: null, base: baseOf() });
  t.check(!!again && again.refused === true &&
    again.code === 'STS-AGENT-0982',
  '7. once for the transaction: another exchange by the assistant is refused',
  JSON.stringify(again));
  log.debug('Leaving approvedToken().');
}

// AT THE LAST CHECKPOINT (#3560's claim point): the service behind the
// gateway asks AuthZEN about the gateway's agent, with the token the gateway
// exchanged. The carried approval is the assistant's own, claimed by the
// same yes, once, whichever of the two agents the question is about. A
// gateway that asks by external authorization first leaves that yes alone.
const GATE = 'https://carry-gate.example/';
const BEHIND = 'https://carry-behind.example/';
const BILL = BEHIND + 'bill';
const CLAIM_TERMS = Object.freeze({ approval: 'ciba', resources: [BILL],
  audiences: [GATE, BEHIND, RESOURCE] });
const SERVICE = Object.freeze({ application: 'carry-behind',
                                own: ['carry-behind'] });
const CALLER = { kind: 'application', name: 'carry-pep', door: 'bearer',
                 identifier: 'carry-pep', clientId: 'carry-pep',
                 roles: ['AUTHZEN_PEPS'] };

function applicationAt(t, k, name, address, behind) {
  log.debug('Entering applicationAt(). ' + name);
  const made = k.applications.createApplication({ identifier: name,
    kind: 'oauth2-client', name: name, protocols: ['oauth2'],
    fields: { oauthClientId: [name], oauthAudience: [address],
      appAllowedToDelegateTo: behind || [] } });
  t.check(made.ok === true, 'fixture: the application ' + name,
    JSON.stringify(made));
  log.debug('Leaving applicationAt().');
}

// The assistant's approval of a transaction for the gateway's audience,
// spent by its exchange.
async function approvedOnly(t, k, w, id) {
  log.debug('Entering approvedOnly(). ' + id);
  const approvals = require('../common/agent_approvals');
  const transaction = transactions.whole(id, 'read', BILL);
  await approvals.settle({ agentId: w.agent.urn,
    relationshipId: w.relationship, sessionId: w.session,
    scopes: SCOPES, audiences: [GATE], transaction: transaction,
    approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
    refusal: function () {
      return null;
    } });
  const row = approvals.waitingFor(w.owner.name).filter(function (one) {
    return one.transactionId === id;
  })[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true,
    signedIn(w.owner)), 'approval ' + id);
  log.debug('Leaving approvedOnly().');
  return { transaction: transaction, id: row.id };
}

async function spentByAssistant(t, k, w, id) {
  log.debug('Entering spentByAssistant(). ' + id);
  const approvals = require('../common/agent_approvals');
  const transaction = transactions.whole(id, 'read', BILL);
  const settle = function () {
    return approvals.settle({ agentId: w.agent.urn,
      relationshipId: w.relationship, sessionId: w.session,
      scopes: SCOPES, audiences: [GATE], transaction: transaction,
      approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
      refusal: function () {
        return null;
      } });
  };
  await settle();
  const row = approvals.waitingFor(w.owner.name).filter(function (one) {
    return one.transactionId === id;
  })[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true,
    signedIn(w.owner)), 'approval ' + id);
  const spent = await settle();
  t.check(!!spent && spent.ok === true,
    'fixture: the assistant spends ' + id, JSON.stringify(spent));
  log.debug('Leaving spentByAssistant().');
  return { transaction: transaction, id: row.id };
}

// The surface, with the realm's own policy saying yes and the real claims.
function surfaceOf(over) {
  log.debug('Entering surfaceOf().');
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: SERVICE.application };
      } }) }, over || {}));
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] },
    faultCode: '', decidedBy: null };
  };
  log.debug('Leaving surfaceOf().');
  return surface;
}

// One question, asked as the endpoint asks it: claimed, then evaluated.
async function serviceAsks(surface, body) {
  log.debug('Entering serviceAsks().');
  const got = await surface.numbered([body], CALLER, function () {
    return [surface.evaluateOne(body, CALLER, surface.rows(), 'request-1',
                                'the test')];
  });
  log.debug('Leaving serviceAsks().');
  return got[0];
}

// What the service is shown: the gateway's agent's token, or the
// assistant's exchanged one, for the service's audience.
function bodyAbout(w, who, transaction, session) {
  log.debug('Entering bodyAbout(). ' + who);
  const gw = who === 'gateway';
  log.debug('Leaving bodyAbout().');
  return { subject: { type: 'agent', id: gw ? w.gateway.urn : w.agent.urn },
    action: { name: 'read' }, resource: { type: 'api', id: BILL },
    context: { sts_agent: { delegation: gw ? w.link : w.relationship,
      session: session, transaction: transaction,
      scopes: ['payroll.read'], audiences: [BEHIND] } } };
}

function onward(k, urn, relationshipId, from) {
  log.debug('Entering onward().');
  const made = world.must(k.sessions.open({ agentId: urn,
    delegationId: relationshipId, audience: BEHIND, from: from }), 'session');
  log.debug('Leaving onward().');
  return made.session.id;
}

async function atTheLastCheckpoint(t, k) {
  log.debug('Entering atTheLastCheckpoint().');
  const audit = require('../common/audit');
  applicationAt(t, k, 'carry-behind', BEHIND);
  applicationAt(t, k, 'carry-gate', GATE, ['carry-behind']);
  const w = made(k, CLAIM_TERMS);
  const surface = surfaceOf();
  const gatewaySession = onward(k, w.gateway.urn, w.link, '');
  const assistantOnward = onward(k, w.agent.urn, w.relationship, w.session);
  const ext = require('../authzen/ext_authz');
  const door = new ext.ExtAuthz(Object.assign({}, ext.ExtAuthz.defaultDeps(),
    { authzen: function () {
      return surface;
    } }));
  const extAbout = function (who, transaction, session, over) {
    const body = bodyAbout(w, who, transaction, session);
    return door.ask('read', 'api', BILL, { subject: body.subject,
      agent: Object.assign(body.context.sts_agent, over || {}),
      claims: { exp: Math.floor(Date.now() / 1000) + 300 } }, CALLER,
    SERVICE.application, 'request-1', null);
  };
  const search = require('../authzen/authzen').AuthzenSurface.defaultDeps()
    .search;
  const finds = function (body) {
    const got = surfaceOf({ search: Object.assign(Object.create(search),
      { candidates: function () {
        return { values: ['read'], truncated: false };
      } }) }).runSearch('action', { subject: body.subject,
      resource: body.resource, context: body.context }, CALLER,
    { checkScope: false, application: SERVICE.application,
      where: 'the test', id: 's' });
    return got.body ? JSON.stringify(got.body.results) : JSON.stringify(got);
  };

  // BEFORE THE ASSISTANT'S EXCHANGE (#3595 review, M1): approved and not
  // spent, no decision door carries it, however often it is asked.
  const unspent = await approvedOnly(t, k, w, 'cv-last-0');
  for (let n = 1; n <= 2; n += 1) {
    const service = await serviceAsks(surface,
      bodyAbout(w, 'gateway', unspent.transaction, gatewaySession));
    t.check(!!service && service.decision === false,
      '10. unspent, the service\'s question ' + n + ' about the gateway\'s ' +
      'agent is not yes', JSON.stringify(service));
    const viaExt = await extAbout('gateway', unspent.transaction,
                                  gatewaySession);
    t.check(viaExt !== null,
      '10. nor is external authorization ' + n + ' about it',
      JSON.stringify(viaExt));
    t.equal(finds(bodyAbout(w, 'gateway', unspent.transaction,
                            gatewaySession)), '[]',
    '10. nor does search ' + n + ' list the operation for it');
  }

  const one = await spentByAssistant(t, k, w, 'cv-last-1');
  const yes = await serviceAsks(surface,
    bodyAbout(w, 'gateway', one.transaction, gatewaySession));
  t.check(!!yes && yes.decision === true,
    '8. the service\'s question about the gateway\'s agent is yes on the ' +
    'carried approval', JSON.stringify(yes));
  const row = audit.list().filter(function (r) {
    return r && r.action === 'authzen.decision' && r.detail &&
      r.detail.approvalCarriedTo === w.gateway.urn;
  })[0];
  t.check(!!row && row.detail.approvalCarriedFrom === w.agent.urn &&
    row.detail.approvalId === one.id,
  '8. and its audit row names both agents', JSON.stringify(row));
  const again = await serviceAsks(surface,
    bodyAbout(w, 'gateway', one.transaction, gatewaySession));
  t.check(!!again && again.decision === false,
    '8. once: the gateway\'s agent is not answered yes again',
    JSON.stringify(again));
  const other = await serviceAsks(surface,
    bodyAbout(w, 'assistant', one.transaction, assistantOnward));
  t.check(!!other && other.decision === false,
    '8. nor is the assistant: it is the same claim', JSON.stringify(other));

  const two = await spentByAssistant(t, k, w, 'cv-last-2');
  const first = await serviceAsks(surface,
    bodyAbout(w, 'assistant', two.transaction, assistantOnward));
  t.check(!!first && first.decision === true,
    '8. fixture: the assistant is answered yes first', JSON.stringify(first));
  const then = await serviceAsks(surface,
    bodyAbout(w, 'gateway', two.transaction, gatewaySession));
  t.check(!!then && then.decision === false,
    '8. and then the gateway\'s agent is not', JSON.stringify(then));

  const three = await spentByAssistant(t, k, w, 'cv-last-3');
  const both = await Promise.all([
    serviceAsks(surface, bodyAbout(w, 'gateway', three.transaction,
                                   gatewaySession)),
    serviceAsks(surface, bodyAbout(w, 'assistant', three.transaction,
                                   assistantOnward))]);
  t.equal(both.filter(function (got) {
    return got && got.decision === true;
  }).length, 1, '8. the two agents asked about at once are one yes');

  // External authorization asks with no asker: it finds no spent approval
  // carried over, and claims nothing of the service's.
  const four = await spentByAssistant(t, k, w, 'cv-last-4');
  const viaGateway = function (who, session, over) {
    return extAbout(who, four.transaction, session, over);
  };
  const asked = await viaGateway('gateway', gatewaySession);
  t.check(asked !== undefined,
    'fixture: the gateway\'s agent is asked about by external authorization',
    JSON.stringify(asked));
  const passed = await viaGateway('assistant', w.session,
    { delegation: w.relationship, scopes: SCOPES, audiences: [GATE] });
  t.equal(passed, null, '9. external authorization about the assistant\'s ' +
    'token the gateway passes on is answered yes');
  const after = await serviceAsks(surface,
    bodyAbout(w, 'gateway', four.transaction, gatewaySession));
  t.check(!!after && after.decision === true,
    '9. and neither question spent it: the service\'s question about the ' +
    'gateway\'s agent is still yes, once', JSON.stringify(after));
  const last = await serviceAsks(surface,
    bodyAbout(w, 'gateway', four.transaction, gatewaySession));
  t.check(!!last && last.decision === false, '9. once',
    JSON.stringify(last));
  log.debug('Leaving atTheLastCheckpoint().');
}

// THE EXCHANGE CARRIES THE APPROVED TRANSACTION (rcbj, 2026-12-29:
// authorization_details survive the RFC 8693 exchange from the subject
// token to the token issued). The gateway's agent names no
// authorization_details; what is not carried is recorded (STS-AGENT-1023).
// Two operations a person approves, so the token for one names only it.
const PAY_SCOPE = 'openid payroll.void payroll.pay';
const OTHER = 'https://other.example/api';
const PAY_TERMS = Object.freeze({ operations: ['payroll.void', 'payroll.pay'],
  scopes: ['openid', 'payroll.void', 'payroll.pay'],
  audiences: [RESOURCE, OTHER], resources: [RESOURCE, OTHER] });
const PAY_CLASSES = 'read=read,list=read,openid=read,' +
  'payroll.read=read,payroll.void=consequential,payroll.pay=consequential';

// A payment, which says why: a consequential operation's detail does.
function paying(id) {
  log.debug('Entering paying(). ' + id);
  const out = transactions.whole(id, 'payroll.pay', RESOURCE);
  out.details = Object.assign({}, out.details, { reason: 'the payroll run' });
  log.debug('Leaving paying().');
  return out;
}

function leftBehind(transactionId) {
  log.debug('Entering leftBehind(). ' + transactionId);
  const out = require('../common/audit').list().filter(function (row) {
    return row && row.errorCode === 'STS-AGENT-1023' && row.detail &&
      row.detail.transactionId === transactionId;
  });
  log.debug('Leaving leftBehind(). ' + out.length);
  return out;
}

function scopesOf(got) {
  log.debug('Entering scopesOf().');
  log.debug('Leaving scopesOf().');
  return String((got && got.scope) || '').split(' ').filter(Boolean);
}

async function theExchangeCarriesIt(t, k) {
  log.debug('Entering theExchangeCarriesIt().');
  world.must(setting(true), 'the setting on');
  world.must(require('../common/config').setOverride(
    'agents.operationClasses', PAY_CLASSES), 'classes');
  const asker = payrollService(t, k);
  const w = made(k, PAY_TERMS);
  const detail = paying('cv-pay-1');
  const other = { type: 'payment_initiation', instructedAmount: {
    currency: 'USD', amount: '10.00' } };
  const at = await assistantToken(t, k, w, detail, PAY_SCOPE);
  const ask = function (over) {
    return at.asGateway(Object.assign({ scope: PAY_SCOPE }, over || {}));
  };

  // A hold above in the chain refuses, and claims nothing.
  const placed = await k.holds.place({ userId: w.owner.dn,
    hostId: w.agent.host, hosts: [{ id: w.agent.host }],
    reason: 'agent_approval_carry_over' }, 'the-admin');
  t.check(!!placed && placed.ok === true, 'fixture: the hold is placed',
    JSON.stringify(placed));
  const held = await ask();
  t.check(!!held && held.approved !== true && !held.carriedDetails,
    '11. a held chain: the gateway\'s exchange is not issued on it',
    JSON.stringify(held));
  world.must(await k.holds.restore({ holdId: placed.hold.id,
    hosts: [{ id: w.agent.host }] }, 'the-admin'), 'the hold is lifted');

  // A backup approver: the person who answered is not the chain's first.
  const approvers = require('../common/agent_approvers');
  const principalOf = approvers.principalOf;
  approvers.principalOf = function () {
    return 'somebody-else';
  };
  let backup;
  try {
    backup = await ask();
  } finally {
    approvers.principalOf = principalOf;
  }
  t.check(!!backup && backup.refused === true &&
    backup.code === 'STS-AGENT-1020',
  '11. answered by a backup approver: refused (STS-AGENT-1020)',
  JSON.stringify(backup));

  // An audience outside the service.
  // A token of its own, as one exchanged once is held to that audience
  // (STS-AGENT-0109).
  const outside = await ask({ audiences: [OTHER], resources: [OTHER],
    subject: Object.assign({}, at.token, {
      jti: 'cv-out-' + crypto.randomBytes(6).toString('hex') }) });
  t.check(!!outside && outside.refused === true &&
    outside.code === 'STS-AGENT-0984',
  '11. an audience outside the service: refused (STS-AGENT-0984)',
  JSON.stringify(outside));

  // Naming no authorization_details, twice at once.
  const both = await Promise.all([ask(), ask()]);
  const issued = both.filter(function (one) {
    return one && one.refused === false && one.approved === true;
  });
  const jtis = issued.map(function (one) {
    return one.issuedAs && one.issuedAs.jti;
  }).filter(Boolean);
  t.check(issued.length >= 1 && new Set(jtis).size === 1 &&
    both.filter(function (one) {
      return one && one.repeat === false;
    }).length === 1,
  '11. two first exchanges at once give one token', JSON.stringify(both));
  const on = issued[0];
  const scopes = scopesOf(on);
  t.check(!!on && JSON.stringify(on.carriedDetails) ===
    JSON.stringify([detail]) &&
    JSON.stringify(on.operations) === '["payroll.pay"]' &&
    scopes.indexOf('payroll.pay') >= 0 && scopes.indexOf('openid') >= 0 &&
    scopes.indexOf('payroll.void') < 0 && on.relationshipId === w.link,
  '11. the gateway names no authorization_details, and its token carries ' +
    'the one approved entry and, of the operations, payroll.pay alone',
  JSON.stringify(on));
  const again = await ask();
  t.check(!!again && again.refused === false && again.repeat === true &&
    again.issuedAs.jti === on.issuedAs.jti,
  '11. the same exchange again is the same token', JSON.stringify(again));
  const another = await ask({ subject: Object.assign({}, at.token, {
    jti: 'cv-again-' + crypto.randomBytes(6).toString('hex') }) });
  t.check(!!another && another.refused === true &&
    another.code === 'STS-AGENT-0982',
  '11. any other exchange for it is refused (STS-AGENT-0982)',
  JSON.stringify(another));
  t.equal(leftBehind('cv-pay-1').length, 0,
    '11. and none of these wrote STS-AGENT-1023');

  // The service's yes on it is one yes.
  const authzen = require('../authzen/authzen');
  const deps = authzen.AuthzenSurface.defaultDeps();
  const surface = new authzen.AuthzenSurface(Object.assign({}, deps, {
    caller: Object.assign(Object.create(deps.caller), {
      applicationOf: function () {
        return { application: asker.application };
      } }) }));
  surface.decideEvaluation = function () {
    return { outcome: { fault: false, decision: true, why: '',
      xacmlDecision: 'Permit', discharged: [], undischargeable: [],
      obligations: [], obligationProblems: [], advice: [] },
    faultCode: '', decidedBy: null };
  };
  const body = { subject: { type: 'agent', id: w.gateway.urn },
    action: { name: 'payroll.pay' }, resource: { type: 'api', id: RESOURCE },
    context: { sts_agent: { delegation: w.link, session: on.sessionId,
      transaction: detail, scopes: ['payroll.pay'],
      audiences: [RESOURCE] } } };
  const payroll = async function () {
    const got = await surface.numbered([body], CALLER, function () {
      return [surface.evaluateOne(body, CALLER, surface.rows(), 'request-1',
                                  'the test')];
    });
    return got[0];
  };
  const first = await payroll();
  const second = await payroll();
  t.check(!!first && first.decision === true && !!second &&
    second.decision === false,
  '11. the payroll service\'s first yes, and its second is no',
  JSON.stringify([first, second]));

  // A RAR entry of another type is not carried, and is not a transaction.
  const plain = Object.assign({}, at.token, {
    jti: 'cv-rar-' + crypto.randomBytes(6).toString('hex'),
    authorization_details: [other] });
  const rar = await ask({ subject: plain });
  t.check(!!rar && rar.approved !== true && !rar.carriedDetails &&
    JSON.stringify(rar).indexOf('payment_initiation') < 0,
  '11. an authorization_details entry that is not agent_transaction is ' +
    'not carried', JSON.stringify(rar));

  // A revoked delegation refuses.
  k.delegations.revoke(w.link);
  const revoked = await ask();
  t.check(!!revoked && revoked.refused === true,
    '11. a revoked delegation: refused', JSON.stringify(revoked));
  log.debug('Leaving theExchangeCarriesIt().');
}

// Nothing carried, so the exchange records what it left behind.
async function leftBehindIsRecorded(t, k) {
  log.debug('Entering leftBehindIsRecorded().');
  world.must(require('../common/config').setOverride(
    'agents.operationClasses', PAY_CLASSES), 'classes');
  // The setting off. The chain's delegations ask by the operation's class
  // alone, and the exchange asks for nothing consequential, so it is
  // answered a token.
  const ASKS_BY_CLASS = Object.assign({}, PAY_TERMS, { approval: 'none',
    operations: PAY_TERMS.operations.concat(['payroll.read']),
    scopes: PAY_TERMS.scopes.concat(['payroll.read']) });
  const w = made(k, ASKS_BY_CLASS);
  const detail = paying('cv-pay-2');
  const at = await assistantToken(t, k, w, detail, PAY_SCOPE);
  world.must(setting(false), 'the setting off');
  let off;
  try {
    off = await at.asGateway({ scope: 'openid payroll.read' });
  } finally {
    world.must(setting(true), 'the setting on');
  }
  t.check(!!off && off.refused === false && off.approved !== true &&
    !off.carriedDetails && scopesOf(off).indexOf('payroll.pay') < 0,
  '12. the setting off: a narrowed token, nothing carried',
  JSON.stringify(off));
  const offRows = leftBehind('cv-pay-2');
  t.check(offRows.length === 1 && offRows[0].detail.carryOver === false &&
    offRows[0].target === w.gateway.urn,
  '12. and STS-AGENT-1023 is recorded for it', JSON.stringify(offRows));

  // Two levels down: a token issued on the middle agent's delegation,
  // carrying the transaction, exchanged by the agent below it.
  const applications = require('../common/applications');
  const v = world.ready(k, { approval: 'none' });
  const middle = world.agent(k, v.owner);
  const deep = world.agent(k, v.owner);
  k.delegations.revoke(v.relationship);
  const top = world.grant(k, v.owner.dn, v.agent.urn, Object.assign({
    depth: 3, delegates: [middle.urn, deep.urn] }, ASKS_BY_CLASS));
  const mid = world.grant(k, v.agent.urn, middle.urn, Object.assign({
    depth: 2, delegates: [deep.urn] }, ASKS_BY_CLASS,
  { parent: top.id, sponsor: v.owner.dn }));
  world.grant(k, middle.urn, deep.urn, Object.assign({}, ASKS_BY_CLASS,
    { parent: mid.id, sponsor: v.owner.dn }));
  world.must(applications.updateApplication(v.agent.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add',
    value: deep.client, actor: 'the-admin' }), 'the deep gateway is named');
  const far = paying('cv-pay-3');
  const token = { sub: v.owner.name, username: v.owner.name,
    jti: 'cv-' + crypto.randomBytes(6).toString('hex'),
    client_id: middle.client, relationshipId: mid.id,
    sessionId: world.session(k, middle.urn, mid.id), sts_agent: middle.urn,
    operations: ['payroll.pay'], scope: PAY_SCOPE, aud: RESOURCE,
    exp: Math.floor(Date.now() / 1000) + 120,
    authorization_details: [far] };
  const deepGot = await Promise.resolve(world.exchange(v, {
    clientId: deep.client, subject: token, ownToken: true, details: null,
    scope: 'openid payroll.read', base: baseOf() }, 'agentProjection'));
  t.check(!!deepGot && deepGot.refused === false &&
    deepGot.approved !== true && !deepGot.carriedDetails,
    '12. two levels down: nothing is carried', JSON.stringify(deepGot));
  const deepRows = leftBehind('cv-pay-3');
  t.check(deepRows.length === 1 && deepRows[0].target === deep.urn,
    '12. and STS-AGENT-1023 is recorded for it', JSON.stringify(deepRows));
  log.debug('Leaving leftBehindIsRecorded().');
}

// Renames a person of this realm, as an administrator does over LDAP.
async function renamed(t, k, operator, was, now) {
  log.debug('Entering renamed(). ' + was);
  const from = k.agents.person(was);
  // The timer keeps the process up while the write waits for its commit.
  const alive = setInterval(function () {}, 1000);
  let got;
  try {
    got = await k.ldap.performOperation('modifyDN', { dn: from.dn,
      boundDn: operator, channel: 'ldaps', newRdn: 'uid=' + now,
      newSuperior: '', deleteOldRdn: true });
  } finally {
    clearInterval(alive);
  }
  t.check(k.agents.person(now).subject === from.subject && !!from.subject &&
    k.agents.person(was).kind === 'none',
  'fixture: ' + was + ' is now ' + now, JSON.stringify(got));
  log.debug('Leaving renamed().');
}

async function byWhoTheyAre(t, k) {
  log.debug('Entering byWhoTheyAre().');
  const approvals = require('../common/agent_approvals');
  const approvers = require('../common/agent_approvers');
  const carry = require('../common/agent_carry_over');
  const store = approvals.deps.store;
  const operator = world.person(k, 'cvw-operator');
  world.must(require('../admin-ui/admin_rbac').grant('cvw-operator', 'write',
    { via: 'test', actor: 'test',
      realm: require('../common/realms').currentId() }), 'an administrator');
  const deputy = world.person(k, 'cvw-deputy');
  const second = world.person(k, 'cvw-second');
  const third = world.person(k, 'cvw-third');
  world.must(k.ldap.createGroup('cvw-approvers', { members: [deputy.name,
    second.name, third.name] }), 'the backup group');
  const group = 'cn=cvw-approvers,ou=groups,' +
    deputy.dn.split(',').slice(2).join(',');
  const w = made(k, { backupApproverGroup: group }, true,
    { backupApproverGroup: '' });
  const carried = function (transaction) {
    return carry.carried({ agentId: w.gateway.urn, relationshipId: w.link,
      transaction: approvals.readTransaction(transaction).transaction,
      audiences: AUDIENCES });
  };
  const rowOf = function (transaction) {
    return approvals.transactionRow(w.relationship,
                                    transaction.transaction_id);
  };
  const refused = function (got, code, what) {
    t.check(!!got && got.ok === false && got.code === code, what +
      ' (' + code + ')', JSON.stringify(got));
  };
  // Put to the group, as the owner gives no answer in time.
  const toTheGroup = async function (id) {
    const transaction = transactions.whole(id, 'read', RESOURCE);
    await settleAs(w, 'assistant', transaction);
    store.change(rowOf(transaction).key, function (copy) {
      copy.widenAt = 0;
    });
    const asked = await settleAs(w, 'assistant', transaction);
    t.check(k.errorCodes.codeOf(asked) === 'STS-AGENT-0492' &&
      rowOf(transaction).asked.length > 1,
    'fixture: the group is asked about ' + id, JSON.stringify(asked));
    return transaction;
  };
  const answers = function (transaction, who, more) {
    return approvals.answer(rowOf(transaction).id, who.name, true,
                            signedIn(who, more));
  };

  const one = await toTheGroup('cvw-1');
  world.must(await answers(one, deputy), 'the deputy approves');
  t.equal(rowOf(one).answeredSubject, deputy.sub,
    '13. the row keeps who answered');
  refused(carried(one), 'STS-AGENT-1020',
    '13. a backup approver\'s approval does not carry over');
  const gone = await toTheGroup('cvw-gone');
  world.must(await answers(gone, third), 'the third approves');
  const race = await toTheGroup('cvw-race');

  // The owner approves one, and it carries.
  const two = transactions.whole('cvw-2', 'read', RESOURCE);
  await approved(t, k, w, two);
  t.check((carried(two) || {}).ok === true,
    'fixture: the owner\'s own approval carries over');

  // A directory that cannot be read, at the answer and at the use.
  const three = transactions.whole('cvw-3', 'read', RESOURCE);
  await settleAs(w, 'assistant', three);
  const subjectOf = approvers.subjectOf;
  approvers.subjectOf = function () {
    throw new Error('the directory cannot be read');
  };
  let unread;
  let unsaid;
  try {
    unread = carried(two);
    unsaid = await answers(three, w.owner);
  } finally {
    approvers.subjectOf = subjectOf;
  }
  t.check(!!unread && unread.ok === false && unread.fault === true &&
    unread.code === 'STS-AGENT-1022',
  '13. who they are cannot be read: nothing carries over',
  JSON.stringify(unread));
  t.check(k.errorCodes.codeOf(unsaid) === 'STS-AGENT-0746' &&
    rowOf(three).state === 'pending' && !rowOf(three).answeredBy,
  '13. and no answer is recorded', JSON.stringify(unsaid));

  // The name with somebody else's subject, and with nobody's.
  for (const sub of [deputy.sub,
    'urn:uuid:00000000-0000-4000-8000-000000000097']) {
    const other = await answers(three, w.owner, { caller: { sub: sub } });
    t.check(k.errorCodes.codeOf(other) === 'STS-AGENT-0499' &&
      rowOf(three).state === 'pending',
    '13. an answer under a name that is not theirs is refused',
    JSON.stringify(other));
  }
  t.check((await answers(three, w.owner)).ok === true &&
    (carried(three) || {}).ok === true,
  '13. and none of it used the answer up: the owner\'s is taken, and ' +
    'carries over');
  // Taking back what was approved goes by who signed in as well, and one
  // that is refused leaves the approval as good as it was.
  const back = await approvals.answer(rowOf(two).id, w.owner.name, false,
    signedIn(deputy));
  t.check(k.errorCodes.codeOf(back) === 'STS-AGENT-0499' &&
    rowOf(two).state === 'approved' &&
    (await settleAs(w, 'assistant', two)).ok === true,
  '13. another person cannot take it back, and it is still spent once',
  JSON.stringify(back));
  const five = transactions.whole('cvw-5', 'read', RESOURCE);
  await approved(t, k, w, five);
  t.check((await approvals.answer(rowOf(five).id, w.owner.name, false,
    signedIn(w.owner))).state === 'cancelled',
  '13. whoever gave it can');
  const four = transactions.whole('cvw-4', 'read', RESOURCE);
  await settleAs(w, 'assistant', four);
  world.must(await approvals.answer(rowOf(four).id, w.owner.name, true, {}),
    'an answer of nobody known');
  refused(carried(four), 'STS-AGENT-1020',
    '13. an answer that does not say who signed in carries nothing');

  // WHILE THE ANSWER IS RECORDED the second approver is renamed, and the
  // owner is given the name they answered under. The answer comes with a
  // standing approval.
  const first = w.owner.name;
  const engine = approvals.deps.standing();
  const claims = approvals.deps.claims;
  const claim = claims.claim;
  let moved = 0;
  claims.claim = async function (opts) {
    const got = await claim.call(claims, opts);
    if (opts.scope === approvals.constructor.ANSWER_SCOPE && !moved) {
      moved += 1;
      await renamed(t, k, operator.dn, second.name, 'cvw-second-now');
      await renamed(t, k, operator.dn, first, second.name);
    }
    return got;
  };
  let raced;
  try {
    raced = await answers(race, second);
  } finally {
    claims.claim = claim;
  }
  t.check(moved === 1 && k.errorCodes.codeOf(raced) === 'STS-AGENT-0499' &&
    rowOf(race).state === 'pending' && !rowOf(race).answeredBy,
  '13. a name given to the owner while the answer is recorded: refused, ' +
    'and nothing is written', JSON.stringify([raced, rowOf(race)]));
  world.must(await approvals.answer(rowOf(race).id, second.name, true,
    signedIn(w.owner)), 'the owner answers it under their name now');
  t.check((carried(race) || {}).ok === true,
    '13. the claim was given back: the owner\'s own answer is taken');

  // A STANDING APPROVAL, given with an answer. The policy is not what is
  // asked here, so it permits every one of them.
  engine.permitted = function () {
    return { days: 7, runs: 3 };
  };
  const lets = async function (id, who) {
    const transaction = await toTheGroup(id);
    const said = world.must(await answers(transaction, who, { standing: {
      days: 7, runs: 3 } }), who.name + ' lets it repeat');
    return said.standing.id;
  };
  const runs = async function (id, standingId) {
    const transaction = transactions.whole(id, 'read', RESOURCE);
    const got = await settleAs(w, 'assistant', transaction);
    t.check(got.ok === true && got.standingId === standingId,
      'fixture: ' + id + ' is a run of it', JSON.stringify(got));
    return transaction;
  };
  const deputys = await lets('cvw-lets-1', deputy);

  // The deputy is renamed, and the owner is given the deputy's old name.
  await renamed(t, k, operator.dn, deputy.name, 'cvw-deputy-now');
  await renamed(t, k, operator.dn, second.name, deputy.name);
  t.equal(approvers.principalOf(w.link), w.owner.sub,
    'fixture: the chain begins with the owner, who has the deputy\'s name');
  refused(carried(one), 'STS-AGENT-1020',
    '13. the owner, given the deputy\'s old name, is not who approved it');
  const spent = await settleAs(w, 'gateway', one);
  t.check(k.errorCodes.codeOf(spent) === 'STS-AGENT-1020' &&
    rowOf(one).state === 'approved',
  '13. nor at the gateway\'s own exchange, which spends nothing',
  JSON.stringify(spent));
  t.check((carried(two) || {}).ok === true,
    '13. the owner\'s own approval still carries over, renamed',
    JSON.stringify(carried(two)));
  refused(carried(await runs('cvw-run-1', deputys)), 'STS-AGENT-1020',
    '13. a run of the standing approval the deputy gave is not the owner\'s');
  engine.deps.store.remove(deputys);
  const owners = await lets('cvw-lets-2', { name: deputy.name,
    sub: w.owner.sub });
  const run = carried(await runs('cvw-run-2', owners));
  t.check(!!run && run.ok === true,
    '13. a run of the one the owner gave is, and carries over',
    JSON.stringify(run));
  engine.deps.store.remove(owners);
  delete engine.permitted;
  world.person(k, first);
  t.check((carried(two) || {}).ok === true,
    '13. and once somebody new has the name they approved it under');

  // The third is deleted, and the owner is given their name.
  world.must(k.ldap.deletePerson(third.dn, { door: 'the test' }),
    'the third is deleted');
  await renamed(t, k, operator.dn, deputy.name, third.name);
  refused(carried(gone), 'STS-AGENT-1020',
    '13. nor is the owner a deleted approver whose name they have');

  // A row that says only a name.
  store.change(rowOf(two).key, function (copy) {
    delete copy.answeredSubject;
    copy.answeredBy = third.name;
  });
  refused(carried(two), 'STS-AGENT-1020',
    '13. a row that keeps only a name is nobody\'s, though the name fits');
  log.debug('Leaving byWhoTheyAre().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  const each = [['carry', onAndOff], ['carry-not', notTheGateway],
    ['carry-other', otherTransactions], ['carry-hold', aHold],
    ['carry-person', anotherPerson],
    ['carry-once', spentOnceAtTodaysSpendPoint],
    ['carry-token', approvedToken],
    ['carry-last', atTheLastCheckpoint],
    ['carry-pay', theExchangeCarriesIt], ['carry-left', leftBehindIsRecorded],
    ['carry-who', byWhoTheyAre]];
  for (const one of each) {
    await world.inRealm(k, one[0], function () {
      return one[1](t, k);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_approval_carry_over',
  describe: 'a person\'s approval for an agent carries over to its gateway ' +
            'registered as an agent, by a realm setting (#3585)',
  run: run
};
