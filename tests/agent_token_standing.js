// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_standing.js
//
// ===========================================================================
// A STANDING APPROVAL ON AN RFC 8693 PROJECTION (#3028, section 13).
//
// projectTokenExchange is the real method. hostForClient, the
// projection and the relationship lookup are stubbed. standing.run
// is shadowed only here. ask and redeem are the real methods, with
// redeem forced to { ok: true } only while a case sets redeemOk, so
// the facts acceptance after a DN redeem can be observed. record and
// compromise throw if called.
//
// The standing id is the subject token's standingApprovalId. A
// field on the exchange body is not one. approval none with no id
// stays a plain object and does not call run. A counted run asks
// nothing. A run outside the stored limits asks one transaction
// even when the relationship's approval is none; without the four
// payment fields that ask is the unmatched refusal. Any other
// standing sentence is not issued and does not ask. chosenBy on
// the subject is not passed.
// ===========================================================================

delete process.env.CONFIG_FILE;

const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const approvals = require('../common/agent_approvals');
const standing = require('../common/agent_standing');
const policy = require('../common/delegation_policy');

const log = require('bunyan').createLogger({
  name: 'agent_token_standing',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const AGENT = 'cn=exchange-bot,ou=agents,' + BASE;
const PERSON = 'uid=ada,ou=users,' + BASE;
const CLIENT = 'exchange-standing-3028';
const HOST = 'exchange-standing-host';
const PAY = 'https://api.example/pay';
const FUTURE = '2099-01-01T00:00:00Z';
const SESSION = 'sid-standing-3028';
const MISMATCH = 'STS-AGENT-0136';
const MISMATCH_TEXT =
  'The approval does not match the transaction.';
const OUTSIDE = 'That run is past the run limit. ' +
  'A one-transaction approval is required.';
const OFF = 'Standing approval is off.';
const REVOKED = 'The standing approval was revoked.';
const REL_NONE = 'rel-standing-3028-none';
const REL_RUN = 'rel-standing-3028-run';
const REL_OUT = 'rel-standing-3028-out';
const REL_MISS = 'rel-standing-3028-miss';
const REL_OFF = 'rel-standing-3028-off';
const REL_REV = 'rel-standing-3028-rev';
const REL_CHOSE = 'rel-standing-3028-chose';
const STAND_RUN = 'stand-exchange-3028-run';
const STAND_OUT = 'stand-exchange-3028-out';
const STAND_MISS = 'stand-exchange-3028-miss';
const STAND_OFF = 'stand-exchange-3028-off';
const STAND_REV = 'stand-exchange-3028-rev';
const STAND_CHOSE = 'stand-exchange-3028-chose';
const ID_OUT = 'appr-exchange-3028-out';
const CHOSE = 'not-the-subject';

const state = {
  asks: [],
  redeems: [],
  runs: [],
  facts: 0,
  record: 0,
  compromise: 0,
  relationship: null,
  nextRun: null,
  redeemOk: false
};

function detail(value) {
  log.debug('Entering detail().');
  const text = JSON.stringify(value);
  log.debug('Leaving detail().');
  return text;
}

function owns(obj, name) {
  log.debug('Entering owns().');
  const present = !!(obj &&
    Object.prototype.hasOwnProperty.call(obj, name));
  log.debug('Leaving owns().');
  return present;
}

function isPromise(value) {
  log.debug('Entering isPromise().');
  const yes = !!(value && typeof value.then === 'function');
  log.debug('Leaving isPromise().');
  return yes;
}

function pay(id) {
  log.debug('Entering pay().');
  const fields = {
    approvalId: id,
    paymentId: 'pay-' + id,
    amount: '10.00',
    payee: 'payroll'
  };
  log.debug('Leaving pay().');
  return fields;
}

function rowOf(spec) {
  log.debug('Entering rowOf().');
  const asked = spec || {};
  const row = {
    id: asked.id,
    delegator: asked.delegator || PERSON,
    delegate: asked.delegate || AGENT,
    status: 'active',
    expiresAt: FUTURE
  };
  if (asked.approval) {
    row.approval = asked.approval;
  }
  log.debug('Leaving rowOf().');
  return row;
}

function useRow(spec) {
  log.debug('Entering useRow().');
  state.relationship = rowOf(spec);
  state.asks.length = 0;
  state.redeems.length = 0;
  state.runs.length = 0;
  state.facts = 0;
  state.nextRun = null;
  state.redeemOk = false;
  log.debug('Leaving useRow().');
}

function copyOnto(target, extra) {
  log.debug('Entering copyOnto().');
  const add = extra || {};
  Object.keys(add).forEach(function (key) {
    target[key] = add[key];
  });
  log.debug('Leaving copyOnto().');
  return target;
}

function paidSubject(id, extra) {
  log.debug('Entering paidSubject().');
  const subject = pay(id);
  subject.sub = PERSON;
  subject.username = '';
  subject.sid = SESSION;
  const out = copyOnto(subject, extra);
  log.debug('Leaving paidSubject().');
  return out;
}

function exchangeOf(spec) {
  log.debug('Entering exchangeOf().');
  const asked = spec || {};
  const subject = {
    sub: PERSON,
    username: '',
    sid: SESSION
  };
  copyOnto(subject, asked.subject);
  const body = {
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: CLIENT,
    subject: subject,
    actorClaims: asked.actorClaims || { sub: AGENT },
    scope: 'read wider',
    audiences: [PAY],
    resources: ['payroll']
  };
  const out = copyOnto(body, asked.top);
  log.debug('Leaving exchangeOf().');
  return out;
}

function serverOf() {
  log.debug('Entering serverOf().');
  const server = new oauth2.OAuth2Server(
    oauth2.OAuth2Server.defaultDeps());
  log.debug('Leaving serverOf().');
  return server;
}

async function project(server, body) {
  log.debug('Entering project().');
  const raw = server.projectTokenExchange(body);
  const promised = isPromise(raw);
  let thrown = '';
  let result = null;
  try {
    result = await raw;
  } catch (e) {
    log.debug('Caught in project(): ' + ((e && e.message) || e));
    thrown = (e && e.message) || String(e);
  }
  log.debug('Leaving project().');
  return { thrown: thrown, result: result, promised: promised };
}

function refused(obj, code, sentence) {
  log.debug('Entering refused().');
  const yes = !!(obj && obj.skip === false && obj.refused === true &&
    obj.code === code && obj.sentence === sentence);
  log.debug('Leaving refused().');
  return yes;
}

function plainAcceptance(obj) {
  log.debug('Entering plainAcceptance().');
  const yes = !!(obj && obj.skip === false && obj.refused !== true &&
    obj.scope === 'read' && obj.code !== MISMATCH &&
    !isPromise(obj));
  log.debug('Leaving plainAcceptance().');
  return yes;
}

function runCall(call, id, rel, withPay) {
  log.debug('Entering runCall().');
  const body = call && call.body;
  const actor = call && call.actor;
  let yes = !!body && body.approvalId === id &&
    body.agentId === AGENT && body.relationshipId === rel &&
    body.operation === 'read' && body.resource === PAY &&
    !owns(body, 'chosenBy') && !owns(body, 'host') &&
    !owns(body, 'hostId') && !owns(body, 'session') &&
    !owns(body, 'sessionId') && !owns(body, 'paymentId') &&
    !owns(body, 'credential') && !owns(body, 'amr') &&
    !owns(body, 'approver') && !owns(body, 'expiresAt') &&
    !owns(body, 'role') && !!actor && actor.name === PERSON &&
    !owns(actor, 'role') && !owns(actor, 'chosenBy') &&
    Object.keys(actor).length === 1;
  if (yes && withPay) {
    yes = body.amount === '10.00' && body.payee === 'payroll';
  }
  if (yes && !withPay) {
    yes = !owns(body, 'amount') && !owns(body, 'payee');
  }
  log.debug('Leaving runCall().');
  return yes;
}

function askedPay(input, id, rel) {
  log.debug('Entering askedPay().');
  const yes = !!input && input.approvalId === id &&
    input.paymentId === ('pay-' + id) && input.amount === '10.00' &&
    input.payee === 'payroll' && input.agentId === AGENT &&
    input.relationshipId === rel && input.delegator === PERSON &&
    input.operation === 'read' && input.resource === PAY &&
    input.expiresAt === FUTURE && !owns(input, 'host') &&
    !owns(input, 'hostId') && !owns(input, 'chosenBy');
  log.debug('Leaving askedPay().');
  return yes;
}

function capture() {
  log.debug('Entering capture().');
  const saved = {
    hostForClient: hosts.hostForClient,
    evaluate: exchange.evaluate,
    factsEvaluate: facts.evaluate,
    record: facts.record,
    compromise: facts.compromise,
    live: delegations.live,
    ask: approvals.ask,
    redeem: approvals.redeem,
    run: standing.run,
    runOwn: Object.prototype.hasOwnProperty.call(standing, 'run'),
    agentParty: policy.agentParty
  };
  log.debug('Leaving capture().');
  return saved;
}

function restore(saved) {
  log.debug('Entering restore().');
  hosts.hostForClient = saved.hostForClient;
  exchange.evaluate = saved.evaluate;
  facts.evaluate = saved.factsEvaluate;
  facts.record = saved.record;
  facts.compromise = saved.compromise;
  delegations.live = saved.live;
  delete approvals.ask;
  delete approvals.redeem;
  if (saved.runOwn) {
    standing.run = saved.run;
  } else {
    delete standing.run;
  }
  policy.agentParty = saved.agentParty;
  log.debug('Leaving restore().');
}

function install() {
  log.debug('Entering install().');
  hosts.hostForClient = function () {
    return HOST;
  };
  exchange.evaluate = function () {
    const rel = state.relationship;
    return {
      ok: true,
      applies: true,
      scopes: ['read'],
      audiences: [PAY],
      resources: ['payroll'],
      operations: ['use'],
      situation: 'agent-for-person',
      subject: 'urn:sts:subject:ada',
      actor: 'urn:sts:actor:bot',
      relationshipId: rel && rel.id
    };
  };
  delegations.live = function () {
    return { ok: true, relationship: state.relationship };
  };
  facts.evaluate = function () {
    state.facts += 1;
    return { ok: true, level: 'LOW' };
  };
  facts.record = function () {
    state.record += 1;
    throw new Error('record');
  };
  facts.compromise = function () {
    state.compromise += 1;
    throw new Error('compromise');
  };
  const savedAsk = approvals.ask;
  const savedRedeem = approvals.redeem;
  approvals.ask = function (input) {
    const result = savedAsk.call(approvals, input);
    state.asks.push({ input: input, result: result });
    return result;
  };
  approvals.redeem = function (input, evidence) {
    const call = {
      input: input,
      evidence: evidence,
      args: arguments.length
    };
    let result = null;
    if (state.redeemOk === true) {
      result = { ok: true };
    } else {
      result = savedRedeem.call(approvals, input, evidence);
    }
    call.result = result;
    state.redeems.push(call);
    return result;
  };
  standing.run = function (actor, body) {
    state.runs.push({ actor: actor, body: body });
    return state.nextRun;
  };
  log.debug('Leaving install().');
}

function snapshot(out) {
  log.debug('Entering snapshot().');
  const call = state.runs[0];
  const asked = state.asks[0];
  const askErrors = asked && asked.result && asked.result.errors;
  const text = detail({
    promised: out.promised,
    thrown: out.thrown,
    runs: state.runs.length,
    asks: state.asks.length,
    redeems: state.redeems.length,
    facts: state.facts,
    result: out.result,
    actor: call && call.actor,
    body: call && call.body,
    askOk: asked && asked.result && asked.result.ok,
    askSentence: askErrors && askErrors[0]
  });
  log.debug('Leaving snapshot().');
  return text;
}

function runRestored(saved) {
  log.debug('Entering runRestored().');
  const own = Object.prototype.hasOwnProperty.call(standing, 'run');
  let yes = standing.run === saved.run;
  if (yes && saved.runOwn) {
    yes = own === true;
  }
  if (yes && !saved.runOwn) {
    yes = own === false;
  }
  log.debug('Leaving runRestored().');
  return yes;
}

async function nonePlain(t, server) {
  log.debug('Entering nonePlain().');
  useRow({ id: REL_NONE, approval: 'none' });
  const body = exchangeOf({
    top: { standingApprovalId: 'body-stand' }
  });
  const out = await project(server, body);
  t.check(!out.promised && out.thrown === '' &&
    state.runs.length === 0 && state.asks.length === 0 &&
    state.redeems.length === 0 && state.facts === 1 &&
    state.record === 0 && plainAcceptance(out.result) &&
    !owns(body.subject, 'standingApprovalId') &&
    body.standingApprovalId === 'body-stand',
    '1. no standingApprovalId on the subject, approval none, ' +
      'stays a plain object and does not call standing.run',
    snapshot(out));
  log.debug('Leaving nonePlain().');
}

async function countedRun(t, server) {
  log.debug('Entering countedRun().');
  useRow({ id: REL_RUN, approval: 'none' });
  state.nextRun = { ok: true, run: 2 };
  const body = exchangeOf({
    subject: {
      standingApprovalId: STAND_RUN,
      hostId: 'subject-host'
    },
    top: {
      hostId: 'input-host',
      standingApprovalId: 'body-stand'
    }
  });
  const first = await project(server, body);
  const second = await project(server, body);
  const call0 = state.runs[0];
  const call1 = state.runs[1];
  t.check(first.promised && second.promised &&
    first.thrown === '' && second.thrown === '' &&
    state.runs.length === 2 && state.asks.length === 0 &&
    state.redeems.length === 0 && state.facts === 2 &&
    state.record === 0 && state.compromise === 0 &&
    runCall(call0, STAND_RUN, REL_RUN, false) &&
    runCall(call1, STAND_RUN, REL_RUN, false) &&
    plainAcceptance(first.result) &&
    plainAcceptance(second.result) &&
    body.standingApprovalId === 'body-stand' &&
    body.subject.standingApprovalId === STAND_RUN,
    '2. a counted standing run is a promise, asks nothing, and ' +
      'a second exchange calls run again',
    snapshot(second));
  log.debug('Leaving countedRun().');
}

async function outsideAsks(t, server) {
  log.debug('Entering outsideAsks().');
  useRow({ id: REL_OUT, approval: 'none' });
  state.nextRun = { ok: false, errors: [OUTSIDE] };
  state.redeemOk = true;
  const body = exchangeOf({
    subject: paidSubject(ID_OUT, {
      standingApprovalId: STAND_OUT
    })
  });
  const out = await project(server, body);
  const asked = state.asks[0];
  const redeemed = state.redeems[0];
  const askedOk = !!(asked && asked.result &&
    asked.result.ok === true &&
    askedPay(asked.input, ID_OUT, REL_OUT));
  const redeemedOk = !!(redeemed && redeemed.result &&
    redeemed.result.ok === true);
  t.check(out.promised && out.thrown === '' &&
    state.runs.length === 1 && state.asks.length === 1 &&
    state.redeems.length === 1 && askedOk && redeemedOk &&
    runCall(state.runs[0], STAND_OUT, REL_OUT, true) &&
    state.facts === 1 && state.record === 0 &&
    plainAcceptance(out.result),
    '3. a run outside the standing limits asks and redeems one ' +
      'transaction when the subject carries the payment',
    snapshot(out));
  log.debug('Leaving outsideAsks().');
}

async function outsideMissing(t, server) {
  log.debug('Entering outsideMissing().');
  useRow({ id: REL_MISS, approval: 'none' });
  state.nextRun = { ok: false, errors: [OUTSIDE] };
  const body = exchangeOf({
    subject: { standingApprovalId: STAND_MISS }
  });
  const out = await project(server, body);
  t.check(out.promised && out.thrown === '' &&
    state.runs.length === 1 && state.asks.length === 0 &&
    state.redeems.length === 0 && state.facts === 0 &&
    runCall(state.runs[0], STAND_MISS, REL_MISS, false) &&
    refused(out.result, MISMATCH, MISMATCH_TEXT) &&
    !owns(body.subject, 'approvalId') &&
    !owns(body.subject, 'paymentId') &&
    !owns(body.subject, 'amount') && !owns(body.subject, 'payee'),
    '4. a run outside the standing limits with no payment is ' +
      'STS-AGENT-0136 and asks nothing',
    snapshot(out));
  log.debug('Leaving outsideMissing().');
}

async function standingOff(t, server) {
  log.debug('Entering standingOff().');
  useRow({ id: REL_OFF, approval: 'none' });
  state.nextRun = { ok: false, errors: [OFF] };
  const body = exchangeOf({
    subject: { standingApprovalId: STAND_OFF }
  });
  const out = await project(server, body);
  t.check(out.promised && out.thrown === '' &&
    state.runs.length === 1 && state.asks.length === 0 &&
    state.redeems.length === 0 && state.facts === 0 &&
    refused(out.result, MISMATCH, OFF) &&
    out.result.sentence !== MISMATCH_TEXT,
    '5. standing approval off is that sentence and is not issued',
    snapshot(out));
  log.debug('Leaving standingOff().');
}

async function standingRevoked(t, server) {
  log.debug('Entering standingRevoked().');
  useRow({ id: REL_REV, approval: 'none' });
  state.nextRun = { ok: false, errors: [REVOKED] };
  const body = exchangeOf({
    subject: { standingApprovalId: STAND_REV }
  });
  const out = await project(server, body);
  t.check(out.promised && out.thrown === '' &&
    state.runs.length === 1 && state.asks.length === 0 &&
    state.redeems.length === 0 && state.facts === 0 &&
    refused(out.result, MISMATCH, REVOKED),
    '6. a revoked standing approval is that sentence and is not ' +
      'issued',
    snapshot(out));
  log.debug('Leaving standingRevoked().');
}

async function chosenIgnored(t, server) {
  log.debug('Entering chosenIgnored().');
  useRow({ id: REL_CHOSE, approval: 'none' });
  state.nextRun = { ok: true, run: 1 };
  const body = exchangeOf({
    subject: {
      standingApprovalId: STAND_CHOSE,
      chosenBy: CHOSE
    },
    top: { chosenBy: 'body-chose' }
  });
  const out = await project(server, body);
  const call = state.runs[0];
  t.check(out.promised && out.thrown === '' &&
    state.runs.length === 1 && state.asks.length === 0 &&
    state.redeems.length === 0 && state.facts === 1 &&
    runCall(call, STAND_CHOSE, REL_CHOSE, false) &&
    body.subject.chosenBy === CHOSE &&
    call.actor.name !== CHOSE &&
    plainAcceptance(out.result),
    '7. a chosenBy on the subject is not passed to standing.run',
    snapshot(out));
  log.debug('Leaving chosenIgnored().');
}

async function run(t) {
  log.debug('Entering run().');
  const saved = capture();
  const server = serverOf();
  try {
    install();
    t.check(typeof server.projectTokenExchange === 'function' &&
      hosts.hostForClient() === HOST &&
      typeof approvals.ask === 'function' &&
      typeof approvals.redeem === 'function' &&
      typeof standing.run === 'function',
      'fixture: projectTokenExchange is on the instance, and the ' +
        'host stub returns the one host',
      typeof server.projectTokenExchange);
    await nonePlain(t, server);
    await countedRun(t, server);
    await outsideAsks(t, server);
    await outsideMissing(t, server);
    await standingOff(t, server);
    await standingRevoked(t, server);
    await chosenIgnored(t, server);
    t.check(state.record === 0 && state.compromise === 0,
      'record and compromise are not called',
      state.record + ' ' + state.compromise);
  } finally {
    restore(saved);
  }
  t.check(hosts.hostForClient === saved.hostForClient &&
    exchange.evaluate === saved.evaluate &&
    facts.evaluate === saved.factsEvaluate &&
    facts.record === saved.record &&
    facts.compromise === saved.compromise &&
    delegations.live === saved.live &&
    approvals.ask === saved.ask &&
    approvals.redeem === saved.redeem &&
    policy.agentParty === saved.agentParty &&
    runRestored(saved),
    'the host, the projection, the facts, the relationship, the ' +
      'approval methods, standing.run and agentParty are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_standing',
  describe: 'OAuth token exchange counts a standing approval from ' +
    'the subject token, and a run outside its limits asks once ' +
    '(#3028)',
  run: run
};
