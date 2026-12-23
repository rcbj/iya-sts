// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_approval.js
//
// ===========================================================================
// ONE APPROVAL ON AN RFC 8693 PROJECTION (#3028, section 12).
//
// projectTokenExchange is the real method. hostForClient, the
// projection and the relationship lookup are stubbed. ask and
// redeem are the real methods: the export's own properties are
// shadowed and the saved functions run with the approvals instance
// as this. record and compromise throw if called.
//
// Payment fields are read from the subject token only. A field on
// the exchange body or the actor token is not an approval.
// approval omitted or none stays a plain object and does not ask.
// A webauthn relationship with a password amr is STS-AGENT-0200
// and is not spent. The same approval id asked again still redeems.
// A DN agent that has passed WebAuthn is STS-AGENT-0215, because
// redeem checks the hold with no host, and the approval is not
// spent.
//
// production agentParty does not treat a username as an agent; the
// stub in case 5 only lets the success continuation be observed. A
// DN still ends at 0215 in case 4.
// ===========================================================================

delete process.env.CONFIG_FILE;

const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const approvals = require('../common/agent_approvals');
const policy = require('../common/delegation_policy');

const log = require('bunyan').createLogger({
  name: 'agent_token_approval',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const AGENT = 'cn=exchange-bot,ou=agents,' + BASE;
const PERSON = 'uid=ada,ou=users,' + BASE;
const OTHER = 'uid=bea,ou=users,' + BASE;
const CLIENT = 'exchange-approval-3028';
const HOST = 'exchange-approval-host';
const PAY = 'https://api.example/pay';
const FUTURE = '2099-01-01T00:00:00Z';
const SESSION = 'sid-exchange-3028';
const USERNAME = 'payroll-bot';
const MISMATCH = 'STS-AGENT-0136';
const MISMATCH_TEXT =
  'The approval does not match the transaction.';
const NOT_CALLER =
  'The caller is not the relationship\'s delegator.';
const ASK_CODE = 'STS-AGENT-0135';
const NEEDS_CODE = 'STS-AGENT-0200';
const NEEDS =
  'The approval requires a WebAuthn authentication.';
const NO_HOST = 'STS-AGENT-0215';
const NO_HOST_TEXT = 'Name the agent host.';
const ALREADY = 'That approval was already asked.';
const REL_ACTOR = 'rel-exchange-3028-actor';
const REL_BODY = 'rel-exchange-3028-body';
const REL_OMIT = 'rel-exchange-3028-omit';
const REL_NONE = 'rel-exchange-3028-none';
const REL_OTHER = 'rel-exchange-3028-other';
const REL_PWD = 'rel-exchange-3028-pwd';
const REL_DN = 'rel-exchange-3028-dn';
const REL_PLAIN = 'rel-exchange-3028-plain';
const ID_ACTOR = 'appr-exchange-3028-actor';
const ID_BODY = 'appr-exchange-3028-body';
const ID_OTHER = 'appr-exchange-3028-other';
const ID_PWD = 'appr-exchange-3028-pwd';
const ID_DN = 'appr-exchange-3028-dn';
const ID_PLAIN = 'appr-exchange-3028-plain';

const state = {
  asks: [],
  redeems: [],
  facts: 0,
  record: 0,
  compromise: 0,
  relationship: null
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

function sameList(left, right) {
  log.debug('Entering sameList().');
  let same = Array.isArray(left) && Array.isArray(right) &&
    left.length === right.length;
  let i = 0;
  while (same && i < left.length) {
    if (left[i] !== right[i]) {
      same = false;
    }
    i += 1;
  }
  log.debug('Leaving sameList().');
  return same;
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
  state.facts = 0;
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

function noSecret(body) {
  log.debug('Entering noSecret().');
  const clean = !!body && !owns(body, 'amr') &&
    !owns(body, 'approver') && !owns(body, 'requiredAmr') &&
    !owns(body, 'credential') && !owns(body, 'host') &&
    !owns(body, 'hostId');
  log.debug('Leaving noSecret().');
  return clean;
}

function presented(body, id, rel, agentId) {
  log.debug('Entering presented().');
  const yes = !!body && body.approvalId === id &&
    body.paymentId === ('pay-' + id) && body.amount === '10.00' &&
    body.payee === 'payroll' && body.agentId === agentId &&
    body.relationshipId === rel && body.delegator === PERSON &&
    body.operation === 'read' && body.resource === PAY &&
    !owns(body, 'expiresAt') && !owns(body, 'relationship');
  log.debug('Leaving presented().');
  return yes;
}

function spent(agentId, rel) {
  log.debug('Entering spent().');
  const yes = approvals.matches({
    agentId: agentId,
    relationshipId: rel,
    operation: 'read',
    resource: PAY
  }) === true;
  log.debug('Leaving spent().');
  return yes;
}

function quiet() {
  log.debug('Entering quiet().');
  const yes = state.facts === 0 && state.record === 0 &&
    state.compromise === 0;
  log.debug('Leaving quiet().');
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
    const result = savedRedeem.call(approvals, input, evidence);
    state.redeems.push({
      input: input,
      evidence: evidence,
      args: arguments.length,
      result: result
    });
    return result;
  };
  log.debug('Leaving install().');
}

function snapshot(out) {
  log.debug('Entering snapshot().');
  const redeem = state.redeems[0];
  const text = detail({
    promised: out.promised,
    thrown: out.thrown,
    asks: state.asks.length,
    redeems: state.redeems.length,
    facts: state.facts,
    result: out.result,
    redeemArgs: redeem && redeem.args,
    evidence: redeem && redeem.evidence
  });
  log.debug('Leaving snapshot().');
  return text;
}

async function missingActor(t, server) {
  log.debug('Entering missingActor().');
  useRow({ id: REL_ACTOR, approval: 'webauthn' });
  const body = exchangeOf({
    actorClaims: copyOnto({ sub: AGENT }, pay(ID_ACTOR)),
    top: pay('body-actor')
  });
  const out = await project(server, body);
  t.check(!out.promised && out.thrown === '' &&
    state.asks.length === 0 && state.redeems.length === 0 &&
    quiet() && refused(out.result, MISMATCH, MISMATCH_TEXT),
    '1. payment fields on the body and the actor token are not ' +
      'read, and the subject without them is STS-AGENT-0136',
    snapshot(out));
  log.debug('Leaving missingActor().');
}

async function missingBody(t, server) {
  log.debug('Entering missingBody().');
  useRow({ id: REL_BODY, approval: 'webauthn' });
  const body = exchangeOf({ top: pay(ID_BODY) });
  const out = await project(server, body);
  t.check(!out.promised && out.thrown === '' &&
    state.asks.length === 0 && state.redeems.length === 0 &&
    quiet() && refused(out.result, MISMATCH, MISMATCH_TEXT) &&
    !owns(body.subject, 'approvalId'),
    '2. payment fields on the exchange input, and not on the ' +
      'subject, are still STS-AGENT-0136 and do not ask',
    snapshot(out));
  log.debug('Leaving missingBody().');
}

async function noneOmitted(t, server) {
  log.debug('Entering noneOmitted().');
  useRow({ id: REL_OMIT });
  const out = await project(server, exchangeOf({}));
  t.check(!out.promised && out.thrown === '' &&
    state.asks.length === 0 && state.redeems.length === 0 &&
    state.facts === 1 && state.record === 0 &&
    plainAcceptance(out.result),
    '6. an omitted approval does not ask or redeem, and the ' +
      'result stays a plain object',
    snapshot(out));
  log.debug('Leaving noneOmitted().');
}

async function noneNamed(t, server) {
  log.debug('Entering noneNamed().');
  useRow({ id: REL_NONE, approval: 'none' });
  const out = await project(server, exchangeOf({}));
  t.check(!out.promised && out.thrown === '' &&
    state.asks.length === 0 && state.redeems.length === 0 &&
    state.facts === 1 && plainAcceptance(out.result),
    '6. approval none does not ask or redeem, and the result ' +
      'stays a plain object',
    snapshot(out));
  log.debug('Leaving noneNamed().');
}

async function otherDelegator(t, server) {
  log.debug('Entering otherDelegator().');
  useRow({
    id: REL_OTHER,
    approval: 'webauthn',
    delegator: OTHER
  });
  const body = exchangeOf({
    subject: paidSubject(ID_OTHER, {})
  });
  const out = await project(server, body);
  t.check(!out.promised && out.thrown === '' &&
    state.asks.length === 1 && state.redeems.length === 0 &&
    quiet() && refused(out.result, ASK_CODE, NOT_CALLER),
    '7. a subject who is not the delegator is refused and not ' +
      'redeemed',
    snapshot(out));
  log.debug('Leaving otherDelegator().');
}

function redeemEvidence(call, amr) {
  log.debug('Entering redeemEvidence().');
  const evidence = call && call.evidence;
  const yes = !!(call && call.args === 2 && evidence &&
    evidence.approver === PERSON && sameList(evidence.amr, amr) &&
    owns(evidence, 'credential'));
  log.debug('Leaving redeemEvidence().');
  return yes;
}

async function passwordAmr(t, server) {
  log.debug('Entering passwordAmr().');
  useRow({ id: REL_PWD, approval: 'webauthn' });
  const body = exchangeOf({
    subject: paidSubject(ID_PWD, { amr: ['pwd'] }),
    top: { amr: ['webauthn'] }
  });
  const out = await project(server, body);
  const asked = state.asks[0] && state.asks[0].input;
  const call = state.redeems[0];
  const askedOk = !!(asked && asked.requiredAmr === 'webauthn' &&
    asked.expiresAt === FUTURE && asked.agentId === AGENT &&
    asked.delegator === PERSON && asked.relationship &&
    asked.relationship.delegator === PERSON &&
    asked.relationship.delegate === AGENT &&
    state.asks[0].result && state.asks[0].result.ok === true);
  t.check(out.promised && out.thrown === '' &&
    state.asks.length === 1 && state.redeems.length === 1 &&
    askedOk && presented(call && call.input, ID_PWD, REL_PWD,
      AGENT) && noSecret(call && call.input) &&
    redeemEvidence(call, ['pwd']) &&
    call.evidence.credential === undefined &&
    quiet() && refused(out.result, NEEDS_CODE, NEEDS) &&
    !spent(AGENT, REL_PWD) && body.amr[0] === 'webauthn' &&
    body.subject.amr[0] === 'pwd',
    '3. a password amr is STS-AGENT-0200, the decoy amr is not ' +
      'the authentication, and the approval is not spent',
    snapshot(out));
  log.debug('Leaving passwordAmr().');
}

async function alreadyAsked(t, server) {
  log.debug('Entering alreadyAsked().');
  useRow({ id: REL_PWD, approval: 'webauthn' });
  const body = exchangeOf({
    subject: paidSubject(ID_PWD, { amr: ['pwd'] }),
    top: { amr: ['webauthn'] }
  });
  const out = await project(server, body);
  const asked = state.asks[0] && state.asks[0].result;
  const sentence = asked && asked.errors && asked.errors[0];
  const call = state.redeems[0];
  t.check(out.promised && out.thrown === '' &&
    state.asks.length === 1 && sentence === ALREADY &&
    state.redeems.length === 1 &&
    presented(call && call.input, ID_PWD, REL_PWD, AGENT) &&
    noSecret(call && call.input) &&
    redeemEvidence(call, ['pwd']) &&
    quiet() && refused(out.result, NEEDS_CODE, NEEDS) &&
    !spent(AGENT, REL_PWD),
    '8. an approval already asked is still redeemed, stays the ' +
      'WebAuthn refusal, and is not spent',
    snapshot(out));
  log.debug('Leaving alreadyAsked().');
}

async function webauthnDn(t, server) {
  log.debug('Entering webauthnDn().');
  useRow({ id: REL_DN, approval: 'webauthn' });
  const credential = {
    kind: 'oauth-client',
    clientId: CLIENT
  };
  const body = exchangeOf({
    subject: paidSubject(ID_DN, {
      amr: ['webauthn'],
      credential: credential
    })
  });
  const out = await project(server, body);
  const call = state.redeems[0];
  const seen = call && call.evidence && call.evidence.credential;
  t.check(out.promised && out.thrown === '' &&
    state.asks.length === 1 && state.redeems.length === 1 &&
    presented(call && call.input, ID_DN, REL_DN, AGENT) &&
    noSecret(call && call.input) &&
    redeemEvidence(call, ['webauthn']) &&
    seen && seen.kind === 'oauth-client' &&
    seen.clientId === CLIENT &&
    quiet() && refused(out.result, NO_HOST, NO_HOST_TEXT) &&
    !spent(AGENT, REL_DN),
    '4. WebAuthn on an agent DN is STS-AGENT-0215, the ' +
      'credential was passed, and the approval is not spent',
    snapshot(out));
  log.debug('Leaving webauthnDn().');
}

// production agentParty does not treat a username as an agent; this
// stub only lets the success continuation be observed. A DN still
// ends at 0215 in case 4.
async function plainName(t, server) {
  log.debug('Entering plainName().');
  const saved = policy.agentParty;
  policy.agentParty = function (text) {
    if (text === USERNAME) {
      return true;
    }
    return saved.call(policy, text);
  };
  let failed = null;
  try {
    useRow({
      id: REL_PLAIN,
      approval: 'webauthn',
      delegate: USERNAME
    });
    const body = exchangeOf({
      subject: paidSubject(ID_PLAIN, { amr: ['webauthn'] }),
      actorClaims: { sub: USERNAME }
    });
    const out = await project(server, body);
    const asked = state.asks[0] && state.asks[0].input;
    const call = state.redeems[0];
    const continued = !!(asked && asked.agentId === USERNAME &&
      asked.requiredAmr === 'webauthn' &&
      state.asks[0].result && state.asks[0].result.ok === true &&
      presented(call && call.input, ID_PLAIN, REL_PLAIN,
        USERNAME) && noSecret(call && call.input) &&
      redeemEvidence(call, ['webauthn']));
    t.check(out.promised && out.thrown === '' &&
      state.asks.length === 1 && state.redeems.length === 1 &&
      continued && state.facts === 1 && state.record === 0 &&
      state.compromise === 0 &&
      plainAcceptance(out.result) &&
      out.result.code !== MISMATCH &&
      spent(USERNAME, REL_PLAIN),
      '5. a username agent, under the stub, asks and redeems, ' +
        'then the facts acceptance is not an approval mismatch',
      snapshot(out));
  } catch (e) {
    log.debug('Caught in plainName(): ' + ((e && e.message) || e));
    failed = e;
  } finally {
    policy.agentParty = saved;
  }
  log.debug('Leaving plainName().');
  if (failed) {
    throw failed;
  }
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
      typeof approvals.redeem === 'function',
      'fixture: projectTokenExchange is on the instance, and the ' +
        'host stub returns the one host',
      typeof server.projectTokenExchange);
    await missingActor(t, server);
    await missingBody(t, server);
    await noneOmitted(t, server);
    await noneNamed(t, server);
    await otherDelegator(t, server);
    await passwordAmr(t, server);
    await alreadyAsked(t, server);
    await webauthnDn(t, server);
    await plainName(t, server);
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
    policy.agentParty === saved.agentParty,
    'the host, the projection, the facts, the relationship, the ' +
      'approval methods and agentParty are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_approval',
  describe: 'OAuth token exchange redeems one approval from the ' +
    'subject token, and a missing approval issues nothing (#3028)',
  run: run
};
