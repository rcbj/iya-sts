// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_approval.js
//
// ===========================================================================
// WHAT AN RFC 8693 EXCHANGE HANDS TO THE APPROVAL (#3028, section 12).
//
// projectTokenExchange and the approval engine are the real ones. The
// register, the host, the projection, the risk facts and the directory are
// stubs, so that this file is about the seam between the two.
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

const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const renewal = require('../oauth-oidc/agent_renewal');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const agents = require('../common/agents');
const policy = require('../common/delegation_policy');
const approvals = require('../common/agent_approvals');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_token_approval',
  level: process.env.LOG_LEVEL || 'info' });

const TYPE = 'urn:ietf:params:oauth:token-type:';
const AGENT = 'urn:uuid:33333333-3333-4333-8333-333333333333';
const PERSON = 'uid=ada,ou=users,dc=example,dc=com';
const PAY = 'https://api.example/pay';
const DETAIL = { type: 'agent_transaction', transaction_id: 'inv-9',
                 actions: ['pay'], identifier: PAY,
                 payee: 'Acme Ltd', amount: '10.00', currency: 'USD' };

const state = { approval: 'ciba', facts: 'LOW', held: null, ended: null };

function stub(object, name, fn, undo) {
  log.debug('Entering stub(). ' + name);
  const had = Object.prototype.hasOwnProperty.call(object, name);
  const was = object[name];
  object[name] = fn;
  undo.push(function () {
    if (had) {
      object[name] = was;
    } else {
      delete object[name];
    }
  });
  log.debug('Leaving stub().');
}

function install(undo) {
  log.debug('Entering install().');
  const relationship = function () {
    return { id: 'rel-token-approval', delegator: PERSON, delegate: AGENT,
             status: 'active', approval: state.approval,
             expiresAt: '2099-01-01T00:00:00Z' };
  };
  stub(hosts, 'hostForClient', function () {
    return 'host-1';
  }, undo);
  stub(agents, 'agentForOauthClient', function () {
    return { ok: true, agentId: '' };
  }, undo);
  stub(policy, 'agentParty', function (text) {
    return text === AGENT;
  }, undo);
  stub(delegations, 'live', function () {
    return { ok: true, relationship: relationship() };
  }, undo);
  stub(exchange, 'evaluate', function () {
    return { ok: true, applies: true, scopes: ['pay'], audiences: [PAY],
             resources: [PAY], operations: [], sessionId: 'session-9',
             relationshipId: 'rel-token-approval' };
  }, undo);
  stub(facts, 'evaluate', function () {
    return state.facts ? { ok: true, level: state.facts }
      : errorCodes.mark({ ok: false, errors: ['No risk.'] },
                        'STS-AGENT-0153');
  }, undo);
  stub(renewal, 'root', function () {
    return PERSON;
  }, undo);
  stub(renewal, 'hold', function () {
    return state.held;
  }, undo);
  stub(renewal, 'ended', function () {
    return state.ended;
  }, undo);
  stub(approvals.deps, 'approvers', {
    of: function () {
      return { person: 'ada', group: '' };
    },
    available: function () {
      return true;
    }
  }, undo);
  stub(approvals.deps, 'ended', function () {
    return null;
  }, undo);
  stub(approvals.deps, 'covers', function (id, operation, resource) {
    return id === 'rel-token-approval' && operation === 'pay' &&
      resource === PAY;
  }, undo);
  log.debug('Leaving install().');
}

function ask(server, over) {
  log.debug('Entering ask().');
  const body = Object.assign({
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: 'token-approval-client', subject: { sub: PERSON },
    actorClaims: { sub: AGENT }, scope: 'pay read', audiences: [PAY],
    resources: [PAY], details: [DETAIL]
  }, over || {});
  log.debug('Leaving ask().');
  return Promise.resolve(server.projectTokenExchange(body));
}

function says(t, result, error, code, what) {
  log.debug('Entering says().');
  t.check(!!result && result.refused === true && result.code === code &&
    (result.error || 'invalid_request') === error, what,
  JSON.stringify(result));
  log.debug('Leaving says().');
}

async function cases(t, server) {
  log.debug('Entering cases().');
  says(t, await ask(server, { details: null, subject: { sub: PERSON,
    approvalId: 'a', transactionId: 'inv-9', payee: 'Acme Ltd',
    amount: '10.00', currency: 'USD', amr: ['webauthn'],
    standingApprovalId: 'b' } }), 'invalid_request', 'STS-AGENT-0490',
  'A. claims of the subject token are no transaction and no approval');
  says(t, await ask(server, { details: [DETAIL, { type: 'other' }] }),
    'invalid_request', 'STS-AGENT-0490',
    'D. another detail beside the transaction is refused');
  for (const type of ['wag', 'id-jag', 'refresh_token']) {
    says(t, await ask(server, { tokenType: TYPE + type }),
      'invalid_request', 'STS-AGENT-0490',
      'D. a ' + type + ' cannot carry it, and nobody is asked');
  }
  state.facts = '';
  says(t, await ask(server), 'invalid_request', 'STS-AGENT-0153',
    'C. a risk that cannot be read is refused first');
  state.facts = 'LOW';
  says(t, await ask(server, { details: [Object.assign({}, DETAIL,
    { actions: ['close_account'] })] }), 'invalid_authorization_details',
  'STS-AGENT-0505', 'C. so is an operation outside the delegation');
  t.equal(approvals.waitingFor('ada').length, 0,
    'C. and nobody was asked in vain');
  says(t, await ask(server, { tokenType: TYPE + 'access_token' }),
    'authorization_pending', 'STS-AGENT-0492', 'A. the detail is asked for');
  const row = approvals.waitingFor('ada')[0];
  t.check(row && row.agentId === AGENT && row.sessionId === 'session-9' &&
    row.scopes.join() === 'pay' && row.audiences.join() === PAY &&
    row.transactionId === 'inv-9' && row.payee === 'Acme Ltd' &&
    row.amount === '10.00' && row.currency === 'USD' &&
    row.risk === 'LOW' && row.subject === PERSON,
  'B. the person sees what the token would carry', JSON.stringify(row));
  await approvals.answer(row.id, 'ada', true, {});
  state.ended = 'STS-AGENT-0395';
  says(t, await ask(server), 'invalid_request', 'STS-AGENT-0395',
    'C. a delegation that ended since spends nothing');
  state.ended = null;
  state.held = errorCodes.mark({ ok: false, errors: ['Held.'] },
    'STS-AGENT-0216');
  says(t, await ask(server), 'invalid_request', 'STS-AGENT-0216',
    'C. nor does a held agent');
  state.held = null;
  const got = await ask(server);
  t.check(got.refused === false && got.approved === true &&
    got.renewable === false && got.scope === 'pay' &&
    got.operations.join() === 'pay', 'B. approved, it is ' +
    'issued once, with no refresh token', JSON.stringify(got));
  says(t, await ask(server), 'invalid_grant', 'STS-AGENT-0495',
    'B. and not twice');
  state.approval = 'none';
  const plain = await ask(server, { details: null });
  t.check(plain.refused === false && plain.approved === undefined &&
    server.withoutStrayTransaction(plain, null) === plain,
  'D. a delegation that needs no approval asks for none');
  t.equal(server.withoutStrayTransaction(plain, [DETAIL]).code,
    'STS-AGENT-0490', 'D. and its token cannot claim one');
  t.equal(server.withoutStrayTransaction({ skip: true }, [DETAIL]).code,
    'STS-AGENT-0490', 'D. nor can one with no agent at all');
  t.equal(server.withoutStrayTransaction(got, [DETAIL]), got,
    'D. the approved one carries it');
  log.debug('Leaving cases().');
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
  const undo = [];
  const server = new oauth2.OAuth2Server(
    oauth2.OAuth2Server.defaultDeps());
  try {
    install(undo);
    await cases(t, server);
    parsing(t, server);
  } finally {
    undo.reverse().forEach(function (one) {
      one();
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_approval',
  describe: 'a token exchange asks for the transaction its request names, ' +
            'and spends the approval last (#3028)',
  run: run
};
