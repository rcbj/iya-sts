// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_approval.js
//
// ===========================================================================
// AUTHZEN AND ONE STORED APPROVAL (#3028, section 12).
//
// decideAgent, called the way the hold test calls it. A relationship
// whose approval is ciba is denied before redeem, and that denial
// spends nothing. A redeem that omits the operation the ask named is
// a mismatch and is not copied from the row. A redeem of the same
// operation and resource that the hold refuses is not a redeemed
// approval, and the decision stays the mismatch. One redeem is then
// run with the hold answering ok, because this process has no
// accepted host to name, and that redeem spends. After it, the
// decision is asked by a caller whose client is on one host, so the
// PDP is asked. This subject's cn is not a uuid, so that answer is
// the missing session, not the host refusal. Redeem is not called
// by the decision. A second redeem is already spent. A write the
// relationship allows is not that approval. A relationship stored
// as none does not call redeem, and it is not the host refusal. A
// username, a client id and urn:sts:client: are not an agent,
// whichever subject type the question carries.
// ===========================================================================

delete process.env.CONFIG_FILE;

const delegations = require('../common/agent_delegations');
const approvals = require('../common/agent_approvals');
const holds = require('../common/agent_holds');
const hosts = require('../common/agent_hosts');
const claims = require('../cluster/cluster_claims');
const authzen = require('../authzen/authzen');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_authzen_approval',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'uid=appr3028-alice,ou=users,' + BASE;
const SPONSOR = 'uid=appr3028-bob,ou=users,' + BASE;
const AGENT = 'cn=appr3028-bot,ou=agents,' + BASE;
const PLAIN = 'cn=appr3028-plain,ou=agents,' + BASE;
const CLIENT = 'appr3028-client';
const CLIENT_URN = 'urn:sts:client:' + CLIENT;
const USERNAME = 'appr3028-alice';
const PAY = 'https://payroll.example/api';
const FUTURE = '2099-01-01T00:00:00Z';
const READ = 'payroll.read';
const NAME_HOST = 'Name the agent host.';
const NO_HOST = 'STS-AGENT-0215';
const NAME_SESSION = 'Name the session.';
const NO_SESSION = 'STS-AGENT-0123';
const MISMATCH = 'STS-AGENT-0136';
const MISMATCH_TEXT = 'The approval does not match the transaction.';
const SPENT_CODE = 'STS-AGENT-0137';
const SPENT_TEXT = 'That approval was already spent.';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function denial(t, result, code, sentence, what) {
  log.debug('Entering denial().');
  const errors = result && result.errors;
  t.check(result && result.ok === false &&
    result.decision === 'deny' && result.decision !== 'permit' &&
    errors && errors.length === 1 && errors[0] === sentence &&
    codeOf(result) === code && clean(result),
    what, JSON.stringify(result));
  log.debug('Leaving denial().');
}

function expectRedeem(t, result, code, sentence, what) {
  log.debug('Entering expectRedeem().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result),
    what, JSON.stringify(result));
  log.debug('Leaving expectRedeem().');
}

function surfaceOf() {
  log.debug('Entering surfaceOf().');
  const surface = new authzen.AuthzenSurface(
    authzen.AuthzenSurface.defaultDeps());
  log.debug('Leaving surfaceOf().');
  return surface;
}

function question(id, action, type) {
  log.debug('Entering question().');
  const body = {
    subject: { type: type || 'user', id: id },
    action: { name: action },
    resource: { id: PAY }
  };
  log.debug('Leaving question().');
  return body;
}

function grantOf(t, delegate, approval) {
  log.debug('Entering grantOf().');
  const made = delegations.grant({
    delegator: PERSON,
    delegate: delegate,
    sponsor: SPONSOR,
    scopes: [READ],
    heldScopes: [READ],
    audiences: [PAY],
    resources: [PAY],
    operations: ['read', 'write'],
    approval: approval,
    expiresAt: FUTURE
  });
  const row = made && made.relationship;
  const ops = row && row.operations || [];
  const resources = row && row.resources || [];
  t.check(made && made.ok === true && row && row.id &&
    row.approval === approval &&
    ops.indexOf('read') >= 0 && ops.indexOf('write') >= 0 &&
    resources.indexOf(PAY) >= 0,
    'the relationship stores ' + approval, JSON.stringify(made));
  let out = null;
  if (row && row.id) {
    out = row;
  }
  log.debug('Leaving grantOf().');
  return out;
}

function askBody(relationshipId) {
  log.debug('Entering askBody().');
  const body = {
    approvalId: 'appr-3028-approval',
    delegator: PERSON,
    agentId: AGENT,
    relationshipId: relationshipId,
    paymentId: 'payment-appr-3028',
    amount: 400,
    payee: 'contractor',
    operation: 'read',
    resource: PAY,
    expiresAt: FUTURE,
    approver: SPONSOR,
    relationship: {
      delegator: PERSON,
      delegate: AGENT,
      status: 'active',
      expiresAt: FUTURE
    }
  };
  log.debug('Leaving askBody().');
  return body;
}

function watchCalls(target, names, fn) {
  log.debug('Entering watchCalls().');
  const saved = {};
  const seen = {};
  names.forEach(function (name) {
    saved[name] = target[name];
    seen[name] = [];
    target[name] = function () {
      const args = Array.prototype.slice.call(arguments);
      seen[name].push(args);
      return saved[name].apply(target, arguments);
    };
  });
  let result;
  try {
    result = fn();
  } catch (e) {
    names.forEach(function (name) {
      target[name] = saved[name];
    });
    log.debug('Caught in watchCalls(): ' + ((e && e.message) || e));
    log.debug('Leaving watchCalls().');
    throw e;
  }
  names.forEach(function (name) {
    target[name] = saved[name];
  });
  log.debug('Leaving watchCalls().');
  return { result: result, seen: seen };
}

async function unspent(id) {
  log.debug('Entering unspent().');
  const held = await claims.isClaimed({
    scope: 'agent-approval',
    value: id
  });
  const free = held !== true;
  log.debug('Leaving unspent().');
  return free;
}

function notAgents(t, surface) {
  log.debug('Entering notAgents().');
  const redeem = approvals.redeem;
  const check = holds.check;
  let redeems = 0;
  let checks = 0;
  approvals.redeem = function () {
    redeems += 1;
    return redeem.apply(approvals, arguments);
  };
  holds.check = function () {
    checks += 1;
    return check.apply(holds, arguments);
  };
  let rows;
  try {
    rows = {
      username: surface.decideAgent(question(USERNAME, 'read',
        'agent')),
      client: surface.decideAgent(question(CLIENT, 'read', 'agent')),
      urn: surface.decideAgent(question(CLIENT_URN, 'read', 'agent'))
    };
  } catch (e) {
    approvals.redeem = redeem;
    holds.check = check;
    log.debug('Caught in notAgents(): ' + ((e && e.message) || e));
    log.debug('Leaving notAgents().');
    throw e;
  }
  approvals.redeem = redeem;
  holds.check = check;
  t.check(rows.username === null && rows.client === null &&
    rows.urn === null && redeems === 0 && checks === 0,
    'a username, a client id and a client urn are not an agent',
    JSON.stringify({ rows: rows, redeems: redeems, checks: checks }));
  log.debug('Leaving notAgents().');
}

// The caller whose client one agent host stores. A caller on no host is
// refused before the PDP, which is agent_authzen_pdp_reach's case.
function hostedCaller(t) {
  log.debug('Entering hostedCaller().');
  const made = hosts.create({ administrator: true, name: 'admin' }, {
    displayName: 'Approval host', owners: [PERSON],
    clientId: 'approval-caller'
  });
  t.check(made.ok === true, 'the caller\'s client is on one host',
    JSON.stringify(made));
  log.debug('Leaving hostedCaller().');
  return { clientId: 'approval-caller' };
}

async function run(t) {
  log.debug('Entering run().');
  const surface = surfaceOf();
  const caller = hostedCaller(t);
  const rel = grantOf(t, AGENT, 'ciba');
  if (!rel) {
    log.debug('Leaving run().');
    return;
  }
  const body = askBody(rel.id);
  const asked = approvals.ask(body);
  t.check(asked && asked.ok === true && clean(asked),
    'the approval is asked', JSON.stringify(asked));
  if (!asked || asked.ok !== true) {
    log.debug('Leaving run().');
    return;
  }
  const before = watchCalls(approvals, ['redeem', 'matches'],
    function () {
      return surface.decideAgent(question(AGENT, 'read'));
    });
  denial(t, before.result, MISMATCH, MISMATCH_TEXT,
    'a required approval is denied before redeem');
  t.check(before.seen.redeem.length === 0,
    'the denial does not call redeem',
    String(before.seen.redeem.length));
  t.check(await unspent(body.approvalId),
    'nothing is spent before redeem', body.approvalId);
  const omitted = Object.assign({}, body);
  delete omitted.operation;
  const missingField = await approvals.redeem(omitted);
  expectRedeem(t, missingField, MISMATCH, MISMATCH_TEXT,
    'a missing operation is a mismatch and is not copied');
  t.check(await unspent(body.approvalId),
    'a mismatched redeem spends nothing', body.approvalId);
  const still = surface.decideAgent(question(AGENT, 'read'));
  denial(t, still, MISMATCH, MISMATCH_TEXT,
    'a mismatched redeem is not a redeemed approval');
  const refused = await approvals.redeem(body);
  expectRedeem(t, refused, NO_HOST, NAME_HOST,
    'the redeem is the hold refusal and is not a spend');
  t.check(await unspent(body.approvalId),
    'the hold refusal does not spend the approval', body.approvalId);
  const stillHeld = surface.decideAgent(question(AGENT, 'read'));
  denial(t, stillHeld, MISMATCH, MISMATCH_TEXT,
    'a refused redeem is not a redeemed approval');
  const check = holds.check;
  holds.check = function () {
    return { ok: true };
  };
  let spent;
  try {
    spent = await approvals.redeem(body);
  } catch (e) {
    holds.check = check;
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    log.debug('Leaving run().');
    throw e;
  }
  holds.check = check;
  t.check(spent && spent.ok === true && clean(spent) &&
    await unspent(body.approvalId) === false,
    'one redeem past the hold spends the approval',
    JSON.stringify(spent));
  const after = watchCalls(approvals, ['redeem', 'matches'],
    function () {
      return surface.decideAgent(question(AGENT, 'read'), caller);
    });
  denial(t, after.result, NO_SESSION, NAME_SESSION,
    'after a spent approval the missing session is what remains');
  const query = (after.seen.matches[0] || [])[0] || {};
  t.check(after.seen.matches.length >= 1 &&
    after.seen.redeem.length === 0 &&
    query.agentId === AGENT && query.operation === 'read' &&
    query.resource === PAY &&
    String(query.relationshipId) === String(rel.id),
    'the approval check ran and redeem was not called',
    JSON.stringify(after.seen));
  const write = watchCalls(approvals, ['redeem', 'matches'],
    function () {
      return surface.decideAgent(question(AGENT, 'write'));
    });
  denial(t, write.result, MISMATCH, MISMATCH_TEXT,
    'another operation is not that approval');
  const wrote = (write.seen.matches[0] || [])[0] || {};
  t.check(write.seen.matches.length >= 1 &&
    write.seen.redeem.length === 0 && wrote.operation === 'write',
    'the write question is checked as its own operation',
    JSON.stringify(write.seen));
  const again = await approvals.redeem(body);
  expectRedeem(t, again, SPENT_CODE, SPENT_TEXT,
    'a second redeem is already spent');
  t.check(again && again.ok !== true &&
    await unspent(body.approvalId) === false,
    'a second redeem does not spend the approval again',
    JSON.stringify(again));
  const plain = grantOf(t, PLAIN, 'none');
  if (!plain) {
    log.debug('Leaving run().');
    return;
  }
  const open = watchCalls(approvals, ['redeem', 'matches'],
    function () {
      return surface.decideAgent(question(PLAIN, 'read'), caller);
    });
  denial(t, open.result, NO_SESSION, NAME_SESSION,
    'no approval requirement leaves the missing session');
  t.check(open.seen.redeem.length === 0 &&
    open.seen.matches.length === 0,
    'a relationship that does not require approval does not redeem',
    JSON.stringify({
      redeem: open.seen.redeem.length,
      matches: open.seen.matches.length
    }));
  notAgents(t, surface);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_authzen_approval',
  describe: 'AuthZEN denies an agent whose relationship requires ' +
    'approval until that approval was asked and redeemed, and does ' +
    'not spend it (#3028)',
  run: require('./tools/delegators_hold_all').during(run)
};
