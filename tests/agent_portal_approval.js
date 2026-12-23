// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_portal_approval.js
//
// ===========================================================================
// THE PORTAL SPENDS ONE APPROVAL (#3028), in process.
//
// complete() hands redeem the transaction fields it was given, and
// the approver and the amr from the caller and the ceremony. A
// presented approver or amr is not that evidence. The username is
// not substituted for an empty subject. complete does not call ask.
// Nothing here posts to /account-api or /portal, and no route is
// mounted.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const approvals = require('../common/agent_approvals');
const portal = require('../portal/portal_agent_approvals');

const log = require('bunyan').createLogger({
  name: 'agent-portal-approval',
  level: process.env.LOG_LEVEL || 'info'
});

const MISMATCH = 'STS-AGENT-0136';
const SPENT = 'STS-AGENT-0137';
const AGENT_CODE = 'STS-AGENT-0140';
const AMR_CODE = 'STS-AGENT-0200';
const MISMATCH_TEXT = 'The approval does not match the transaction.';
const SPENT_TEXT = 'That approval was already spent.';
const AGENT_TEXT = 'An agent cannot approve its own action.';
const AMR_TEXT = 'The approval requires a WebAuthn authentication.';
const FUTURE = '2099-01-01T00:00:00Z';
const PERSON = 'ada-portal-3028';
const AGENT = 'payroll-bot';
const OWN = 'payroll-own-bot';
const CLIENT = 'portal-own-3028';
const OTHER = 'urn:uuid:someone-else';

let seq = 0;
let book = null;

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

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function nid() {
  log.debug('Entering nid().');
  seq += 1;
  const out = 'appr-portal-3028-' + seq + '-' +
    nodeCrypto.randomBytes(3).toString('hex');
  log.debug('Leaving nid().');
  return out;
}

function fields(over) {
  log.debug('Entering fields().');
  const id = nid();
  const body = {
    approvalId: id,
    delegator: PERSON,
    agentId: AGENT,
    relationshipId: 'rel-' + id,
    paymentId: 'pay-' + id,
    amount: 400,
    payee: 'contractor',
    expiresAt: FUTURE,
    requiredAmr: 'webauthn'
  };
  const extra = over || {};
  const out = Object.assign(body, extra);
  if (!Object.prototype.hasOwnProperty.call(extra, 'relationship')) {
    out.relationship = {
      delegator: out.delegator,
      delegate: out.agentId,
      status: 'active',
      expiresAt: FUTURE
    };
  }
  log.debug('Leaving fields().');
  return out;
}

function askOf(over) {
  log.debug('Entering askOf().');
  const body = fields(over);
  const asked = approvals.ask(body);
  log.debug('Leaving askOf().');
  return { body: body, asked: asked };
}

function opened(t, made, what) {
  log.debug('Entering opened().');
  t.check(made.asked.ok === true && clean(made.asked), what,
    JSON.stringify(made.asked));
  log.debug('Leaving opened().');
}

function presented(body, extra) {
  log.debug('Entering presented().');
  const out = {
    approvalId: body.approvalId,
    paymentId: body.paymentId,
    amount: body.amount,
    payee: body.payee,
    agentId: body.agentId,
    relationshipId: body.relationshipId,
    delegator: body.delegator
  };
  const more = extra || {};
  Object.keys(more).forEach(function (key) {
    out[key] = more[key];
  });
  log.debug('Leaving presented().');
  return out;
}

function person(credential) {
  log.debug('Entering person().');
  const caller = {
    subject: PERSON,
    username: 'ada-name-3028'
  };
  if (credential) {
    caller.credential = credential;
  }
  log.debug('Leaving person().');
  return caller;
}

function oauthCaller() {
  log.debug('Entering oauthCaller().');
  const caller = person({
    kind: 'oauth-client',
    clientId: CLIENT
  });
  log.debug('Leaving oauthCaller().');
  return caller;
}

function webauthn() {
  log.debug('Entering webauthn().');
  const ceremony = { amr: ['webauthn'] };
  log.debug('Leaving webauthn().');
  return ceremony;
}

function poisoned(body) {
  log.debug('Entering poisoned().');
  const out = presented(body, {
    approver: 'cn=attacker',
    amr: ['pwd']
  });
  log.debug('Leaving poisoned().');
  return out;
}

function spent(t, result, what) {
  log.debug('Entering spent().');
  t.check(result && result.ok === true && clean(result), what,
    JSON.stringify(result));
  log.debug('Leaving spent().');
}

function installAskSpy() {
  log.debug('Entering installAskSpy().');
  const saved = approvals.ask;
  const state = { calls: 0, saved: saved };
  approvals.ask = function (input) {
    state.calls += 1;
    return saved.call(approvals, input);
  };
  log.debug('Leaving installAskSpy().');
  return state;
}

function restoreAsk(state) {
  log.debug('Entering restoreAsk().');
  approvals.ask = state.saved;
  log.debug('Leaving restoreAsk().');
}

function stubAgent(agentId) {
  log.debug('Entering stubAgent().');
  const agents = require('../common/agents');
  const saved = agents.agentForOauthClient;
  agents.agentForOauthClient = function () {
    return { ok: true, agentId: agentId };
  };
  const installed = { agents: agents, saved: saved };
  log.debug('Leaving stubAgent().');
  return installed;
}

function restoreAgent(installed) {
  log.debug('Entering restoreAgent().');
  installed.agents.agentForOauthClient = installed.saved;
  log.debug('Leaving restoreAgent().');
}

function ignoredBody(t) {
  log.debug('Entering ignoredBody().');
  const made = askOf();
  opened(t, made, '1. the approval is stored');
  const shown = poisoned(made.body);
  const work = book.complete(person(), webauthn(), shown)
    .then(function (first) {
      spent(t, first,
        '1. ceremony webauthn spends once; body approver and amr ' +
        'were ignored');
      return book.complete(person(), webauthn(), shown);
    }).then(function (again) {
      expect(t, again, SPENT, SPENT_TEXT,
        '1. a second complete of the same fields is already spent');
      log.debug('Leaving ignoredBody().');
    });
  log.debug('Leaving ignoredBody(). Pending.');
  return work;
}

function passwordAmr(t) {
  log.debug('Entering passwordAmr().');
  const made = askOf();
  opened(t, made, '2. the WebAuthn approval is stored');
  const shown = presented(made.body, { amr: ['webauthn'] });
  const work = book.complete(person(), { amr: ['pwd'] }, shown)
    .then(function (refused) {
      expect(t, refused, AMR_CODE, AMR_TEXT,
        '2. a password ceremony is refused; presented webauthn is ' +
        'not the ceremony');
      return book.complete(person(), webauthn(), shown);
    }).then(function (first) {
      spent(t, first,
        '2. the password ceremony did not spend the approval');
      log.debug('Leaving passwordAmr().');
    });
  log.debug('Leaving passwordAmr(). Pending.');
  return work;
}

function ownClient(t) {
  log.debug('Entering ownClient().');
  const made = askOf({ agentId: OWN });
  opened(t, made, '3. the own-agent approval is stored');
  const installed = stubAgent(OWN);
  const shown = poisoned(made.body);
  const work = book.complete(oauthCaller(), webauthn(), shown)
    .then(function (refused) {
      expect(t, refused, AGENT_CODE, AGENT_TEXT,
        '3. the agent\'s own client cannot approve its action');
      return book.complete(person(), webauthn(), shown);
    }).then(function (first) {
      spent(t, first,
        '3. the own-client refusal did not spend the approval');
      log.debug('Leaving ownClient().');
    }).finally(function () {
      restoreAgent(installed);
    });
  log.debug('Leaving ownClient(). Pending.');
  return work;
}

function otherClient(t) {
  log.debug('Entering otherClient().');
  const made = askOf();
  opened(t, made, '4. the other-agent approval is stored');
  const installed = stubAgent(OTHER);
  const shown = poisoned(made.body);
  const work = book.complete(oauthCaller(), webauthn(), shown)
    .then(function (first) {
      spent(t, first,
        '4. another agent\'s client does not by itself refuse');
      log.debug('Leaving otherClient().');
    }).finally(function () {
      restoreAgent(installed);
    });
  log.debug('Leaving otherClient(). Pending.');
  return work;
}

function missingPayee(t) {
  log.debug('Entering missingPayee().');
  const made = askOf();
  opened(t, made, '5. the payee approval is stored');
  const shown = presented(made.body);
  delete shown.payee;
  const state = installAskSpy();
  const before = state.calls;
  const work = book.complete(person(), webauthn(), shown)
    .then(function (refused) {
      expect(t, refused, MISMATCH, MISMATCH_TEXT,
        '5. a presented object with no payee does not match');
      t.check(state.calls === before,
        '5. complete did not call ask', String(state.calls));
      return book.complete(person(), webauthn(), presented(made.body));
    }).then(function (first) {
      spent(t, first,
        '5. the missing payee did not spend the approval');
      t.check(state.calls === before,
        '5. the later complete did not call ask',
        String(state.calls));
      log.debug('Leaving missingPayee().');
    }).finally(function () {
      restoreAsk(state);
    });
  log.debug('Leaving missingPayee(). Pending.');
  return work;
}

function run(t) {
  log.debug('Entering run().');
  book = new portal.PortalAgentApprovals(
    portal.PortalAgentApprovals.defaultDeps());
  const done = ignoredBody(t).then(function () {
    return passwordAmr(t);
  }).then(function () {
    return ownClient(t);
  }).then(function () {
    return otherClient(t);
  }).then(function () {
    return missingPayee(t);
  }).then(function () {
    log.debug('Leaving run().');
  });
  log.debug('Leaving run(). Pending.');
  return done;
}

module.exports = {
  name: 'agent-portal-approval',
  describe: 'Portal complete spends one approval through redeem ' +
    '(#3028): ceremony amr, caller subject, and no ask',
  run: run
};
