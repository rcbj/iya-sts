// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_portal_approval.js
//
// ===========================================================================
// THE PERSON'S ANSWER ON THE PORTAL (#3028, section 12), in process.
//
// The real `POST /account-api/agent-approvals` handler with the real step-up
// assessment, over an engine that records what it was asked.
//
//   A  an agent's token is refused, whoever its subject is
//   B  an approval needs a recent sign-in, and a phishing-resistant one
//      where the delegation says webauthn; a denial needs neither
//   C  the engine's refusal is answered as one, with no code in it
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const portal = require('../portal/portal_agent_approvals');

const log = require('bunyan').createLogger({ name: 'agent_portal_approval',
  level: process.env.LOG_LEVEL || 'info' });

const NOW = Math.floor(Date.now() / 1000);

function signOn(methods, age) {
  log.debug('Entering signOn().');
  const at = NOW - (age || 0);
  log.debug('Leaving signOn().');
  return { id: 's', authTime: at, amr: methods, acr: '1',
           user: { username: 'alice' },
           events: [{ at: at, authTime: at, amr: methods }] };
}

function world(policy) {
  log.debug('Entering world().');
  const w = { answers: [], owner: { ok: true, agentId: '' },
              result: { ok: true, state: 'approved' }, sent: null,
              headers: {} };
  const deps = Object.assign(portal.PortalAgentApprovals.defaultDeps(), {
    approvals: function () {
      return {
        requestFor: function () {
          return { id: 'r', approval: policy };
        },
        answer: function (id, who, approve, facts) {
          w.answers.push({ id: id, who: who, approve: approve,
                           facts: facts });
          return Promise.resolve(w.result);
        },
        waitingFor: function () {
          return [];
        }
      };
    },
    agents: function () {
      return { agentForOauthClient: function () {
        if (w.owner === 'throws') {
          throw new Error('unreadable');
        }
        return w.owner;
      } };
    }
  });
  const ctx = {
    BASE: '/account-api', PORTAL: '/portal', errorCodes: errorCodes,
    json: function (_res, status, body) {
      w.sent = { status: status, body: body };
    },
    refuse: function (_res, status, code, errors, extra) {
      w.sent = { status: status, code: code,
                 body: Object.assign({ errors: errors }, extra || {}) };
    },
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    }
  };
  const operation = new portal.PortalAgentApprovals(deps)
    .accountOperations(ctx).filter(function (one) {
      return one.method === 'POST';
    })[0];
  w.send = async function (action, caller) {
    w.sent = null;
    w.answers.length = 0;
    await operation.handler({}, { set: function (name, value) {
      w.headers[name] = value;
    } }, Object.assign({ username: 'alice', sub: 'urn:uuid:a',
      clientId: 'sts-user-portal', delegated: false,
      signOn: signOn(['pwd']) }, caller || {}),
    { body: { action: action, id: 'r' } });
    return w.sent;
  };
  log.debug('Leaving world().');
  return w;
}

async function run(t) {
  log.debug('Entering run().');
  let w = world('ciba');
  const ok = await w.send('approve');
  t.check(ok.status === 200 && w.answers.length === 1 &&
    w.answers[0].who === 'alice' && w.answers[0].approve === true &&
    w.answers[0].facts.amr.join() === 'pwd',
  'B. a recent sign-in approves, and what it proved is recorded',
  JSON.stringify([ok, w.answers]));
  for (const action of ['approve', 'deny']) {
    w.owner = { ok: true, agentId: 'urn:uuid:b' };
    let sent = await w.send(action);
    t.check(sent.status === 403 && sent.code === 'STS-AGENT-0504' &&
      !w.answers.length, 'A. an agent\'s own client cannot ' + action,
    JSON.stringify(sent));
    w.owner = { ok: false };
    sent = await w.send(action);
    t.equal(sent.code, 'STS-AGENT-0504', 'A. nor a client the register ' +
      'cannot say about (' + action + ')');
    w.owner = 'throws';
    sent = await w.send(action);
    t.equal(sent.code, 'STS-AGENT-0504', 'A. nor when it cannot be read (' +
      action + ')');
    w.owner = { ok: true, agentId: '' };
    sent = await w.send(action, { delegated: true });
    t.equal(sent.code, 'STS-AGENT-0504', 'A. nor a token issued through a ' +
      'delegation (' + action + ')');
  }
  let sent = await w.send('approve', { signOn: signOn(['pwd'], 4000) });
  t.check(sent.code === 'STS-AGENT-0503' && !w.answers.length &&
    sent.body.stepUp.prompt === 'login' && sent.body.stepUp.maxAge === 300,
  'B. an old sign-in is asked to sign in again', JSON.stringify(sent));
  sent = await w.send('approve', { signOn: null });
  t.equal(sent.code, 'STS-AGENT-0503', 'B. and so is no session at all');
  sent = await w.send('deny', { signOn: signOn(['pwd'], 4000) });
  t.check(sent.status === 200 && w.answers[0].approve === false,
    'B. a denial does not need one', JSON.stringify(sent));
  w = world('webauthn');
  for (const methods of [['pwd'], ['pwd', 'otp', 'mfa']]) {
    sent = await w.send('approve', { signOn: signOn(methods) });
    t.check(sent.code === 'STS-AGENT-0503' && !w.answers.length &&
      sent.body.stepUp.acrValues === 'phr',
    'B. webauthn refuses ' + methods.join(' and '), JSON.stringify(sent));
  }
  sent = await w.send('deny');
  t.equal(sent.status, 200, 'B. and still lets a password deny');
  w = world('ciba');
  w.result = errorCodes.mark({ ok: false, errors: ['Gone.'] },
    'STS-AGENT-0500');
  sent = await w.send('approve');
  t.check(sent.status === 400 && sent.code === 'STS-AGENT-0500' &&
    JSON.stringify(sent.body).indexOf('STS-') < 0,
  'C. the engine\'s refusal is the answer', JSON.stringify(sent));
  w.result = errorCodes.mark({ ok: false, errors: ['Again.'] },
    'STS-AGENT-0501');
  sent = await w.send('approve');
  t.check(sent.status === 503 && !!w.headers['Retry-After'],
    'C. a store that cannot be asked is a 503', JSON.stringify(sent));
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_portal_approval',
  describe: 'who may answer an agent\'s transaction on the portal, and the ' +
            'sign-in an approval needs (#3028)',
  run: run
};
