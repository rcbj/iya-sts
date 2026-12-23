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
//   D  how an approval may be repeated, as the form sent it
//   E  the page draws that choice, and what still repeats
//   F  a person revokes what repeats, and only their own
//   G  a denial that ends the session as well
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const portal = require('../portal/portal_agent_approvals');
const PortalPages = require('../portal/web_portal_pages');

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

function standingRow(id, state) {
  log.debug('Entering standingRow().');
  log.debug('Leaving standingRow().');
  return { id: id, state: state, agentId: 'urn:uuid:b',
    relationshipId: 'rel', operation: 'delete',
    resource: 'https://a.example/r', scopes: ['s'], audiences: ['a'],
    limits: [{ name: 'reason', value: '<i>old', limit: 'exact' }],
    chosenBy: 'alice', runs: 3, maxRuns: 100,
    at: new Date().toISOString(), endsAt: new Date().toISOString() };
}

function draw(view) {
  log.debug('Entering draw().');
  const t = {
    html: function (key, values) {
      return key + (values && values.value ? '=' + String(values.value)
        .replace(/</g, '&lt;') : '');
    },
    text: function (key) {
      return key;
    },
    date: function (ms) {
      return String(ms);
    }
  };
  log.debug('Leaving draw().');
  return PortalPages.render('/portal/agent-approvals', view,
    { t: t, query: {} });
}

async function repeated(t) {
  log.debug('Entering repeated().');
  const w = world('ciba');
  w.result = { ok: true, state: 'approved', standing: { maxRuns: 7,
    endsAt: new Date().toISOString() } };
  let sent = await w.send('approve', {}, { standing: 'yes', days: '30',
    runs: '7', limits: ['exact:reason', 'up-to:size'] });
  t.equal(JSON.stringify([sent.status, w.answers[0].facts.standing]),
    JSON.stringify([200, { days: 30, runs: 7,
      limits: ['exact:reason', 'up-to:size'] }]),
    'D. an approval says how it may be repeated');
  await w.send('approve', {}, { days: '30', runs: '7' });
  t.equal(w.answers[0].facts.standing, null,
    'D. and is for once where that is not ticked');
  await w.send('approve', {}, { standing: 'yes', days: '1e2', runs: '' });
  t.equal(JSON.stringify(w.answers[0].facts.standing),
    JSON.stringify({ days: '1e2' }),
    'D. what is no whole number is left to be refused');
  const page = await w.page();
  t.check(page.rows[0].repeat && page.standing.length === 1 &&
    page.standing[0].id === 'st-1' && page.standingTotal === 1,
  'E. the page lists what still repeats', JSON.stringify(page));
  let html = draw(page);
  t.check(html.indexOf('name="standing"') >= 0 &&
    html.indexOf('value="up-to:size"') >= 0 &&
    html.indexOf('value="up-to:reason"') < 0 &&
    html.indexOf('value="any:reason"') >= 0 &&
    html.indexOf('data-id="st-1"') >= 0 &&
    html.indexOf('data-act="revoke"') >= 0 && html.indexOf('<i>old') < 0,
  'E. draws the choice, a ceiling only on a number, and what an agent sent ' +
    'escaped', html);
  w.offer = null;
  html = draw(await w.page());
  t.check(html.indexOf('name="standing"') < 0 &&
    html.indexOf('data-act="approve"') >= 0,
  'E. and no choice where the policy allows none', html);
  sent = await w.send('revoke', {}, { id: 'st-1' });
  t.check(sent.status === 200 && w.revoked[0].join() === 'st-1,alice' &&
    !w.answers.length, 'F. a person revokes their own',
  JSON.stringify([sent, w.revoked]));
  for (const id of ['st-2', 'st-9']) {
    sent = await w.send('revoke', {}, { id: id });
    t.check(sent.status === 400 && sent.code === 'STS-AGENT-0206',
      'F. and not one that is not theirs or has ended: ' + id,
    JSON.stringify(sent));
  }
  w.owner = { ok: true, agentId: 'urn:uuid:b' };
  w.revoked.length = 0;
  sent = await w.send('revoke', {}, { id: 'st-1' });
  t.check(sent.code === 'STS-AGENT-0504' && !w.revoked.length,
    'F. nor may an agent', JSON.stringify(sent));
  log.debug('Leaving repeated().');
}

function world(policy) {
  log.debug('Entering world().');
  const w = { answers: [], owner: { ok: true, agentId: '' },
              result: { ok: true, state: 'approved' }, sent: null,
              headers: {}, offer: { days: 90, runs: 100, choose: true },
              row: { id: 'r', state: 'pending', agentId: 'urn:uuid:b',
                     operation: 'delete', resource: 'https://a.example/r',
                     details: [{ name: 'reason', value: '<i>old' },
                               { name: 'size', value: '40' }],
                     approvers: [], scopes: [], audiences: [],
                     expiresAt: new Date().toISOString() },
              standing: [standingRow('st-1', 'active'),
                         standingRow('st-2', 'revoked')], revoked: [] };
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
          return [w.row];
        },
        offer: function () {
          return w.offer;
        }
      };
    },
    standing: function () {
      return {
        listFor: function (who) {
          return who === 'alice' ? w.standing : [];
        },
        revoke: function (id, who) {
          w.revoked.push([id, who]);
          return Promise.resolve(id ? { ok: true } : errorCodes.mark(
            { ok: false, errors: ['None.'] }, 'STS-AGENT-0206'));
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
      }, date: String };
    }
  };
  const operations = new portal.PortalAgentApprovals(deps)
    .accountOperations(ctx);
  const operation = operations.filter(function (one) {
    return one.method === 'POST';
  })[0];
  w.page = async function () {
    await operations[0].handler({}, {}, { username: 'alice' },
      { query: {} });
    return w.sent.body;
  };
  w.send = async function (action, caller, body) {
    w.sent = null;
    w.answers.length = 0;
    await operation.handler({}, { set: function (name, value) {
      w.headers[name] = value;
    } }, Object.assign({ username: 'alice', sub: 'urn:uuid:a',
      clientId: 'sts-user-portal', delegated: false,
      signOn: signOn(['pwd']) }, caller || {}),
    { body: Object.assign({ action: action, id: 'r' }, body || {}) });
    return w.sent;
  };
  log.debug('Leaving world().');
  return w;
}

// A denial that ends the session as well.
async function ending(t) {
  log.debug('Entering ending().');
  const w = world('ciba');
  w.result = { ok: true, state: 'denied', sessionEnded: true };
  let sent = await w.send('deny', {}, { endSession: 'yes' });
  t.check(sent.status === 200 && w.answers[0].approve === false &&
    w.answers[0].facts.endSession === true &&
    sent.body.sessionEnded === true && sent.body.message ===
    'portalAgents.approvals.deniedAndEnded', 'G. a denial may end the ' +
    'session, and says that it did', JSON.stringify(sent));
  w.result = { ok: true, state: 'denied', sessionEnded: false };
  sent = await w.send('deny', {}, { endSession: 'yes' });
  t.check(sent.status === 200 && sent.body.sessionEnded === false &&
    sent.body.message === 'portalAgents.approvals.deniedNotEnded',
  'G. or that it could not', JSON.stringify(sent));
  w.result = { ok: true, state: 'denied' };
  sent = await w.send('deny');
  t.check(w.answers[0].facts.endSession === false &&
    !('sessionEnded' in sent.body), 'G. and a plain one says nothing of it',
  JSON.stringify(sent));
  for (const action of ['approve', 'revoke']) {
    sent = await w.send(action, {}, { endSession: 'yes' });
    t.check(sent.status === 400 && sent.code === 'STS-AGENT-0517' &&
      !w.answers.length && !w.revoked.length,
    'G. it goes with nothing else: ' + action, JSON.stringify(sent));
  }
  log.debug('Leaving ending().');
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
  await ending(t);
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
  await repeated(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_portal_approval',
  describe: 'who may answer an agent\'s transaction on the portal, and the ' +
            'sign-in an approval needs (#3028)',
  run: run
};
