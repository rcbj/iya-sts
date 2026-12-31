// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_step_up_models.js
//
// ===========================================================================
// THE "SIGN IN AGAIN" ANSWER MEETS EVERY MODEL IT IS SENT UNDER (#2289).
//
// `AccountApi.run()` answers an operation marked `recentAuth` with
// `200 { ok: false, stepUp: { prompt: 'login', maxAge } }` when the
// person's sign-in is older than `account.recentAuthMinutes`, before the
// operation's own handler runs. Every answer is held to the operation's
// model (rule 3dc), and `actOnTokens`' 200 model had no `stepUp`: the
// answer was refused and the person got a 500 (STS-API-0139), so the
// portal never sent them to sign in again. Found enrolling a YubiKey PIV
// certificate on 8081.
//
// The operations are read from the account API's own table, not listed
// here, so an operation marked `recentAuth` later is held too. For each,
// the gate's answer is checked against the published document with the
// validator the service runs (`ResponseModels.problemOf()`), and the
// gate's answer itself is read from `AccountApi.stepUpAnswer()`, the one
// place that builds it.
//
// In a process of its own (`tools/own_process.js`): it needs the whole stack.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'account_step_up_models',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');
const { ownProcess } = require('./tools/own_process');

// One act on an agent through `run()`, by a person whose session gives no
// recent sign-in: what was answered, and whether the handler ran.
async function acted(accountApi, id, body) {
  log.debug("Entering acted(). " + id);
  const api = new accountApi.AccountApi(accountApi.AccountApi.defaultDeps());
  api.authenticate = function () {
    return { username: 'p3643', realm: '', sub: 'p3643', signOn: null };
  };
  api.overWriteBudget = function () {
    return Promise.resolve(false);
  };
  const out = { status: 0, stepUp: null, ran: false };
  api.json = function (_res, status, answer) {
    out.status = status;
    out.stepUp = answer.stepUp || null;
  };
  // Reached only past the question.
  api.redeemIfProtected = function () {
    out.ran = true;
    return Promise.resolve(false);
  };
  const op = accountApi.operations().filter(function (one) {
    return one.operationId === id;
  })[0];
  await api.run(op, { method: 'POST', query: {},
    body: JSON.stringify(body),
    headers: { 'content-type': 'application/json' }, path: op.path },
                { locals: {}, set: function () {} });
  log.debug("Leaving acted().");
  return out;
}

async function inside(t) {
  log.debug("Entering inside().");
  log.info('=== the "sign in again" answer meets every model it is ' +
             'sent under (#2289) ===');
  process.env.STS_ACCOUNT_RECENT_AUTH_MINUTES = '15';
  require('../common/protocol_stack');
  const accountApi = require('../account-api/account_api');
  const AccountApiSpec = require('../account-api/account_api_spec');
  const { ResponseModels } = require('../common/response_models');
  const models = new ResponseModels({
    log: { debug: function () {}, error: function () {} },
    mark: function () {}
  });
  const doc = AccountApiSpec.document({});
  const installed = models.installed(function () {
    return doc;
  });
  const ops = accountApi.operations().filter(function (op) {
    return op.recentAuth || op.recentAuthFor;
  });
  t.check(ops.length >= 14, 'the account API marks the operations that ' +
          'need a recent sign-in (' + ops.length + ')');
  const supervise = ops.filter(function (op) {
    return op.operationId === 'superviseAgent';
  })[0].recentAuthFor;
  t.check(supervise({ act: 'review', delegations: ['end:a', 'confirm:b'] }) &&
          supervise({ act: 'review', answer: 'confirm' }) &&
          supervise({ act: 'restore' }) && !supervise({ act: 'suspend' }) &&
          !supervise({ act: 'review', delegations: 'end:a' }),
          'keeping an agent\'s delegation asks it, and ending one does not');
  const links = ops.filter(function (op) {
    return op.operationId === 'linkClaimSource';
  })[0];
  t.check(links && links.recentAuthFor({ action: 'link' }) &&
          !links.recentAuthFor({ action: 'unlink' }),
          'linking a claim source asks it, and unlinking one does not');
  const answer = accountApi.stepUpAnswer();
  t.check(answer && answer.ok === false && answer.stepUp &&
          answer.stepUp.prompt === 'login' &&
          typeof answer.stepUp.maxAge === 'number',
          'the gate answers ok false and a stepUp asking for a new sign-in',
          JSON.stringify(answer));
  // An operation marked `recentAuthRefused` answers 403 with the same
  // `stepUp`, so the refusal is held to its 403 model.
  const refusal = { ok: false, errors: ['Sign in again.'],
                    stepUp: answer.stepUp };
  const refused = ops.filter(function (op) {
    return op.recentAuthRefused;
  }).map(function (op) {
    return op.operationId;
  }).sort().join(' ');
  t.check(refused === 'actOnOwnAgentDelegation answerAgentSponsorship ' +
          'grantOwnAgentDelegation superviseAgent',
          'the acts on agents whose 200 answer has members it always ' +
          'carries are refused with it', refused);
  const grant = { agent: 'a', scopes: ['read'], expiresInDays: 1 };
  for (const [id, body, asked] of [
    ['grantOwnAgentDelegation', grant, true],
    ['actOnOwnAgentDelegation', { id: 'x', action: 'resume' }, true],
    ['actOnOwnAgentDelegation', { id: 'x', action: 'revoke' }, false],
    ['superviseAgent', { on: 'hold', id: 'x', act: 'restore' }, true],
    ['superviseAgent', { on: 'agent', id: 'x', act: 'suspend' }, false],
    ['answerAgentSponsorship', { id: 'x', action: 'accept' }, true],
    ['answerAgentSponsorship', { id: 'x', action: 'decline' }, false]]) {
    const was = await acted(accountApi, id, body);
    t.check(asked ? was.status === HttpStatus.FORBIDDEN && !was.ran &&
                      was.stepUp && was.stepUp.prompt === 'login'
                  : was.ran && !was.stepUp,
            id + ' ' + (body.action || body.act || 'grant') + (asked
              ? ' is refused with a stepUp and does not run'
              : ' is not asked for a recent sign-in'), JSON.stringify(was));
  }
  const wrong = [];
  ops.forEach(function (op) {
    const base = '/account-api';
    const concrete = String(op.path).replace(/\{[^}]+\}/g, 'x')
      .replace(/:[A-Za-z]+/g, 'x');
    const problem = models.problemOf(installed,
      { method: op.method, baseUrl: '', path: concrete },
      { statusCode: op.recentAuthRefused ? HttpStatus.FORBIDDEN
        : HttpStatus.OK, get: function () {
        return 'application/json';
      } }, JSON.stringify(op.recentAuthRefused ? refusal : answer));
    if (problem) {
      wrong.push(op.operationId + ' (' + op.method + ' ' + concrete + '): ' +
                 problem.where);
    }
    void base;
  });
  t.check(wrong.length === 0, 'every recentAuth operation\'s model ' +
          'accepts the gate\'s answer, so it is sent rather than a 500',
          wrong.join('; '));
  log.debug("Leaving inside().");
}

module.exports = {
  name: 'account_step_up_models',
  describe: 'Every /account-api operation marked recentAuth has a model ' +
            'that accepts the gate\'s "sign in again" answer (#2289)',
  run: function (t) {
    return ownProcess(t, __filename, 3);
  },
  inside: inside
};
