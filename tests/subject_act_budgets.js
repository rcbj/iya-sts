// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/subject_act_budgets.js
//
// ===========================================================================
// A SIGNED-IN SUBJECT'S OWN BUDGETS (#2167, ASVS 5.0.0 2.4.2). In process:
//
//   1. `/account-api`: the account API's own `run()`, its gate standing in
//      for a verified token, with `account.writesPerSubject` at 3 in a
//      600-second window. Three writes pass; the fourth is 429 with
//      Retry-After counted in the setting's window (not
//      `security.rateLimitWindowS`), coded STS-ACCOUNT-0024, its sentence a
//      catalog message, and its handler never run. Another person, and the
//      same `sub` in another realm, are unaffected; the same person's reads
//      still answer; 0 turns the budget off.
//   2. `/report-api`: which acts are the expensive four, and the budget at
//      `report.actsPerSubject` 2: the third act is 429 with Retry-After,
//      `too_many_requests`, STS-REPORT-0062 and the catalog message, and
//      another subject is unaffected.
//
//   3. The burst bound beside the window (ASVS 2.4.2's human timing):
//      `subjectActShared()`'s `burst` refusing within its short window,
//      off at 0 and while the window budget is off, the later Retry-After
//      when both refuse, a burst window capped at the long one (3i, and
//      across the cluster 3k), two store round trips per act and no
//      address bucket (3j), both APIs' doors, and the defaults.
//
// The token's own checks are `account_api.js`'s and
// `report_access_policy.js`'s; this holds what is counted after them.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'subject_act_budgets',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const KEY = 'refusals.limits.tooManyActs';

// A response that records what was answered on it.
function fakeRes() {
  const res = {
    headers: {}, locals: {}, headersSent: false, statusCode: HttpStatus.OK,
      body: '',
    status: function (n) {
      res.statusCode = n;
      return res;
    },
    set: function (name, value) {
      res.headers[String(name).toLowerCase()] = String(value);
      return res;
    },
    type: function () {
      return res;
    },
    send: function (body) {
      res.body = String(body);
      res.headersSent = true;
      return res;
    }
  };
  return res;
}

function parsed(res) {
  try {
    return JSON.parse(res.body || '{}');
  } catch (e) {
    log.debug("Caught in parsed(): " + ((e && e.message) || e));
    return {};
  }
}

function request(method, caller) {
  return { method: method, url: '/account-api/x',
           originalUrl: '/account-api/x',
           headers: method === 'GET' ? {}
             : { 'content-type': 'application/json' },
           body: method === 'GET' ? undefined : {}, query: {},
           socket: { remoteAddress: '192.0.2.7' }, caller: caller };
}

async function accountSections(t, config, websecurity, errorCodes) {
  log.debug("Entering accountSections().");
  const AccountApi = require('../account-api/account_api').AccountApi;
  const api = new AccountApi(AccountApi.defaultDeps());
  // THE GATE, STOOD IN FOR: the caller is the request's, as a verified
  // token would name it.
  api.authenticate = function (req) {
    return req.caller;
  };
  api.parametersFor = function () {
    return [];
  };
  let ran = 0;
  const handler = function (req, res) {
    ran += 1;
    return api.json(res, 200, { ok: true, message: 'done' });
  };
  const write = { method: 'POST', path: '/account-api/x', operationId: 'x',
                  access: 'person', handler: handler };
  const read = { method: 'GET', path: '/account-api/x', operationId: 'getX',
                 access: 'person', handler: handler };
  const alice = { username: 'sab-alice', sub: 'urn:uuid:sab-alice',
                  realm: 'default' };
  const bob = { username: 'sab-bob', sub: 'urn:uuid:sab-bob',
                realm: 'default' };
  const aliceElsewhere = Object.assign({}, alice, { realm: 'acme' });

  const one = async function (op, caller) {
    const res = fakeRes();
    await api.run(op, request(op.method, caller), res);
    return res;
  };

  const passed = [];
  for (let i = 0; i < 3; i++) {
    passed.push((await one(write, alice)).statusCode);
  }
  t.check(passed.join(',') === '200,200,200',
          '1a. three writes within account.writesPerSubject (3) pass',
          passed.join(','));
  const ranBefore = ran;
  const over = await one(write, alice);
  const body = parsed(over);
  const retry = Number(over.headers['retry-after']);
  t.check(over.statusCode === HttpStatus.TOO_MANY_REQUESTS,
          '1b. the fourth write is 429',
          over.statusCode + ' ' + over.body);
  t.check(retry > 60 && retry <= 600,
          '1c. with Retry-After counted in account.writeWindowS (600), not ' +
          'the 60-second security.rateLimitWindowS', String(retry));
  t.check(errorCodes.codeOf(over) === 'STS-ACCOUNT-0024',
          '1d. coded STS-ACCOUNT-0024 on the response, not in the body',
          errorCodes.codeOf(over) + ' ' + over.body);
  t.check(body.ok === false && Array.isArray(body.errors) &&
          /Wait \d+ seconds/.test(String(body.errors[0])) &&
          Array.isArray(body.messages) && body.messages[0] &&
          body.messages[0].key === KEY &&
          Number(body.messages[0].params.seconds) === retry &&
          over.body.indexOf('STS-') < 0,
          '1e. the refusal is { ok: false, errors, messages } with the ' +
          'catalog message the portal draws in its own language',
          over.body);
  t.check(ran === ranBefore, '1f. the refused write\'s handler never ran',
          ran + ' vs ' + ranBefore);
  t.check((await one(write, bob)).statusCode === HttpStatus.OK,
          '1g. another person\'s write is unaffected');
  t.check((await one(write, aliceElsewhere)).statusCode === HttpStatus.OK,
          '1h. the same sub in another realm is another budget');
  const reads = [];
  for (let i = 0; i < 5; i++) {
    reads.push((await one(read, alice)).statusCode);
  }
  t.check(reads.every(function (s) {
    return s === 200;
  }), '1i. the same person\'s reads still answer, uncounted',
          reads.join(','));
  config.setOverride('account.writesPerSubject', 0);
  try {
    t.check((await one(write, alice)).statusCode === HttpStatus.OK,
            '1j. account.writesPerSubject 0 counts nothing');
  } finally {
    config.setOverride('account.writesPerSubject', 3);
  }
  log.debug("Leaving accountSections().");
}

async function reportSections(t, errorCodes) {
  log.debug("Entering reportSections().");
  const reportApi = require('../report/report_api');
  const expensive = [
    ['POST', 'queries', '', ''], ['POST', 'jobs', '', ''],
    ['POST', 'definitions', 'd1', 'run'], ['GET', 'jobs', 'j1', 'result']];
  const cheap = [
    ['GET', 'jobs', 'j1', ''], ['GET', 'jobs', '', ''],
    ['GET', 'definitions', '', ''], ['POST', 'definitions', '', ''],
    ['POST', 'definitions', 'd1', 'share'], ['POST', 'jobs', 'j1', 'cancel'],
    ['GET', 'catalog', '', '']];
  t.check(expensive.every(function (a) {
    return reportApi.expensive(a[0], a[1], a[2], a[3]) === true;
  }) && cheap.every(function (a) {
    return reportApi.expensive(a[0], a[1], a[2], a[3]) === false;
  }), '2a. the expensive acts are a query, a job queued, a definition run ' +
      'and a result downloaded; status, lists and edits are not');
  const carol = { subject: 'urn:uuid:sab-carol', realm: '' };
  const dave = { subject: 'urn:uuid:sab-dave', realm: '' };
  const req = { headers: {}, socket: { remoteAddress: '192.0.2.8' } };
  const verdicts = [];
  for (let i = 0; i < 2; i++) {
    verdicts.push(await reportApi.overActBudget(req, fakeRes(), carol));
  }
  t.check(verdicts.join(',') === 'false,false',
          '2b. two acts within report.actsPerSubject (2) pass',
          verdicts.join(','));
  const res = fakeRes();
  const refused = await reportApi.overActBudget(req, res, carol);
  const body = parsed(res);
  const retry = Number(res.headers['retry-after']);
  t.check(refused === true && res.statusCode === HttpStatus.TOO_MANY_REQUESTS &&
          retry > 60 &&
          retry <= 300,
          '2c. the third is 429 with Retry-After in report.actWindowS (300)',
          res.statusCode + ' ' + retry);
  t.check(errorCodes.codeOf(res) === 'STS-REPORT-0062' &&
          body.error === 'too_many_requests' &&
          /Wait \d+ seconds/.test(String(body.error_description)) &&
          Array.isArray(body.messages) && body.messages[0].key === KEY &&
          res.body.indexOf('STS-') < 0,
          '2d. coded STS-REPORT-0062, too_many_requests, with the catalog ' +
          'message', errorCodes.codeOf(res) + ' ' + res.body);
  t.check(await reportApi.overActBudget(req, fakeRes(), dave) === false,
          '2e. another subject is unaffected');
  log.debug("Leaving reportSections().");
}

// THE BURST BOUND (ASVS 5.0.0 2.4.2's human timing): a short window beside
// the long one, through `subjectActShared()` itself and through both APIs.
async function burstSections(t, config, websecurity, errorCodes) {
  log.debug("Entering burstSections().");
  const req = { headers: {}, socket: { remoteAddress: '192.0.2.9' } };
  const act = function (subject, perWindow, windowS, burst) {
    return websecurity.subjectActShared('sab-burst', req, subject,
      perWindow, windowS, 'STS-ACCOUNT-0024', burst);
  };
  const quick = { most: 2, windowS: 10 };
  const first = [];
  for (let i = 0; i < 3; i++) {
    first.push(await act('sab|burst-a', 100, 600, quick));
  }
  t.check(first[0].ok === true && first[1].ok === true &&
          first[2].ok === false && first[2].retryAfterS >= 1 &&
          first[2].retryAfterS <= 10 &&
          errorCodes.codeOf(first[2]) === 'STS-ACCOUNT-0024' &&
          first[2].said && first[2].said.key === KEY,
          '3a. the third act in a 10 s burst window of 2 is refused, with ' +
          'the seconds left of that window, the caller\'s code and the ' +
          'catalog sentence, though the window budget (100) is far off',
          JSON.stringify(first));
  t.check((await act('sab|burst-b', 100, 600, quick)).ok === true,
          '3b. another subject\'s burst is its own');
  const noBurst = [];
  for (let i = 0; i < 5; i++) {
    noBurst.push((await act('sab|burst-c', 100, 600,
                            { most: 0, windowS: 10 })).ok);
  }
  t.check(noBurst.every(Boolean),
          '3c. a burst of 0 bounds nothing; only the window counts',
          noBurst.join(','));
  const offWindow = [];
  for (let i = 0; i < 5; i++) {
    offWindow.push((await act('sab|burst-d', 0, 600, quick)).ok);
  }
  t.check(offWindow.every(Boolean),
          '3d. with the window budget off (0) the burst is not asked either',
          offWindow.join(','));
  const both = [];
  for (let i = 0; i < 3; i++) {
    both.push(await act('sab|burst-e', 2, 600, quick));
  }
  t.check(both[2].ok === false && both[2].retryAfterS > 10,
          '3e. refused by both windows, the answer is the later one (the ' +
          'long window\'s Retry-After, not the burst\'s)',
          JSON.stringify(both[2]));
  const capped = [];
  for (let i = 0; i < 3; i++) {
    capped.push(await act('sab|burst-f', 100, 5, { most: 2, windowS: 600 }));
  }
  t.check(capped[2].ok === false && capped[2].retryAfterS >= 1 &&
          capped[2].retryAfterS <= 5,
          '3i. a burst window longer than the long one is capped at it: ' +
          'the refusal\'s Retry-After is within the 5 s window, not 600',
          JSON.stringify(capped[2]));

  // The shared path, over a counter that records what it is asked: two
  // buckets per act (the window's and the burst's identity), no address
  // bucket, and the burst counted in a window no longer than the long one.
  const WebSecurity = websecurity.WebSecurity;
  const asked = [];
  const deps = Object.assign({}, WebSecurity.defaultDeps(), {
    clusterCounters: {
      sharesWindows: function () {
        return true;
      },
      countInWindow: function (q) {
        asked.push(q);
        return Promise.resolve({ ok: true, count: 1, remainingMs: 1000 });
      }
    }
  });
  const shared = new WebSecurity(deps);
  const sharedAnswer = await shared.subjectActShared('sab-shared', req,
    'sab|shared', 100, 600, 'STS-ACCOUNT-0024', { most: 5, windowS: 10 });
  const keys = asked.map(function (q) {
    return q.key;
  });
  t.check(sharedAnswer.ok === true && asked.length === 2 &&
          keys.every(function (k) {
            return k.indexOf('|id|') > 0 && k.indexOf('|ip|') < 0;
          }) &&
          keys.indexOf('sab-shared|id|sab|shared') >= 0 &&
          keys.indexOf('sab-shared-burst|id|sab|shared') >= 0,
          '3j. across the cluster an act is two store round trips, the ' +
          'window\'s and the burst\'s identity buckets; no address bucket ' +
          'is counted', JSON.stringify(keys));
  asked.length = 0;
  await shared.subjectActShared('sab-shared', req, 'sab|shared2', 100, 30,
    'STS-ACCOUNT-0024', { most: 5, windowS: 600 });
  t.check(asked.length === 2 && asked.every(function (q) {
    return q.windowMs === 30000;
  }), '3k. across the cluster, a burst window longer than the long one is ' +
      'counted in the long one\'s', JSON.stringify(asked.map(function (q) {
        return q.key + ' ' + q.windowMs;
      })));

  // Through the account API.
  const AccountApi = require('../account-api/account_api').AccountApi;
  const api = new AccountApi(AccountApi.defaultDeps());
  const caller = { username: 'sab-burster', sub: 'urn:uuid:sab-burster',
                   realm: 'default' };
  config.setOverride('account.writesPerSubject', 300);
  config.setOverride('account.burstWritesPerSubject', 2);
  config.setOverride('account.burstWindowS', 10);
  const verdicts = [];
  let refusedRes = null;
  for (let i = 0; i < 3; i++) {
    const res = fakeRes();
    verdicts.push(await api.overWriteBudget(request('POST', caller), res,
                                            caller));
    refusedRes = res;
  }
  const accountRetry = Number(refusedRes.headers['retry-after']);
  t.check(verdicts.join(',') === 'false,false,true' &&
          refusedRes.statusCode === HttpStatus.TOO_MANY_REQUESTS &&
            accountRetry >= 1 &&
          accountRetry <= 10 &&
          errorCodes.codeOf(refusedRes) === 'STS-ACCOUNT-0024',
          '3f. /account-api: the third write in account.burstWindowS past ' +
          'account.burstWritesPerSubject (2) is 429, STS-ACCOUNT-0024, ' +
          'Retry-After within the burst window, with the window at 300',
          verdicts.join(',') + ' ' + refusedRes.statusCode + ' ' +
          accountRetry);

  // Through the report API.
  const reportApi = require('../report/report_api');
  config.setOverride('report.actsPerSubject', 300);
  config.setOverride('report.burstActsPerSubject', 2);
  config.setOverride('report.burstWindowS', 10);
  const who = { subject: 'urn:uuid:sab-burst-reporter', realm: '' };
  const reportVerdicts = [];
  let reportRes = null;
  for (let i = 0; i < 3; i++) {
    reportRes = fakeRes();
    reportVerdicts.push(await reportApi.overActBudget(req, reportRes, who));
  }
  const reportRetry = Number(reportRes.headers['retry-after']);
  t.check(reportVerdicts.join(',') === 'false,false,true' &&
          reportRes.statusCode === HttpStatus.TOO_MANY_REQUESTS &&
            reportRetry >= 1 &&
          reportRetry <= 10 &&
          errorCodes.codeOf(reportRes) === 'STS-REPORT-0062',
          '3g. /report-api: the third expensive act in report.burstWindowS ' +
          'past report.burstActsPerSubject (2) is 429, STS-REPORT-0062, ' +
          'Retry-After within the burst window',
          reportVerdicts.join(',') + ' ' + reportRes.statusCode + ' ' +
          reportRetry);

  // The defaults: off in development, on in product, ten seconds.
  const dev = [Number(config.value('account.burstWritesPerSubject')),
               Number(config.value('report.burstActsPerSubject'))];
  ['account.burstWritesPerSubject', 'report.burstActsPerSubject',
   'account.burstWindowS', 'report.burstWindowS'].forEach(function (key) {
    config.clearOverride(key);
  });
  const devDefault = [Number(config.value('account.burstWritesPerSubject')),
                      Number(config.value('report.burstActsPerSubject'))];
  config.setOverride('global.mode', 'product');
  const product = [Number(config.value('account.burstWritesPerSubject')),
                   Number(config.value('report.burstActsPerSubject'))];
  config.clearOverride('global.mode');
  t.check(dev.join(',') === '2,2' && devDefault.join(',') === '0,0' &&
          product.join(',') === '20,10' &&
          Number(config.value('account.burstWindowS')) === 10 &&
          Number(config.value('report.burstWindowS')) === 10,
          '3h. the burst bounds are off in development and 20 (account) ' +
          'and 10 (reports) in ten seconds in product',
          devDefault.join(',') + ' / ' + product.join(','));
  log.debug("Leaving burstSections().");
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const websecurity = require('../common/websecurity');
  const errorCodes = require('../common/error_codes');
  websecurity.reset();
  config.setOverride('account.writesPerSubject', 3);
  config.setOverride('account.writeWindowS', 600);
  config.setOverride('report.actsPerSubject', 2);
  config.setOverride('report.actWindowS', 300);
  try {
    t.log.info('=== 1. /account-api: the write budget ===');
    await accountSections(t, config, websecurity, errorCodes);
    t.log.info('=== 2. /report-api: the act budget ===');
    await reportSections(t, errorCodes);
    t.log.info('=== 3. the burst bound beside the window ===');
    await burstSections(t, config, websecurity, errorCodes);
  } finally {
    ['account.writesPerSubject', 'account.writeWindowS',
     'report.actsPerSubject', 'report.actWindowS',
     'account.burstWritesPerSubject', 'account.burstWindowS',
     'report.burstActsPerSubject', 'report.burstWindowS',
     'global.mode'].forEach(function (key) {
      config.clearOverride(key);
    });
    websecurity.reset();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'subject_act_budgets',
  describe: 'a signed-in subject\'s account writes and expensive report ' +
            'acts each count in a bucket keyed by the token\'s subject, ' +
            'refused 429 with Retry-After and a code past it; other ' +
            'subjects and reads are unaffected (#2167)',
  run: run
};
