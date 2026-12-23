// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dual_control_scheduler_jobs.js
//
// ===========================================================================
// RUN NOW AND TWO-PERSON APPROVAL, OVER EVERY JOB THERE IS (#3174).
//
// The whole service is loaded, as `server.js` loads it, so a job registered
// anywhere is seen. That needs a process nothing else has loaded a module in,
// so the checks run in a child, which hands its list back.
//
//   A. every job a person can start by hand with params, or only by hand, is
//      held as the act that queues it, or named here with why it is not;
//   B. Run now is held for exactly the jobs the table names;
//   C. an act that could not run as asked is refused before it is held, so
//      nobody is asked to approve it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');

const CHILD_FLAG = 'STS_DUAL_CONTROL_JOBS_CHILD';
const MARK = 'DUAL-CONTROL-JOBS ';

const log = require('bunyan').createLogger({
  name: 'dual_control_scheduler_jobs',
  level: process.env.LOG_LEVEL || 'info' });

function checks(t) {
  log.debug("Entering checks().");
  require('../common/protocol_stack');
  const HttpStatus = require('../common/http_status');
  const config = require('../common/config');
  const adminApi = require('../mgmt-api/admin_api');
  const dualControl = require('../admin-core/dual_control');

  // A and B. A scheduled job that takes no params does by hand what it does
  // on its schedule, so it needs no decision.
  const scheduler = require('../cluster/scheduler');
  const byHand = scheduler.jobIds().map(function (id) {
    return scheduler.job(id);
  }).filter(function (job) {
    return job.manual !== false && job.kind !== 'per-process' &&
           !job.askedAt && (job.manualOnly || job.runParams);
  }).map(function (job) {
    return job.id;
  }).sort();
  const heldJobs = Array.from(new Set(dualControl.HELD.map(function (one) {
    return one.job;
  }).filter(Boolean))).sort();
  const NOT_HELD = {
    'keys.data-key-rotate-now': 'its own operation is not held',
    'krb5.krbtgt-rotate-now': 'its own operation is not held',
    'oidfed.key-rotate-now': 'its own operation is not held',
    'service-accounts.rotate-now': 'its own operation is not held',
    'attribute-sources.refresh': 'reads people from a source, and no key',
    'hardware-tokens.rebuild-index': 'rebuilds an index',
    'hardware-tokens.block-old-losses-again': 'blocks lost tokens again'
  };
  const undecided = byHand.filter(function (id) {
    return heldJobs.indexOf(id) < 0 && !NOT_HELD[id];
  });
  const missing = heldJobs.filter(function (id) {
    return byHand.indexOf(id) < 0;
  });
  t.check(heldJobs.length > 0 && !undecided.length && !missing.length,
          'A. every job started by hand is held as the act that queues ' +
          'it, or decided not to be, and every held job exists',
          JSON.stringify({ undecided: undecided, missing: missing,
                           byHand: byHand }));
  const runRow = dualControl.HELD.filter(function (one) {
    return one.operationId === 'runSchedulerJob';
  })[0];
  t.check(scheduler.jobIds().every(function (id) {
    return runRow.when({ job: id }) === (heldJobs.indexOf(id) >= 0);
  }), 'B. Run now is held for exactly the jobs a held act names',
          JSON.stringify(heldJobs));

  // C
  const ROUTE = '/admin-api/scheduler/:action';
  const entry = adminApi.ROUTES.filter(function (one) {
    return one.method === 'POST' && String(one.route || one.path) === ROUTE;
  })[0];
  const press = function (params) {
    const captured = { status: 0, text: '' };
    const req = { method: 'POST', params: { action: 'run' }, query: {},
                  headers: { 'content-type': 'application/json' }, path: '',
                  body: JSON.stringify({ job: 'signing.rotate-now',
                                         params: params }) };
    const res = { req: req, locals: { apiCaller: { kind: 'person',
      name: 'dcjobs', sub: 'dcjobs', realm: 'default',
      roles: ['ADMIN_WRITE'] } } };
    res.set = res.type = function () {
      return res;
    };
    res.status = function (code) {
      captured.status = code;
      return res;
    };
    res.send = function (text) {
      captured.text = String(text);
      return res;
    };
    captured.answered = adminApi.holdForSecondAdministrator(entry, ROUTE, req,
                                                            res);
    return captured;
  };
  const before = dualControl.list().length;
  config.setOverride('admin.dualControl', true);
  try {
    [{ emergency: true }, { units: [], kid: 'k', crlReason: 'keyCompromise' }]
      .forEach(function (params) {
        const got = press(params);
        t.check(got.answered && got.status === HttpStatus.BAD_REQUEST &&
                dualControl.list().length === before,
                'C. Run now with ' + JSON.stringify(params) +
                ' is refused, and nobody is asked to approve it',
                JSON.stringify(got));
      });
    const fine = press({ emergency: true, confirm: 'compromised' });
    t.check(fine.status !== HttpStatus.BAD_REQUEST,
            'C. and the confirmed run is not refused here',
            JSON.stringify(fine));
  } finally {
    config.setOverride('admin.dualControl', false);
  }
  log.debug("Leaving checks().");
}

function run(t) {
  log.debug("Entering run().");
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
    env: Object.assign({}, process.env, { [CHILD_FLAG]: '1' }) });
  const line = String(child.stdout || '').split('\n').filter(function (one) {
    return one.indexOf(MARK) === 0;
  })[0];
  t.check(child.status === 0 && !!line, 'the child finished its checks',
          child.status + ' ' + String(child.stderr || '').slice(-800));
  JSON.parse(line ? line.slice(MARK.length) : '[]').forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG]) {
  const rows = [];
  checks({ check: function (ok, what, detail) {
    rows.push({ ok: !!ok, what: what, detail: String(detail || '') });
  } });
  process.stdout.write(MARK + JSON.stringify(rows) + '\n', function () {
    process.exit(0);
  });
}

module.exports = {
  name: 'dual_control_scheduler_jobs',
  describe: 'every job a person can start by hand is held as the act that ' +
            'queues it or decided not to be, and one that could not run is ' +
            'refused before it is held (#3174)',
  run: run
};
