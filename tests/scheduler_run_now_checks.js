// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// RUN NOW ASKS WHAT THE JOB'S OWN PAGE ASKS (#3174).
//
// An emergency rotation of the signing keys or of the Federation Entity Key, and
// the krbtgt's "rotate and invalidate", each need a typed confirmation at
// their own operation. Run now on
// /admin/scheduler starts the same jobs with the caller's params:
//
//   A. without the confirmation it is refused with the operation's own code,
//      and nothing is queued;
//   B. with it, and for the ordinary form of either job, it is queued.
//
// The runs are queued by a scheduler that is not leading, and removed.
// ===========================================================================

const log = require('bunyan').createLogger({
  name: 'scheduler_run_now_checks',
  level: process.env.LOG_LEVEL || 'info' });
const scheduler = require('../cluster/scheduler');
require('../common/signing_rotation');
require('../kerberos/krb5_krbtgt_rotation');
require('../oidfed/federation_keys');
const schedulerAdmin = require('../admin-ui/scheduler_admin');

function run(t) {
  log.debug("Entering run().");
  const asked = [];
  // Only the queueing is replaced: the jobs, their checks and the action are
  // the service's own.
  const instance = new schedulerAdmin.SchedulerAdmin(Object.assign({},
    schedulerAdmin.SchedulerAdmin.defaultDeps(), {
      scheduler: Object.assign({}, scheduler, {
        requestRun: function (jobId, opts) {
          asked.push({ job: jobId, params: opts.params });
          return { ok: true, runId: 'm-test', run: {} };
        } }) }));
  const press = function (job, params) {
    asked.length = 0;
    const answer = instance.schedulerAction({ headers: {} },
      { action: 'run', job: job, params: params },
      'the management API at /admin-api/scheduler');
    return { answer: answer, queued: asked.length };
  };
  const cases = [
    ['signing.rotate-now', { emergency: true }, 'STS-KEYS-0066'],
    ['signing.rotate-now', { emergency: true, confirm: 'yes' },
     'STS-KEYS-0066'],
    ['signing.rotate-now', '{"emergency":"true"}', 'STS-KEYS-0066'],
    ['krb5.krbtgt-rotate-now', { invalidate: true }, 'STS-ADMIN-0610'],
    ['oidfed.key-rotate-now', { emergency: true }, 'STS-OIDFED-0045'],
    ['oidfed.key-rotate-now', { emergency: true, confirm: 'compromised' }, ''],
    ['signing.rotate-now', { emergency: true, confirm: 'compromised' }, ''],
    ['signing.rotate-now', { units: [] }, ''],
    ['signing.rotate-now', undefined, ''],
    ['krb5.krbtgt-rotate-now', { invalidate: true, confirm: 'invalidate' },
     ''],
    ['krb5.krbtgt-rotate-now', undefined, '']];
  cases.forEach(function (one) {
    const got = press(one[0], one[1]);
    t.check(one[2]
      ? !got.answer.ok && got.answer.errorCode === one[2] && got.queued === 0
      : got.answer.ok === true && got.queued === 1,
            (one[2] ? 'A. refused, and nothing queued: ' : 'B. queued: ') +
            one[0] + ' ' + JSON.stringify(one[1]),
            JSON.stringify(got));
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'scheduler_run_now_checks',
  describe: 'the scheduler\'s Run now asks for the confirmation the job\'s ' +
            'own operation asks for (#3174)',
  run: run
};
