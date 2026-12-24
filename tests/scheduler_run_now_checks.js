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
//   C. params are only what the job says a person may send: one its owner's
//      own code uses is refused, and a job that takes none is handed none;
//   D. the run's body is told who asked by the scheduler, on this process and
//      on a worker.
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

async function run(t) {
  log.debug("Entering run().");
  const asked = [];
  // Only the queueing is replaced: the jobs, their checks and the action are
  // the service's own.
  const instance = new schedulerAdmin.SchedulerAdmin(Object.assign({},
    schedulerAdmin.SchedulerAdmin.defaultDeps(), {
      scheduler: Object.assign({}, scheduler, {
        requestRun: function (jobId, opts) {
          asked.push({ job: jobId, params: opts.params,
                       requestedBy: opts.requestedBy });
          return { ok: true, runId: 'm-test', run: {} };
        } }) }));
  const press = function (job, params) {
    asked.length = 0;
    const answer = instance.schedulerAction({ headers: {} },
      { action: 'run', job: job, params: params },
      'the management API at /admin-api/scheduler');
    return { answer: answer, queued: asked.length,
             params: asked.length ? asked[0].params : undefined };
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
  [['signing.rotate-now', { units: [], kid: 'k', crlReason: 'keyCompromise' }],
   ['signing.rotate-now', { revokedRole: 'next' }],
   ['signing.rotate-now', { retireReason: 'revoked' }],
   ['signing.rotate-now', { reason: 'revoked' }],
   ['krb5.krbtgt-rotate-now', { actor: 'somebody-else' }],
   ['krb5.krbtgt-rotate-now', '{"via":"elsewhere"}']
  ].forEach(function (one) {
    const got = press(one[0], one[1]);
    t.check(got.answer.ok === false && got.queued === 0 &&
            got.answer.errorCode === 'STS-ADMIN-0012' &&
            / takes no "/.test(got.answer.errors.join(' ')),
            'C. refused: ' + one[0] + ' ' + JSON.stringify(one[1]),
            JSON.stringify(got));
  });
  const kek = press('keys.kek-rotate-now', { requestedBy: 'somebody-else' });
  t.check(kek.queued === 1 && kek.params === null,
          'C. a job that takes no params is handed none',
          JSON.stringify(kek));

  // D
  const kit = require('./scheduler_kit');
  const w = kit.world({ clustered: false });
  const node = w.node('solo');
  const seen = [];
  node.scheduler.register({ id: 'test.who', title: 'Who asked',
    describe: 'For the test.', owner: 'tests/scheduler_run_now_checks.js',
    kind: 'cluster', scope: 'service', manualOnly: true, manual: true,
    run: function (ctx) {
      seen.push([ctx.requestedBy, ctx.requestedVia]);
      return {};
    } });
  node.scheduler.start('front');
  node.scheduler.requestRun('test.who', { requestedBy: 'alice', via: 'here' });
  await w.advance(120000);
  await node.scheduler.runDelegated({ jobId: 'test.who', realm: 'default',
    runId: 'm-who', trigger: 'manual', params: null, clockOffsetMs: 0,
    requestedBy: 'bob', requestedVia: 'there' });
  t.check(JSON.stringify(seen) === '[["alice","here"],["bob","there"]]',
          'D. the body is told who asked and where, wherever it runs',
          JSON.stringify(seen));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'scheduler_run_now_checks',
  describe: 'the scheduler\'s Run now asks for the confirmation the job\'s ' +
            'own operation asks for (#3174)',
  run: run
};
