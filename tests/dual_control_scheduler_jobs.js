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
//      nobody is asked to approve it;
//   D. a service job's run is held whatever realm it names, existing or not;
//   E. AN ACT THAT REACHES PAST A REALM IS HELD IN THE DEFAULT REALM: asked at
//      the address of a realm with no administrators it does not run at once,
//      and that realm's own administrator can neither find it nor, had it been
//      stored there, approve it. A realm's own act stays in the realm.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');

const CHILD_FLAG = 'STS_DUAL_CONTROL_JOBS_CHILD';
const MARK = 'DUAL-CONTROL-JOBS ';

const log = require('bunyan').createLogger({
  name: 'dual_control_scheduler_jobs',
  level: process.env.LOG_LEVEL || 'info' });

async function checks(t) {
  log.debug("Entering checks().");
  require('../common/protocol_stack');
  const config = require('../common/config');
  const adminApi = require('../mgmt-api/admin_api');
  const dualControl = require('../admin-core/dual_control');

  // A and B. A scheduled job that takes no params does by hand what it does
  // on its schedule, so it needs no decision. Two read that they were started
  // by hand (`ctx.trigger`) and still do that work, only sooner: the session
  // ticket key's names the rotation `requested`, and the attestation re-check
  // does not wait for a batch's interval.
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
    return one.run && one.run.job;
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
    return scheduler.jobIds().indexOf(id) < 0;
  });
  t.check(heldJobs.length > 0 && !undecided.length && !missing.length,
          'A. every job started by hand is held as the act that queues ' +
          'it, or decided not to be, and every held job exists',
          JSON.stringify({ undecided: undecided, missing: missing,
                           byHand: byHand }));
  t.check(scheduler.jobIds().every(function (id) {
    return !!dualControl.actOfRun(id, null) === (heldJobs.indexOf(id) >= 0);
  }), 'B. Run now is held for exactly the jobs a held act names',
          JSON.stringify(heldJobs));

  // C
  const ROUTE = '/admin-api/scheduler/:action';
  const realms = require('../common/realms');
  const admin = { kind: 'person', name: 'dcjobs-a', sub: 'dcjobs-a',
                  clientId: 'sts-admin-console', realm: 'default',
                  authTime: Math.floor(Date.now() / 1000),
                  scopes: ['admin:write'], roles: ['ADMIN_WRITE'] };
  // A request, and the response it is answered through.
  const exchange = function (route, action, body, caller, realmTokenOf) {
    const captured = { status: 0, text: '', headers: {} };
    const req = { method: 'POST', params: { action: action }, query: {},
                  headers: { 'content-type': 'application/json' },
                  path: route.replace('/admin-api', '')
                    .replace(':action', action),
                  body: JSON.stringify(body) };
    const res = { req: req, locals: { apiCaller: caller || admin,
                                      realmTokenOf: realmTokenOf } };
    req.res = res;
    res.type = function () {
      return res;
    };
    res.set = function (name, value) {
      captured.headers[name] = value;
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
    return { req: req, res: res, captured: captured };
  };
  const ask = function (route, action, body) {
    const made = exchange(route, action, body);
    const entryOf = adminApi.ROUTES.filter(function (one) {
      return one.method === 'POST' && one.route === route;
    })[0];
    const got = made.captured;
    got.answered = adminApi.holdForSecondAdministrator(entryOf, route,
                                                       made.req, made.res);
    got.body = got.text ? JSON.parse(got.text) : {};
    return got;
  };
  const press = function (params, job, realm) {
    return ask(ROUTE, 'run', { job: job || 'signing.rotate-now',
                               realm: realm, params: params });
  };
  const schedulerAdmin = require('../admin-ui/scheduler_admin');
  const HELD_ROUTES = dualControl.HELD.filter(function (one) {
    return !!one.run;
  }).map(function (one) {
    return one.run.route;
  });
  const before = dualControl.list().length;
  config.setOverride('admin.dualControl', true);
  try {
    [{ emergency: true }, { units: [], kid: 'k', crlReason: 'keyCompromise' }]
      .forEach(function (params) {
        const got = press(params);
        t.check(!got.answered && dualControl.list().length === before &&
                !!schedulerAdmin.readRun({}, { job: 'signing.rotate-now',
                                               params: params }).refusal,
                'C. Run now with ' + JSON.stringify(params) +
                ' is left to its handler, which refuses it, and nobody ' +
                'is asked to approve it',
                JSON.stringify(got));
      });
    const act = dualControl.actOfRun('signing.rotate-now',
      { emergency: true, confirm: 'compromised', units: ['jose:RS256'] });
    t.check(JSON.stringify(act) === JSON.stringify({
      operationId: 'rotateSigningKeysEmergency',
      route: '/admin-api/keys/:action', action: 'emergency',
      body: { confirm: 'compromised', units: ['jose:RS256'] } }) &&
            HELD_ROUTES.every(function (one) {
              return adminApi.ROUTES.some(function (entry) {
                return entry.method === 'POST' && entry.route === one;
              });
            }),
            'C. the confirmed run is held as the emergency rotation it is, ' +
            'and every act a run is held as has a route',
            JSON.stringify(act));
    const unit = press({ units: ['no-such-unit'] });
    t.check(unit.answered && unit.status === 400 &&
            dualControl.list().length === before,
            'C. a run naming a key unit there is not is refused, not held',
            JSON.stringify(unit));

    // D
    const ldap = require('../ldap/ldap_server');
    const rbac = require('../admin-ui/admin_rbac');
    ['dcjobs-a', 'dcjobs-b'].forEach(function (name) {
      ldap.createUser(name, { invent: false });
      rbac.grant(name, 'write', { via: 'test' });
    });
    realms.create({ id: 'dcjobs', name: 'dcjobs' });
    const KEK = 'keys.kek-rotate-now';
    ['', 'default', 'dcjobs', 'no-such-realm'].forEach(function (realm) {
      const got = press(undefined, KEK, realm || undefined);
      const held = got.body.approval || {};
      t.check(got.answered && got.status === 202 &&
              held.operationId === 'rotateKek' &&
              held.what === 'Rotate the key-encryption key',
              'D. a key-encryption key run naming ' +
              (realm ? 'the realm ' + realm : 'no realm') + ' is held, and ' +
              'is said to be nobody\'s in particular', JSON.stringify(got));
    });
    const lost = press(undefined, 'signing.rotate-now', 'no-such-realm');
    t.check(!lost.answered && schedulerAdmin.readRun({}, {
      job: 'signing.rotate-now', realm: 'no-such-realm' }).refusal.errorCode ===
            'STS-SCHED-0012',
            'D. a realm\'s job naming a realm there is not is refused, not ' +
            'held', JSON.stringify(lost));

    // E
    const there = realms.get('dcjobs');
    const within = function (fn) {
      return realms.run(there, fn);
    };
    const PKI = '/admin-api/pki/:action';
    const past = [
      ['/admin-api/encryption/:action', 'rotate-kek', {}],
      [ROUTE, 'run', { job: KEK }],
      [ROUTE, 'run', { job: KEK, realm: 'no-such-realm' }],
      [PKI, 'build-root', {}],
      [PKI, 'rekey-ca-into-hsm', { tier: 'root' }],
      [PKI, 'revoke-certificate', { ca: 'root', serialHex: '01' }],
      [PKI, 'build-scope', { scope: '*process' }],
      [PKI, 'reissue-use-case', { scope: '*process', useCase: 'tls' }]];
    past.forEach(function (one) {
      const size = dualControl.list().length;
      const got = within(function () {
        return ask(one[0], one[1], one[2]);
      });
      const id = (got.body.approval || {}).id;
      t.check(got.answered && got.status === 202 &&
              dualControl.list().length === size + 1 &&
              !!dualControl.get(id) &&
              within(function () {
                return dualControl.list().length === 0 && !dualControl.get(id);
              }) && got.headers.Location ===
                '/admin-api/approvals?id=' + encodeURIComponent(id),
              'E. ' + one[1] + ' ' + JSON.stringify(one[2]) + ' asked at the ' +
              'address of a realm nobody administers is held, in the ' +
              'default realm', JSON.stringify(got));
    });
    const confined = { kind: 'person', name: 'dcjobs-c', sub: 'dcjobs-c',
                       realm: 'dcjobs', authTime: admin.authTime,
                       roles: ['ADMIN_WRITE'] };
    const decide = function (id) {
      const made = exchange('/admin-api/approvals/:action', 'approve',
                            { id: id }, confined, 'dcjobs');
      return within(function () {
        return adminApi.decideHeld(made.req, made.res, { action: 'approve',
                                                        id: id });
      });
    };
    const kept = dualControl.list().filter(function (one) {
      return one.operationId === 'rotateKek' && one.status === 'pending';
    })[0];
    const absent = await decide(kept.id);
    t.check(absent.ok === false && absent.errorCode === 'STS-ADMIN-0970' &&
            dualControl.get(kept.id).status === 'pending',
            'E. that realm\'s administrator does not find it',
            JSON.stringify(absent));
    // The realm's own act, with an administrator of its own to decide it.
    within(function () {
      config.setOverride('admin.dualControl', true);
      ldap.createUser('dcjobs-c', { invent: false });
      rbac.grant('dcjobs-c', 'write', { via: 'test' });
    });
    const own = within(function () {
      return ask('/admin-api/keys/:action', 'rotate', {});
    });
    t.check(own.answered && own.status === 202 && within(function () {
      return !!dualControl.get(own.body.approval.id);
    }) && own.headers.Location.indexOf('/realm/dcjobs/admin-api/') === 0,
            'E. an act of the realm\'s own is held there, and its Location ' +
            'names that realm', JSON.stringify(own));
    // As an earlier release would have stored it.
    const old = within(function () {
      return dualControl.hold({ row: dualControl.rowOf('rotateKek'),
        operationId: 'rotateKek', route: '/admin-api/encryption/:action',
        action: 'rotate-kek', body: {}, caller: admin,
        authority: 'ADMIN_WRITE' });
    });
    const refused = await decide(old.request.id);
    t.check(refused.ok === false && refused.errorCode === 'STS-ADMIN-0973' &&
            within(function () {
              return dualControl.get(old.request.id).status === 'pending';
            }), 'E. and cannot approve one an earlier release stored in ' +
                'that realm', JSON.stringify(refused));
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
  const recorder = { check: function (ok, what, detail) {
    rows.push({ ok: !!ok, what: what, detail: String(detail || '') });
  } };
  checks(recorder).catch(function (e) {
    recorder.check(false, 'the checks threw', (e && e.stack) || e);
  }).then(function () {
    process.stdout.write(MARK + JSON.stringify(rows) + '\n', function () {
      process.exit(0);
    });
  });
}

module.exports = {
  name: 'dual_control_scheduler_jobs',
  describe: 'every job a person can start by hand is held as the act that ' +
            'queues it or decided not to be, and one that could not run is ' +
            'refused before it is held (#3174)',
  run: run
};
