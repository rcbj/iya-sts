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
//      stored there, approve it. A realm's own act stays in the realm;
//   F. EITHER ROSTER DECIDES an act on one realm whose own setting is on:
//      who is counted, who sees it, who may decide it, and only once;
//   G. THE ADDRESS DOES NOT DECIDE whether an act is held, and a setting that
//      lands on the whole process is no realm's business;
//   H. A SERVICE ADMINISTRATOR'S ACT AT A REALM'S ADDRESS is held by the
//      service's setting or the realm's, and the realm's own administrator's
//      by the realm's alone.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const HttpStatus = require('../common/http_status');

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
    t.check(unit.answered && unit.status === HttpStatus.BAD_REQUEST &&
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
      t.check(got.answered && got.status === HttpStatus.ACCEPTED &&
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
      [PKI, 'import-ca', { useCase: 'root', certificatePem: 'x',
                           privateKeyPem: 'x' }],
      [PKI, 'build-scope', { scope: '*process' }],
      [PKI, 'reissue-use-case', { scope: '*process', useCase: 'tls' }]];
    past.forEach(function (one) {
      const size = dualControl.list().length;
      const got = within(function () {
        return ask(one[0], one[1], one[2]);
      });
      const id = (got.body.approval || {}).id;
      t.check(got.answered && got.status === HttpStatus.ACCEPTED &&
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
      rbac.grant('dcjobs-c', 'write', { via: 'test',
                                          realm: 'dcjobs' });
    });
    const own = within(function () {
      return ask('/admin-api/keys/:action', 'rotate', {});
    });
    t.check(own.answered && own.status === HttpStatus.ACCEPTED &&
            within(function () {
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

    // F. EITHER ROSTER (rcbj on #3174): one service administrator, two in the
    // realm, and only the realm's own setting on.
    config.setOverride('admin.dualControl', false);
    rbac.revoke('dcjobs-b', 'write', { via: 'test' });
    within(function () {
      ldap.createUser('dcjobs-d', { invent: false });
      rbac.grant('dcjobs-d', 'write', { via: 'test',
                                          realm: 'dcjobs' });
    });
    realms.create({ id: 'dcjobsx', name: 'dcjobsx' });
    t.check(within(function () {
      return dualControl.holders('write').sort().join();
    }) === 'dcjobs-c,dcjobs-d',
            'F. a realm\'s administrators are counted from its own roster',
            within(function () {
              return dualControl.holders('write').join();
            }));
    const JOB = 'signing.rotate-now';
    const CONFIG = '/admin-api/config/:action';
    const seenIn = function (realm, id) {
      return realms.run(realms.get(realm), function () {
        return dualControl.list().some(function (one) {
          return one.id === id;
        });
      });
    };
    const decideAs = function (action, id, caller) {
      const made = exchange('/admin-api/approvals/:action', action,
                            { id: id }, caller, 'dcjobs');
      return within(function () {
        return adminApi.decideHeld(made.req, made.res, { action: action,
                                                        id: id });
      });
    };
    t.check(dualControl.approversOf('ADMIN_WRITE', 'dcjobs-a').length === 0,
            'F. nobody else administers the service in this test',
            JSON.stringify(dualControl.approversOf('ADMIN_WRITE', '')));
    const waiting = function () {
      return within(function () {
        return dualControl.state().pending;
      });
    };
    const waited = waiting();
    const run1 = press(undefined, JOB, 'dcjobs');
    const id1 = (run1.body.approval || {}).id;
    t.check(run1.status === HttpStatus.ACCEPTED && !!dualControl.get(id1) &&
            seenIn('dcjobs', id1) && !seenIn('dcjobsx', id1) &&
            waiting() === waited + 1,
            'F. a run in a realm by the only service administrator is held, ' +
            'and that realm lists it, and no other', JSON.stringify(run1));
    const namesake = Object.assign({}, confined, { name: 'dcjobs-a',
                                                   sub: 'other' });
    const taken = await decideAs('withdraw', id1, namesake);
    const self1 = await decideAs('approve', id1, namesake);
    t.check(taken.errorCode === 'STS-ADMIN-0981' &&
            self1.errorCode === 'STS-ADMIN-0971' &&
            dualControl.get(id1).status === 'pending',
            'F. the requester\'s namesake in that realm neither withdraws ' +
            'nor approves it', JSON.stringify([taken, self1]));
    const cryptoMetadata = require('../admin-ui/crypto_metadata');
    const keysAction = cryptoMetadata.keysAction;
    const ranIn = [];
    cryptoMetadata.keysAction = function (req, body) {
      ranIn.push(realms.currentId() + ' ' + body.action);
      return { ok: true, message: 'stubbed' };
    };
    let both = [];
    try {
      both = await Promise.all([decideAs('approve', id1, confined),
        decideAs('approve', id1, Object.assign({}, confined, {
          name: 'dcjobs-d', sub: 'dcjobs-d' }))]);
    } finally {
      cryptoMetadata.keysAction = keysAction;
    }
    t.check(both.filter(function (one) {
      return one.ok;
    }).length === 1 && ranIn.join() === 'dcjobs rotate' &&
            dualControl.get(id1).status === 'done',
            'F. two of that realm\'s administrators approving at once run ' +
            'it once, in that realm', JSON.stringify([both, ranIn]));

    const drop = ask('/admin-api/realms/:action', 'remove', { id: 'dcjobs' });
    const dropId = (drop.body.approval || {}).id;
    const no = dropId ? await decideAs('refuse', dropId, confined) : {};
    t.check(drop.status === HttpStatus.ACCEPTED && no.ok === true &&
            dualControl.get(dropId).status === 'refused',
            'F. removing the realm is held, and its administrator may refuse ' +
            'it', JSON.stringify([drop, no]));

    [['set', { key: 'admin.dualControl', value: 'false' }],
     ['reset', { key: 'admin.dualControl' }],
     ['reset-all', {}]].forEach(function (one) {
      const got = within(function () {
        return ask(CONFIG, one[0], one[1]);
      });
      const id = (got.body.approval || {}).id;
      t.check(got.status === HttpStatus.ACCEPTED && dualControl.get(id) &&
              dualControl.get(id).realm === 'dcjobs' && seenIn('dcjobs', id),
              'F. a service administrator\'s ' + one[0] + ' of the realm\'s ' +
              'own settings waits in the default realm, for either roster',
              JSON.stringify(got));
    });
    const mixed = { 'admin.dualControl': 'false', 'global.mode': 'product' };
    const wide = within(function () {
      return ask(CONFIG, 'set-many', mixed);
    });
    const wideId = (wide.body.approval || {}).id;
    const wideNo = wideId ? await decideAs('refuse', wideId, confined) : {};
    t.check(wide.status === HttpStatus.ACCEPTED && wideNo.ok === true &&
            dualControl.get(wideId).status === 'refused',
            'F. one that writes a service-only setting with it is held too, ' +
            'and the realm\'s administrator may decide it',
            JSON.stringify([wide, wideNo]));
    // `also` is fixed when the act is held.
    const kept2 = within(function () {
      return ask(CONFIG, 'set-many', mixed);
    });
    const keptId = (kept2.body.approval || {}).id;
    within(function () {
      config.setOverride('admin.dualControl', false);
    });
    const late = keptId ? await decideAs('refuse', keptId, confined) : {};
    within(function () {
      config.setOverride('admin.dualControl', true);
    });
    t.check(late.ok === true && dualControl.get(keptId).status === 'refused',
            'F. a waiting act stays the realm\'s to decide after its setting ' +
            'is turned off', JSON.stringify([kept2, late]));

    // A second service administrator, for the acts that need one.
    rbac.grant('dcjobs-b', 'write', { via: 'test' });
    realms.run(realms.get('dcjobsx'), function () {
      config.setOverride('admin.dualControl', true);
    });
    // Its own setting holds it, not the realm's (G).
    config.setOverride('admin.dualControl', true);
    const theKek = within(function () {
      return ask(ROUTE, 'run', { job: KEK });
    });
    config.setOverride('admin.dualControl', false);
    const elsewhere = press(undefined, JOB, 'dcjobsx');
    for (const one of [['of the whole service', theKek, ''],
                       ['of another realm', elsewhere, 'dcjobsx']]) {
      const id = (one[1].body.approval || {}).id;
      const answers = id ? [await decideAs('approve', id, confined),
        await decideAs('refuse', id, confined),
        await decideAs('withdraw', id, confined)] : [];
      const row = dualControl.get(id) || {};
      t.check(answers.length === 3 && answers.every(function (answer) {
        return answer.ok === false && answer.errorCode === 'STS-ADMIN-0970';
      }) && row.status === 'pending' && row.also === one[2] &&
              !seenIn('dcjobs', id),
              'F. a realm\'s administrator neither sees nor decides an act ' +
              one[0], JSON.stringify([one[1], answers, row]));
    }
    // One approver from each roster, at once, on the one row.
    const shared = press(undefined, JOB, 'dcjobs');
    const sharedId = (shared.body.approval || {}).id;
    const second = Object.assign({}, admin, { name: 'dcjobs-b',
                                              sub: 'dcjobs-b' });
    const fromService = exchange('/admin-api/approvals/:action', 'approve',
                                 { id: sharedId }, second);
    ranIn.length = 0;
    cryptoMetadata.keysAction = function (req, body) {
      ranIn.push(realms.currentId() + ' ' + body.action);
      return { ok: true, message: 'stubbed' };
    };
    let raced = [];
    try {
      raced = await Promise.all([
        adminApi.decideHeld(fromService.req, fromService.res,
                            { action: 'approve', id: sharedId }),
        decideAs('approve', sharedId, confined)]);
    } finally {
      cryptoMetadata.keysAction = keysAction;
    }
    const lostRace = raced.filter(function (one) {
      return !one.ok;
    });
    t.check(lostRace.length === 1 &&
            lostRace[0].status === HttpStatus.CONFLICT &&
            ranIn.join() === 'dcjobs rotate' &&
            dualControl.get(sharedId).status === 'done',
            'F. a service administrator and the realm\'s approving at once ' +
            'run it once, and the other is told it was decided',
            JSON.stringify([raced, ranIn]));
    rbac.revoke('dcjobs-b', 'write', { via: 'test' });
    const askAs = function (caller, action, body) {
      const made = exchange(CONFIG, action, body, caller, 'dcjobs');
      const answered = within(function () {
        return adminApi.holdForSecondAdministrator(
          adminApi.ROUTES.filter(function (one) {
            return one.method === 'POST' && one.route === CONFIG;
          })[0], CONFIG, made.req, made.res);
      });
      return { answered: answered, body: made.captured.text
        ? JSON.parse(made.captured.text) : {} };
    };
    const theirs = askAs(confined, 'reset-all', {});
    const theirId = (theirs.body.approval || {}).id;
    t.check(theirs.answered && !dualControl.get(theirId) &&
            seenIn('dcjobs', theirId),
            'F. the realm\'s own administrator\'s reset-all stays in the ' +
            'realm', JSON.stringify(theirs));

    // One administrator in each realm: they decide each other's.
    within(function () {
      rbac.revoke('dcjobs-d', 'write', { via: 'test',
                                          realm: 'dcjobs' });
    });
    t.check(askAs(confined, 'reset-all', {}).answered &&
            press(undefined, JOB, 'dcjobs').answered,
            'F. with one administrator in each realm both are still held');
    within(function () {
      rbac.revoke('dcjobs-c', 'write', { via: 'test',
                                          realm: 'dcjobs' });
    });
    const alone = [press(undefined, JOB, 'dcjobs').answered,
      within(function () {
        return ask(CONFIG, 'reset-all', {}).answered;
      })];
    t.check(alone.join() === 'false,false',
            'F. with nobody else on either roster the act proceeds',
            JSON.stringify(alone));
    // The realm's only administrator has the requester's name.
    within(function () {
      ldap.createUser('dcjobs-a', { invent: false });
      rbac.grant('dcjobs-a', 'write', { via: 'test',
                                          realm: 'dcjobs' });
    });
    const twin = press(undefined, JOB, 'dcjobs');
    t.check(within(function () {
      return dualControl.holders('write').join();
    }) === 'dcjobs-a' && !twin.answered,
            'F. nor does the requester\'s namesake count as somebody else',
            JSON.stringify(twin));

    // The service's setting on and the realm's off: the service's act alone.
    within(function () {
      config.setOverride('admin.dualControl', false);
      rbac.grant('dcjobs-c', 'write', { via: 'test',
                                          realm: 'dcjobs' });
    });
    config.setOverride('admin.dualControl', true);
    rbac.grant('dcjobs-b', 'write', { via: 'test' });
    const only = press(undefined, JOB, 'dcjobs');
    t.check(only.status === HttpStatus.ACCEPTED &&
            !seenIn('dcjobs', (only.body.approval || {}).id),
            'F. held by the service\'s setting alone, a realm whose own is ' +
            'off does not decide it', JSON.stringify(only));

    // G. The service's setting on, dcjobs's and dcjobsx's explicitly off.
    realms.run(realms.get('dcjobsx'), function () {
      config.setOverride('admin.dualControl', false);
    });
    const answersAt = function (route, action, body) {
      return [ask(route, action, body), within(function () {
        return ask(route, action, body);
      })].map(function (got) {
        return got.answered && got.status === HttpStatus.ACCEPTED;
      }).join();
    };
    const wideActs = past.concat([
      ['/admin-api/tls/trust/:action', 'add', { certificates: 'x' }],
      [ROUTE, 'run', { job: JOB, realm: 'dcjobsx' }]]).filter(function (one) {
      return adminApi.ROUTES.some(function (entry) {
        return entry.method === 'POST' && entry.route === one[0];
      });
    });
    const wrongOn = wideActs.filter(function (one) {
      return answersAt(one[0], one[1], one[2]) !== 'true,true';
    });
    t.check(wideActs.length === past.length + 2 && !wrongOn.length,
            'G. a service-wide act, and a run in another realm, are held by ' +
            'the service\'s setting at the address of a realm whose own is off',
            JSON.stringify(wrongOn));
    config.setOverride('admin.dualControl', false);
    within(function () {
      config.setOverride('admin.dualControl', true);
    });
    const wrongOff = wideActs.filter(function (one) {
      return answersAt(one[0], one[1], one[2]) !== 'false,false';
    });
    t.check(!wrongOff.length,
            'G. and by neither address when only that realm\'s setting is on',
            JSON.stringify(wrongOff));

    // A setting every realm shares, changed at the realm's address.
    const SHARED = 'admin.openWhenEmpty';
    const stands = config.text(SHARED);
    const changed = String(stands) === 'true' ? 'false' : 'true';
    const withShared = function (value) {
      return within(function () {
        return ask(CONFIG, 'set-many', { 'admin.dualControl': 'false',
                                         [SHARED]: value });
      });
    };
    const size = dualControl.list().length;
    const mix = withShared(changed);
    t.check(config.isProcessWide(SHARED) &&
            config.isProcessWide('realms.enabled') &&
            !config.isProcessWide('global.mode') &&
            mix.status === HttpStatus.BAD_REQUEST &&
            dualControl.list().length === size,
            'G. changing a setting every realm shares together with the ' +
            'realm\'s own control is refused, and nothing waits',
            JSON.stringify(mix));
    const saved = withShared(stands);
    const savedRow = dualControl.get((saved.body.approval || {}).id) || {};
    t.check(saved.status === HttpStatus.ACCEPTED &&
            savedRow.also === 'dcjobs' &&
            JSON.stringify(savedRow.body) ===
              JSON.stringify({ 'admin.dualControl': 'false' }),
            'G. posted back unchanged, as a section\'s Save does, it is left ' +
            'out and the realm decides', JSON.stringify([saved, savedRow]));
    // What was left out is not written back when the act is approved.
    config.setOverride(SHARED, changed === 'true');
    const replayed = await decideAs('approve', savedRow.id, confined);
    const afterReplay = { shared: String(config.text(SHARED)),
      on: within(function () {
        return dualControl.on('');
      }) };
    config.setOverride(SHARED, String(stands) === 'true');
    within(function () {
      config.setOverride('admin.dualControl', true);
    });
    t.check(replayed.ok === true && afterReplay.shared === changed &&
            afterReplay.on === false,
            'G. approved after the shared setting changed, it leaves the new ' +
            'value alone', JSON.stringify([replayed, afterReplay]));
    const resetShared = within(function () {
      return [ask(CONFIG, 'reset', { key: SHARED }).answered,
        ask(CONFIG, 'set', { key: SHARED, value: changed }).answered];
    });
    t.check(resetShared.join() === 'false,false',
            'G. alone it is no change of the control, so it is not held',
            JSON.stringify(resetShared));
    within(function () {
      config.setOverride('admin.dualControl', false);
    });
    config.setOverride('admin.dualControl', true);
    const service = withShared(changed);
    const serviceRow = dualControl.get((service.body.approval || {}).id) || {};
    t.check(service.status === HttpStatus.ACCEPTED && serviceRow.also === '' &&
            !seenIn('dcjobs', serviceRow.id),
            'G. held by the service\'s setting alone, it is the ' +
            'service\'s to decide', JSON.stringify([service, serviceRow]));

    // H. A rotation of dcjobs's keys at its own address, by who asks and by
    // which setting is on. dcjobs-b and dcjobs-c are the others who decide.
    const KEYS = '/admin-api/keys/:action';
    const rotateAs = function (caller) {
      const made = exchange(KEYS, 'rotate', {}, caller, caller.realm);
      const answered = within(function () {
        return adminApi.holdForSecondAdministrator(
          adminApi.ROUTES.filter(function (one) {
            return one.method === 'POST' && one.route === KEYS;
          })[0], KEYS, made.req, made.res);
      });
      const id = answered && made.captured.status === HttpStatus.ACCEPTED
        ? JSON.parse(made.captured.text).approval.id : '';
      return !id ? 'runs' : (dualControl.get(id) ? 'default' : 'dcjobs');
    };
    const table = [[true, false], [true, true], [false, true],
                   [false, false]].map(function (on) {
      config.setOverride('admin.dualControl', on[0]);
      within(function () {
        config.setOverride('admin.dualControl', on[1]);
      });
      return [rotateAs(admin), rotateAs(confined)].join();
    });
    t.check(table[0] === 'default,runs',
            'H. the service\'s setting on and the realm\'s off, a service ' +
            'administrator\'s rotation at the realm\'s address waits in the ' +
            'default realm, and the realm\'s own administrator\'s runs',
            JSON.stringify(table));
    t.check(table.slice(1).join(' ') ===
              'dcjobs,dcjobs dcjobs,dcjobs runs,runs',
            'H. with the realm\'s on both wait in the realm, and with ' +
            'neither on both run', JSON.stringify(table));
    config.setOverride('admin.dualControl', true);
    t.check(rotateAs(Object.assign({}, admin, { realm: '' })) === 'default',
            'H. a requester whose realm is not known is held by the ' +
            'service\'s setting, as a service administrator is');
    const opted = within(function () {
      return { got: ask(KEYS, 'rotate', {}), state: dualControl.state() };
    });
    const optedId = (opted.got.body.approval || {}).id;
    const optedRow = dualControl.get(optedId) || {};
    const optedNo = optedId ? await decideAs('approve', optedId, confined)
      : {};
    t.check(optedRow.realm === 'dcjobs' && optedRow.also === '' &&
            !seenIn('dcjobs', optedId) &&
            optedNo.errorCode === 'STS-ADMIN-0970' &&
            optedRow.status === 'pending' && opted.state.on === false &&
            /waits in the default realm/.test(opted.state.why),
            'H. a realm that opted out neither sees nor decides it, and its ' +
            'page says where it waits', JSON.stringify([opted, optedNo]));
    ranIn.length = 0;
    cryptoMetadata.keysAction = function (req, body) {
      ranIn.push(realms.currentId() + ' ' + body.action);
      return { ok: true, message: 'stubbed' };
    };
    let optedYes = {};
    try {
      const made = exchange('/admin-api/approvals/:action', 'approve',
                            { id: optedId }, second);
      optedYes = await adminApi.decideHeld(made.req, made.res,
        { action: 'approve', id: optedId });
    } finally {
      cryptoMetadata.keysAction = keysAction;
    }
    t.check(optedYes.ok === true && ranIn.join() === 'dcjobs rotate',
            'H. another service administrator approves it, and it runs in ' +
            'the realm', JSON.stringify([optedYes, ranIn]));
    // Held in the realm while its setting was on, and turned off since.
    within(function () {
      config.setOverride('admin.dualControl', true);
    });
    const inRealm = within(function () {
      return ask(KEYS, 'rotate', {});
    });
    within(function () {
      config.setOverride('admin.dualControl', false);
    });
    const still = await decideAs('refuse',
                                 (inRealm.body.approval || {}).id, confined);
    t.check(still.ok === true,
            'H. one waiting in the realm stays its administrators\' to ' +
            'decide after the realm\'s setting is turned off',
            JSON.stringify([inRealm, still]));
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
  // Asked as product asks it (#3670): development asks no second
  // administrator, and this child is nobody else's, so it is not put back.
  require('./dual_control_kit').asksAsProduct();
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
